"""
ecommerce-demo/scripts/test_auth_models.py
========================================
Stage B4.2.2 isolated SQLite tests for `AiopsUser`, `AiopsApiKey`,
`AiopsIncidentEvent` operator attribution, `incident_store` compatibility,
and versioned PostgreSQL migration safety checks.

Safety:
* Uses ONLY isolated SQLite databases (`StaticPool` in-memory + temporary
  file-backed SQLite for restart/preservation checks) with `PRAGMA foreign_keys=ON`.
* NEVER connects to, queries, or executes DDL against `ecommerce_db`.
* Restores `incident_store` engine bindings and fallback history in `finally`.
"""

from __future__ import annotations

import copy
import re
import sys
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.database as app_db
import app.incident_store as incident_store
from app.incident_models import (
    AiopsApiKey,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsUser,
)


_passed = 0
_failed = 0
_failed_names: list[str] = []


def _assert(condition: bool, name: str, detail: str = "") -> None:
    global _passed, _failed
    if condition:
        _passed += 1
        print(f"  [PASS] {name}")
    else:
        _failed += 1
        msg = f"{name}" + (f" -- {detail}" if detail else "")
        _failed_names.append(msg)
        print(f"  [FAIL] {msg}")


def _new_isolated_sqlite_engine():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


@contextmanager
def _isolated_incident_store(engine):
    """Snapshot and restore incident_store engine/session/fallback state around a test."""
    saved_db_state = None
    saved_fallback = None
    try:
        with incident_store._db_lock:
            saved_db_state = (
                incident_store._active_engine,
                incident_store._SessionLocal,
                incident_store._tables_initialized,
            )
        with incident_store._fallback_lock:
            saved_fallback = copy.deepcopy(list(incident_store._fallback_history))

        incident_store.configure_incident_store(engine)
        incident_store.clear_incident_history()
        yield
    finally:
        if saved_db_state is not None:
            with incident_store._db_lock:
                (
                    incident_store._active_engine,
                    incident_store._SessionLocal,
                    incident_store._tables_initialized,
                ) = saved_db_state
        if saved_fallback is not None:
            with incident_store._fallback_lock:
                incident_store._fallback_history.clear()
                incident_store._fallback_history.extend(saved_fallback)
        engine.dispose()


def test_user_and_api_key_models() -> None:
    print("\n[1-4] AiopsUser & AiopsApiKey models, constraints, and indexes")
    engine = _new_isolated_sqlite_engine()
    with _isolated_incident_store(engine):
        _assert(
            incident_store._active_engine is engine
            and incident_store._active_engine is not app_db.engine,
            "incident_store bound to isolated SQLite (not ecommerce_db)",
        )
        _assert(incident_store.init_incident_store() is True, "init_incident_store() succeeds")

        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        _assert("aiops_users" in tables, "Table aiops_users created under AiopsBase")
        _assert("aiops_api_keys" in tables, "Table aiops_api_keys created under AiopsBase")

        user_cols = {c["name"]: c for c in inspector.get_columns("aiops_users")}
        for col in (
            "id",
            "user_id",
            "username",
            "display_name",
            "password_hash",
            "role",
            "is_active",
            "token_version",
            "created_at",
            "updated_at",
            "last_login_at",
        ):
            _assert(col in user_cols, f"aiops_users has required column: {col}")
        _assert(user_cols["last_login_at"]["nullable"] is True, "aiops_users.last_login_at is nullable")

        key_cols = {c["name"]: c for c in inspector.get_columns("aiops_api_keys")}
        for col in (
            "id",
            "key_id",
            "name",
            "key_prefix",
            "key_hash",
            "role",
            "is_active",
            "expires_at",
            "created_by",
            "created_at",
            "last_used_at",
        ):
            _assert(col in key_cols, f"aiops_api_keys has required column: {col}")
        _assert(
            key_cols["expires_at"]["nullable"] is True
            and key_cols["created_by"]["nullable"] is True
            and key_cols["last_used_at"]["nullable"] is True,
            "aiops_api_keys nullable timestamp/operator columns configured",
        )

        Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
        now_utc = datetime.now(timezone.utc)

        # 1. Create AiopsUser rows for ADMIN, ANALYST, VIEWER
        with Session() as s:
            for idx, role in enumerate(("ADMIN", "ANALYST", "VIEWER"), start=1):
                s.add(
                    AiopsUser(
                        user_id=f"USR-{idx:012d}",
                        username=f"op_{role.lower()}",
                        display_name=f"Operator {role}",
                        password_hash=f"scrypt:stub:{uuid.uuid4().hex}",
                        role=role,
                    )
                )
            s.commit()

            admin = s.execute(select(AiopsUser).where(AiopsUser.username == "op_admin")).scalar_one()
            _assert(
                admin.is_active is True
                and admin.token_version == 1
                and admin.created_at is not None
                and admin.updated_at is not None
                and admin.last_login_at is None,
                "AiopsUser defaults (is_active=True, token_version=1, timestamps, nullable last_login_at)",
            )

        # Unique username & user_id constraints
        with Session() as s:
            s.add(
                AiopsUser(
                    user_id=f"USR-{uuid.uuid4().hex[:12].upper()}",
                    username="op_admin",
                    display_name="Duplicate Username",
                    password_hash="scrypt:stub:dup",
                    role="VIEWER",
                )
            )
            dup_username_failed = False
            try:
                s.commit()
            except IntegrityError:
                dup_username_failed = True
                s.rollback()
            _assert(dup_username_failed, "UNIQUE constraint blocks duplicate AiopsUser.username")

            s.add(
                AiopsUser(
                    user_id="USR-000000000001",
                    username="unique_user_other",
                    display_name="Duplicate User ID",
                    password_hash="scrypt:stub:dup2",
                    role="VIEWER",
                )
            )
            dup_userid_failed = False
            try:
                s.commit()
            except IntegrityError:
                dup_userid_failed = True
                s.rollback()
            _assert(dup_userid_failed, "UNIQUE constraint blocks duplicate AiopsUser.user_id")

            s.add(
                AiopsUser(
                    user_id=f"USR-{uuid.uuid4().hex[:12].upper()}",
                    username="bad_role_user",
                    display_name="Invalid Role",
                    password_hash="scrypt:stub:badrole",
                    role="SUPERUSER",
                )
            )
            bad_user_role_failed = False
            try:
                s.commit()
            except IntegrityError:
                bad_user_role_failed = True
                s.rollback()
            _assert(bad_user_role_failed, "CHECK constraint enforces valid AiopsUser.role values")

        # 2 & 4. AiopsApiKey creation & unique key_id / key_hash / INGESTOR role check
        with Session() as s:
            k1 = AiopsApiKey(
                key_id="KEY-000000000001",
                name="shipper-prod-1",
                key_prefix="ak_live1234",
                key_hash="sha256:" + ("a" * 64),
                role="INGESTOR",
                expires_at=now_utc + timedelta(days=90),
                created_by="USR-000000000001",
            )
            s.add(k1)
            s.commit()
            loaded_k = s.execute(select(AiopsApiKey).where(AiopsApiKey.key_id == "KEY-000000000001")).scalar_one()
            _assert(
                loaded_k.role == "INGESTOR"
                and loaded_k.is_active is True
                and loaded_k.last_used_at is None
                and loaded_k.created_by == "USR-000000000001",
                "AiopsApiKey persisted with defaults and metadata",
            )

            s.add(
                AiopsApiKey(
                    key_id="KEY-000000000001",
                    name="dup-key-id",
                    key_prefix="ak_dup",
                    key_hash="sha256:" + ("b" * 64),
                    role="INGESTOR",
                )
            )
            dup_key_id_failed = False
            try:
                s.commit()
            except IntegrityError:
                dup_key_id_failed = True
                s.rollback()
            _assert(dup_key_id_failed, "UNIQUE constraint blocks duplicate AiopsApiKey.key_id")

            s.add(
                AiopsApiKey(
                    key_id="KEY-000000000002",
                    name="dup-key-hash",
                    key_prefix="ak_live1234",
                    key_hash="sha256:" + ("a" * 64),
                    role="INGESTOR",
                )
            )
            dup_hash_failed = False
            try:
                s.commit()
            except IntegrityError:
                dup_hash_failed = True
                s.rollback()
            _assert(dup_hash_failed, "UNIQUE constraint blocks duplicate AiopsApiKey.key_hash")

            s.add(
                AiopsApiKey(
                    key_id="KEY-000000000003",
                    name="bad-key-role",
                    key_prefix="ak_badrole",
                    key_hash="sha256:" + ("c" * 64),
                    role="ADMIN",
                )
            )
            bad_key_role_failed = False
            try:
                s.commit()
            except IntegrityError:
                bad_key_role_failed = True
                s.rollback()
            _assert(bad_key_role_failed, "CHECK constraint enforces AiopsApiKey.role == 'INGESTOR'")


def test_incident_event_actor_attribution_and_compatibility() -> None:
    print("\n[5-10] AiopsIncidentEvent nullable actor fields, lifecycle updates, & history preservation")
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "b4_2_2_events.db"
        engine = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(engine, "connect")
        def _enable_fks(dbapi_conn, _connection_record):
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        with _isolated_incident_store(engine):
            incident_store.init_incident_store()
            inspector = inspect(engine)
            evt_cols = {c["name"]: c for c in inspector.get_columns("aiops_incident_events")}
            _assert(
                "actor_id" in evt_cols
                and evt_cols["actor_id"]["nullable"] is True
                and "actor_role" in evt_cols
                and evt_cols["actor_role"]["nullable"] is True,
                "aiops_incident_events.actor_id and actor_role exist and are nullable",
            )

            # Seed pre-existing incident + historical event with NULL actor_id / actor_role
            Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
            hist_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
            hist_inc_id = "INC-HIST000001"
            hist_evt_id = "EVT-HIST000001"
            with Session() as s:
                s.add(
                    AiopsIncident(
                        incident_id=hist_inc_id,
                        timestamp_utc=hist_ts,
                        updated_at=hist_ts,
                        severity="High",
                        path="/orders/",
                        status_code=500,
                        response_time_ms=2500.0,
                        reconstruction_error=0.28,
                        threshold=0.025899,
                        top_contributing_features=[],
                        status="Open",
                    )
                )
                s.flush()
                s.add(
                    AiopsIncidentEvent(
                        event_id=hist_evt_id,
                        incident_id=hist_inc_id,
                        event_type="incident_created",
                        previous_status=None,
                        new_status="Open",
                        event_timestamp=hist_ts,
                        description="Legacy automated creation event",
                        actor_id=None,
                        actor_role=None,
                    )
                )
                s.commit()

            # 6. Serialize historical NULL-actor event
            hist_detail = incident_store.get_incident_by_id(hist_inc_id)
            _assert(
                len(hist_detail["events"]) == 1
                and hist_detail["events"][0]["actor_id"] is None
                and hist_detail["events"][0]["actor_role"] is None,
                "_serialize_event() returns actor_id=None and actor_role=None for historical rows",
            )

            # 8. Transition WITHOUT actor info (backward compatibility)
            ack_no_actor = incident_store.update_incident_status(
                hist_inc_id,
                "Acknowledged",
                "Triaged before auth attribution",
            )
            _assert(
                ack_no_actor["status"] == "Acknowledged"
                and len(ack_no_actor["events"]) == 2
                and ack_no_actor["events"][1]["actor_id"] is None
                and ack_no_actor["events"][1]["actor_role"] is None,
                "update_incident_status() without actor params preserves backward compatibility",
            )

            # 7. Transition WITH actor_id and actor_role
            resolved_with_actor = incident_store.update_incident_status(
                hist_inc_id,
                "Resolved",
                "Mitigated pool exhaustion",
                actor_id="USR-ANALYST0001",
                actor_role="ANALYST",
            )
            _assert(
                resolved_with_actor["status"] == "Resolved"
                and len(resolved_with_actor["events"]) == 3
                and resolved_with_actor["events"][2]["actor_id"] == "USR-ANALYST0001"
                and resolved_with_actor["events"][2]["actor_role"] == "ANALYST",
                "update_incident_status() persists and serializes actor_id and actor_role",
            )

            # 9. Existing status transition validation remains unchanged (Resolved -> * raises)
            transition_blocked = False
            try:
                incident_store.update_incident_status(
                    hist_inc_id,
                    "Open",
                    actor_id="USR-ADMIN0001",
                    actor_role="ADMIN",
                )
            except incident_store.InvalidStatusTransitionError:
                transition_blocked = True
            _assert(transition_blocked, "Resolved -> Open still raises InvalidStatusTransitionError")

            # 10. Historical events remain completely unchanged after subsequent transitions
            reloaded = incident_store.get_incident_by_id(hist_inc_id)
            ev0, ev1, ev2 = reloaded["events"]
            _assert(
                ev0["event_id"] == hist_evt_id
                and ev0["description"] == "Legacy automated creation event"
                and ev0["actor_id"] is None
                and ev0["actor_role"] is None
                and ev1["actor_id"] is None
                and ev1["actor_role"] is None
                and ev2["actor_id"] == "USR-ANALYST0001"
                and ev2["actor_role"] == "ANALYST",
                "Historical audit events remain unmodified after new attributed transition",
            )


def test_migration_sql_contract() -> None:
    print("\n[Migration] Versioned PostgreSQL SQL migration static contract verification")
    sql_path = ECOMMERCE_ROOT / "migrations" / "001_stage_b4_auth_and_audit_attribution.sql"
    _assert(sql_path.exists(), "Migration file 001_stage_b4_auth_and_audit_attribution.sql exists")
    if not sql_path.exists():
        return

    sql_text = sql_path.read_text(encoding="utf-8")
    sql_upper = sql_text.upper()

    _assert("BEGIN;" in sql_upper and "COMMIT;" in sql_upper, "Migration wraps DDL in atomic BEGIN/COMMIT transaction")
    _assert("CREATE TABLE IF NOT EXISTS AIOPS_USERS" in sql_upper, "Idempotent CREATE TABLE IF NOT EXISTS aiops_users")
    _assert("CREATE TABLE IF NOT EXISTS AIOPS_API_KEYS" in sql_upper, "Idempotent CREATE TABLE IF NOT EXISTS aiops_api_keys")
    _assert(
        "ALTER TABLE AIOPS_INCIDENT_EVENTS" in sql_upper
        and "ADD COLUMN IF NOT EXISTS ACTOR_ID" in sql_upper
        and "ADD COLUMN IF NOT EXISTS ACTOR_ROLE" in sql_upper,
        "Idempotent ADD COLUMN IF NOT EXISTS for actor_id and actor_role",
    )
    _assert(
        "CREATE INDEX IF NOT EXISTS IX_AIOPS_INCIDENT_EVENTS_ACTOR_ID" in sql_upper
        and "IX_AIOPS_USERS_ROLE_ACTIVE" in sql_upper
        and "IX_AIOPS_API_KEYS_ACTIVE_PREFIX" in sql_upper,
        "Idempotent indexes declared in migration",
    )
    for forbidden in ("DROP TABLE", "TRUNCATE", "DELETE FROM", "UPDATE AIOPS_INCIDENT_EVENTS"):
        _assert(
            re.search(rf"\b{re.escape(forbidden)}\b", sql_upper) is None,
            f"Migration contains no destructive statement: {forbidden}",
        )


def run_all_tests() -> int:
    print("=" * 70)
    print("  STAGE B4.2.2 — AUTH MODELS, AUDIT ATTRIBUTION & MIGRATION TESTS")
    print("=" * 70)

    test_user_and_api_key_models()
    test_incident_event_actor_attribution_and_compatibility()
    test_migration_sql_contract()

    print("\n" + "=" * 70)
    total = _passed + _failed
    if _failed == 0:
        print(f"  ALL {total} TESTS PASSED ({_passed} passed, 0 failed)")
    else:
        print(f"  {_failed}/{total} TESTS FAILED: {_failed_names}")
    print("=" * 70)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
