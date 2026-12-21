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
    AiopsAdminAuditEvent,
    AiopsApiKey,
    AiopsBase,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsLog,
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


def test_admin_audit_event_model_and_migration() -> None:
    print("\n[Stage 2.1] AiopsAdminAuditEvent model, indexes, retention & migration 002")
    engine = _new_isolated_sqlite_engine()
    with _isolated_incident_store(engine):
        _assert(
            incident_store.init_incident_store() is True,
            "init_incident_store() creates aiops_admin_audit_events alongside existing AiopsBase models",
        )

        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        for expected_tbl in (
            "aiops_incidents",
            "aiops_incident_events",
            "aiops_logs",
            "aiops_users",
            "aiops_api_keys",
            "aiops_admin_audit_events",
        ):
            _assert(expected_tbl in tables, f"Table {expected_tbl} present under AiopsBase")

        audit_cols = {c["name"]: c for c in inspector.get_columns("aiops_admin_audit_events")}
        expected_cols = (
            "audit_id",
            "action",
            "actor_id",
            "actor_role",
            "target_type",
            "target_id",
            "details_json",
            "created_at",
        )
        for col in expected_cols:
            _assert(col in audit_cols, f"aiops_admin_audit_events has required column: {col}")

        pk_info = inspector.get_pk_constraint("aiops_admin_audit_events")
        _assert(
            pk_info.get("constrained_columns") == ["audit_id"],
            "aiops_admin_audit_events primary key is audit_id",
        )
        _assert(
            audit_cols["action"]["nullable"] is False
            and audit_cols["actor_id"]["nullable"] is True
            and audit_cols["actor_role"]["nullable"] is True
            and audit_cols["target_type"]["nullable"] is False
            and audit_cols["target_id"]["nullable"] is False
            and audit_cols["details_json"]["nullable"] is True
            and audit_cols["created_at"]["nullable"] is False,
            "aiops_admin_audit_events column nullability matches specification",
        )

        sa_cols = AiopsAdminAuditEvent.__table__.columns
        _assert(
            sa_cols["audit_id"].type.length == 64
            and sa_cols["action"].type.length == 64
            and sa_cols["actor_id"].type.length == 64
            and sa_cols["actor_role"].type.length == 24
            and sa_cols["target_type"].type.length == 32
            and sa_cols["target_id"].type.length == 64
            and sa_cols["details_json"].type.__class__.__name__ == "JSON"
            and getattr(sa_cols["created_at"].type, "timezone", False) is True,
            "AiopsAdminAuditEvent SQLAlchemy column types and lengths match conventions",
        )

        fks = inspector.get_foreign_keys("aiops_admin_audit_events")
        _assert(
            len(fks) == 0,
            "aiops_admin_audit_events omits foreign keys so audit rows survive user/key deletion",
        )

        idx_by_name = {idx["name"]: idx["column_names"] for idx in inspector.get_indexes("aiops_admin_audit_events")}
        for idx_name, idx_cols in (
            ("ix_aiops_admin_audit_events_created_at", ["created_at"]),
            ("ix_aiops_admin_audit_events_actor_id", ["actor_id"]),
            ("ix_aiops_admin_audit_events_target_id", ["target_id"]),
            ("ix_aiops_admin_audit_events_action", ["action"]),
        ):
            _assert(
                idx_by_name.get(idx_name) == idx_cols,
                f"Index {idx_name} defined on {idx_cols}",
            )

        Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
        with Session() as s:
            s.add(
                AiopsUser(
                    user_id="USR-AUDADMIN01",
                    username="audit_admin",
                    display_name="Audit Admin",
                    password_hash="argon2id:stub",
                    role="ADMIN",
                )
            )
            s.add(
                AiopsAdminAuditEvent(
                    audit_id="AUD-000000000001",
                    action="user_created",
                    actor_id="USR-AUDADMIN01",
                    actor_role="ADMIN",
                    target_type="user",
                    target_id="USR-TARGET0001",
                    details_json={"assigned_role": "ANALYST", "is_active": True},
                )
            )
            s.add(
                AiopsAdminAuditEvent(
                    audit_id="AUD-000000000002",
                    action="api_key_revoked",
                    actor_id=None,
                    actor_role=None,
                    target_type="api_key",
                    target_id="KEY-TARGET0001",
                    details_json=None,
                )
            )
            s.commit()

            row1 = s.execute(
                select(AiopsAdminAuditEvent).where(AiopsAdminAuditEvent.audit_id == "AUD-000000000001")
            ).scalar_one()
            row2 = s.execute(
                select(AiopsAdminAuditEvent).where(AiopsAdminAuditEvent.audit_id == "AUD-000000000002")
            ).scalar_one()
            _assert(
                row1.action == "user_created"
                and row1.actor_id == "USR-AUDADMIN01"
                and row1.actor_role == "ADMIN"
                and row1.target_type == "user"
                and row1.target_id == "USR-TARGET0001"
                and row1.details_json == {"assigned_role": "ANALYST", "is_active": True}
                and row1.created_at is not None
                and row2.actor_id is None
                and row2.actor_role is None
                and row2.details_json is None,
                "AiopsAdminAuditEvent rows persist and retrieve cleanly with defaults and JSON metadata",
            )

            # Duplicate primary key rejected
            s.add(
                AiopsAdminAuditEvent(
                    audit_id="AUD-000000000001",
                    action="duplicate_test",
                    target_type="user",
                    target_id="USR-TARGET0001",
                )
            )
            dup_pk_failed = False
            try:
                s.commit()
            except IntegrityError:
                dup_pk_failed = True
                s.rollback()
            _assert(dup_pk_failed, "Primary key constraint rejects duplicate AiopsAdminAuditEvent.audit_id")

            # Deleting referenced user does not cascade-delete or fail against audit rows
            admin_user = s.execute(
                select(AiopsUser).where(AiopsUser.user_id == "USR-AUDADMIN01")
            ).scalar_one()
            s.delete(admin_user)
            s.commit()
            retained = s.execute(
                select(AiopsAdminAuditEvent).where(AiopsAdminAuditEvent.audit_id == "AUD-000000000001")
            ).scalar_one_or_none()
            _assert(
                retained is not None and retained.actor_id == "USR-AUDADMIN01",
                "Audit record survives actor deletion without foreign-key obstruction",
            )

    sql_002 = ECOMMERCE_ROOT / "migrations" / "002_stage_2_admin_audit_events.sql"
    _assert(sql_002.exists(), "Migration file 002_stage_2_admin_audit_events.sql exists")
    if sql_002.exists():
        text_002 = sql_002.read_text(encoding="utf-8")
        upper_002 = text_002.upper()
        _assert("BEGIN;" in upper_002 and "COMMIT;" in upper_002, "Migration 002 uses BEGIN/COMMIT transaction")
        _assert(
            "CREATE TABLE IF NOT EXISTS AIOPS_ADMIN_AUDIT_EVENTS" in upper_002,
            "Migration 002 uses idempotent CREATE TABLE IF NOT EXISTS aiops_admin_audit_events",
        )
        for col_sql in (
            "AUDIT_ID VARCHAR(64) PRIMARY KEY",
            "ACTION VARCHAR(64) NOT NULL",
            "ACTOR_ID VARCHAR(64) NULL",
            "ACTOR_ROLE VARCHAR(24) NULL",
            "TARGET_TYPE VARCHAR(32) NOT NULL",
            "TARGET_ID VARCHAR(64) NOT NULL",
            "DETAILS_JSON JSON NULL",
            "CREATED_AT TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        ):
            _assert(col_sql in upper_002, f"Migration 002 declares column: {col_sql}")
        for idx_sql in (
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_ADMIN_AUDIT_EVENTS_CREATED_AT",
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_ADMIN_AUDIT_EVENTS_ACTOR_ID",
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_ADMIN_AUDIT_EVENTS_TARGET_ID",
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_ADMIN_AUDIT_EVENTS_ACTION",
        ):
            _assert(idx_sql in upper_002, f"Migration 002 declares index: {idx_sql}")
        for forbidden in ("FOREIGN KEY", "REFERENCES", "DROP TABLE", "TRUNCATE", "DELETE FROM", "ALTER TABLE"):
            _assert(
                re.search(rf"\b{re.escape(forbidden)}\b", upper_002) is None,
                f"Migration 002 avoids forbidden/destructive clause: {forbidden}",
            )


def test_stage_3_log_monitoring_indexes_and_migration() -> None:
    print("\n[TEST] Stage 3.1 - AiopsLog monitoring indexes & migration 003 contract")
    col_names = set(AiopsLog.__table__.columns.keys())
    _assert(
        "trace_id" not in col_names and "idempotency_key" not in col_names,
        "AiopsLog schema adds no unapproved trace_id/idempotency_key columns",
    )

    model_indexes = {
        idx.name: [col.name for col in idx.columns]
        for idx in AiopsLog.__table__.indexes
    }
    expected_stage3_indexes = {
        "ix_aiops_logs_ingested_at": ["ingested_at"],
        "ix_aiops_logs_request_ts": ["request_id", "timestamp_utc"],
        "ix_aiops_logs_service_sev_ts": ["service", "severity", "timestamp_utc"],
    }
    expected_existing_indexes = {
        "ix_aiops_logs_timestamp_utc": ["timestamp_utc"],
        "ix_aiops_logs_severity": ["severity"],
        "ix_aiops_logs_service": ["service"],
        "ix_aiops_logs_path": ["path"],
        "ix_aiops_logs_ts_severity": ["timestamp_utc", "severity"],
        "ix_aiops_logs_service_ts": ["service", "timestamp_utc"],
        "ix_aiops_logs_path_ts": ["path", "timestamp_utc"],
    }
    for idx_name, idx_cols in {**expected_existing_indexes, **expected_stage3_indexes}.items():
        _assert(
            model_indexes.get(idx_name) == idx_cols,
            f"SQLAlchemy model defines {idx_name} on {idx_cols}",
        )

    non_unique_col_tuples = [
        tuple(col.name for col in idx.columns)
        for idx in AiopsLog.__table__.indexes
        if not idx.unique
    ]
    _assert(
        len(non_unique_col_tuples) == len(set(non_unique_col_tuples)),
        "AiopsLog defines no duplicate non-unique index column combinations",
    )

    engine = _new_isolated_sqlite_engine()
    try:
        AiopsBase.metadata.create_all(bind=engine, checkfirst=True)
        inspector = inspect(engine)
        _assert(inspector.has_table("aiops_logs"), "aiops_logs table created in fresh SQLite schema")

        sqlite_idx_by_name = {
            idx["name"]: idx["column_names"]
            for idx in inspector.get_indexes("aiops_logs")
        }
        for idx_name, idx_cols in expected_stage3_indexes.items():
            _assert(
                sqlite_idx_by_name.get(idx_name) == idx_cols,
                f"SQLite inspector verifies {idx_name} on {idx_cols}",
            )

        Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
        now = datetime.now(timezone.utc)
        with Session() as s:
            s.add_all(
                [
                    AiopsLog(
                        log_id="LOG-STAGE3-001",
                        timestamp_utc=now - timedelta(seconds=10),
                        ingested_at=now - timedelta(seconds=5),
                        source="cloud_api",
                        service="checkout-service",
                        severity="ERROR",
                        event="payment_timeout",
                        request_id="req-stage3-trace-01",
                        method="POST",
                        path="/orders",
                        status_code=504,
                        response_time_ms=1500.0,
                        error_type="TimeoutError",
                        message="Upstream timeout during checkout",
                        context={"attempt": 1},
                    ),
                    AiopsLog(
                        log_id="LOG-STAGE3-002",
                        timestamp_utc=now - timedelta(seconds=2),
                        ingested_at=now,
                        source="cloud_api",
                        service="checkout-service",
                        severity="INFO",
                        event="checkout_retry_ok",
                        request_id="req-stage3-trace-01",
                        method="POST",
                        path="/orders",
                        status_code=200,
                        response_time_ms=42.0,
                        message="Checkout retry succeeded",
                        context={"attempt": 2},
                    ),
                ]
            )
            s.commit()

            by_req = s.execute(
                select(AiopsLog)
                .where(AiopsLog.request_id == "req-stage3-trace-01")
                .order_by(AiopsLog.timestamp_utc.asc())
            ).scalars().all()
            by_svc_sev = s.execute(
                select(AiopsLog)
                .where(
                    AiopsLog.service == "checkout-service",
                    AiopsLog.severity == "ERROR",
                )
                .order_by(AiopsLog.timestamp_utc.desc())
            ).scalars().all()
            by_ingested = s.execute(
                select(AiopsLog).order_by(AiopsLog.ingested_at.desc())
            ).scalars().all()
            _assert(
                [row.log_id for row in by_req] == ["LOG-STAGE3-001", "LOG-STAGE3-002"]
                and [row.log_id for row in by_svc_sev] == ["LOG-STAGE3-001"]
                and [row.log_id for row in by_ingested] == ["LOG-STAGE3-002", "LOG-STAGE3-001"],
                "AiopsLog inserts and queries cleanly by request_id, service+severity+timestamp, and ingested_at",
            )
    finally:
        engine.dispose()

    sql_003 = ECOMMERCE_ROOT / "migrations" / "003_stage_3_log_monitoring_indexes.sql"
    _assert(sql_003.exists(), "Migration file 003_stage_3_log_monitoring_indexes.sql exists")
    if sql_003.exists():
        text_003 = sql_003.read_text(encoding="utf-8")
        sql_only_003 = re.sub(r"--[^\n]*", " ", text_003)
        normalized_003 = " ".join(sql_only_003.upper().split())
        _assert("BEGIN;" in normalized_003 and "COMMIT;" in normalized_003, "Migration 003 uses BEGIN/COMMIT transaction")
        for idx_stmt in (
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_LOGS_INGESTED_AT ON AIOPS_LOGS (INGESTED_AT);",
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_LOGS_REQUEST_TS ON AIOPS_LOGS (REQUEST_ID, TIMESTAMP_UTC);",
            "CREATE INDEX IF NOT EXISTS IX_AIOPS_LOGS_SERVICE_SEV_TS ON AIOPS_LOGS (SERVICE, SEVERITY, TIMESTAMP_UTC);",
        ):
            _assert(idx_stmt in normalized_003, f"Migration 003 contains DDL: {idx_stmt}")
        for forbidden in (
            "CREATE EXTENSION",
            "USING GIN",
            "PG_TRGM",
            "ADD COLUMN",
            "DROP",
            "TRUNCATE",
            "DELETE FROM",
            "ALTER TABLE",
        ):
            _assert(
                re.search(rf"\b{re.escape(forbidden)}\b", normalized_003) is None,
                f"Migration 003 avoids forbidden/destructive clause: {forbidden}",
            )


def run_all_tests() -> int:
    print("=" * 70)
    print("  STAGE B4.2.2 + 2.1 + 3.1 - AUTH, AUDIT & LOG INDEX TESTS")
    print("=" * 70)

    test_user_and_api_key_models()
    test_incident_event_actor_attribution_and_compatibility()
    test_migration_sql_contract()
    test_admin_audit_event_model_and_migration()
    test_stage_3_log_monitoring_indexes_and_migration()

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
