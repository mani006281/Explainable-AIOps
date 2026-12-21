"""
ecommerce-demo/scripts/test_auth_admin_service.py
================================================
Stage 2.2 isolated SQLite tests for user management, password workflows,
INGESTOR API-key provisioning, append-only admin audit logging, and
transactional rollback safeguards in `ecommerce-demo/app/auth.py`.

Safety:
* Uses ONLY isolated SQLite databases (in-memory StaticPool and temporary
  file-backed SQLite with `PRAGMA foreign_keys=ON`).
* Snapshots and restores `auth._active_engine`, `auth._SessionLocal`,
  `auth._tables_initialized`, and environment variables in `finally`.
* NEVER connects to, writes to, or executes migrations against `ecommerce_db`.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine, event, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import NullPool, StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.auth as auth
from app.incident_models import AiopsApiKey, AiopsUser


_passed = 0
_failed = 0
_failed_names: list[str] = []

_TEST_SECRET = "stage-2-2-admin-service-unit-test-secret-32+chars!"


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


def _attach_sqlite_fk_pragma(engine) -> None:
    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_conn, _connection_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _new_memory_sqlite_engine():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    _attach_sqlite_fk_pragma(engine)
    return engine


def _new_file_sqlite_engine(db_path: Path):
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )
    _attach_sqlite_fk_pragma(engine)
    return engine


@contextmanager
def _isolated_auth_env(overrides: dict[str, str | None]):
    keys = set(overrides.keys()) | {
        "APP_ENV",
        "AIOPS_AUTH_ENABLED",
        "AIOPS_AUTH_SECRET",
        "AIOPS_AUTH_TOKEN_TTL_MINUTES",
    }
    saved = {k: os.environ.get(k) for k in keys}
    try:
        if "APP_ENV" not in overrides:
            os.environ.pop("APP_ENV", None)
        for k, v in overrides.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextmanager
def _isolated_auth_store(custom_engine=None):
    engine = custom_engine if custom_engine is not None else _new_memory_sqlite_engine()
    owns_engine = custom_engine is None
    saved_state = None
    try:
        with auth._db_lock:
            saved_state = (
                auth._active_engine,
                auth._SessionLocal,
                auth._tables_initialized,
            )
        auth.configure_auth_store(engine)
        auth.init_auth_store()
        yield engine
    finally:
        if saved_state is not None:
            with auth._db_lock:
                (
                    auth._active_engine,
                    auth._SessionLocal,
                    auth._tables_initialized,
                ) = saved_state
        if owns_engine:
            engine.dispose()


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[tuple[str, dict]] = []

    def emit(self, record: logging.LogRecord) -> None:
        ctx = getattr(record, "context", None)
        self.records.append(
            (record.getMessage(), dict(ctx) if isinstance(ctx, dict) else {})
        )


def test_user_listing_retrieval_profile_and_role_guards() -> None:
    print("\n[1-6] User listing, retrieval, serialization, role & last-admin guards")
    with _isolated_auth_store():
        admin_pw = "PrimaryAdmin!2026"
        admin2_pw = "SecondAdmin!2026"
        analyst_pw = "PrimaryAnalyst!2026"
        viewer_pw = "PrimaryViewer!2026"

        admin1 = auth.create_user("admin_one", "Admin One", admin_pw, "ADMIN")
        admin2 = auth.create_user(
            "admin_two",
            "Admin Two",
            admin2_pw,
            "ADMIN",
            actor_id=admin1["user_id"],
            actor_role="ADMIN",
        )
        analyst = auth.create_user(
            "analyst_one",
            "Analyst One",
            analyst_pw,
            "ANALYST",
            actor={"user_id": admin1["user_id"], "role": "ADMIN"},
        )
        viewer = auth.create_user(
            "viewer_one",
            "Viewer One",
            viewer_pw,
            "VIEWER",
            is_active=False,
            actor_id=admin1["user_id"],
            actor_role="ADMIN",
        )

        # Listing and retrieval
        all_users = auth.list_users()
        active_users = auth.list_users(include_inactive=False)
        admins_only = auth.list_users(role="admin")
        paged = auth.list_users(limit=2, offset=1)
        _assert(
            len(all_users) == 4
            and len(active_users) == 3
            and len(admins_only) == 2
            and len(paged) == 2
            and all("password_hash" not in u for u in all_users),
            "list_users filters safely by active/role/pagination without exposing password_hash",
        )

        fetched = auth.get_user_by_id(analyst["user_id"])
        _assert(
            fetched["user_id"] == analyst["user_id"]
            and fetched["username"] == "analyst_one"
            and "password_hash" not in fetched,
            "get_user_by_id returns safe serialized user",
        )

        not_found_raised = False
        try:
            auth.get_user_by_id("USR-doesnotexist01")
        except auth.UserNotFoundError:
            not_found_raised = True
        _assert(not_found_raised, "get_user_by_id raises UserNotFoundError for unknown ID")

        # Profile updates
        updated_profile = auth.update_user_profile(
            analyst["user_id"],
            display_name="  Analyst One Updated  ",
            actor_id=admin1["user_id"],
            actor_role="ADMIN",
        )
        _assert(
            updated_profile["display_name"] == "Analyst One Updated"
            and "password_hash" not in updated_profile,
            "update_user_profile updates trimmed display_name",
        )

        empty_profile_failed = False
        try:
            auth.update_user_profile(analyst["user_id"], display_name="   ")
        except ValueError:
            empty_profile_failed = True
        _assert(empty_profile_failed, "update_user_profile rejects empty display_name")

        no_fields_failed = False
        try:
            auth.update_user_profile(analyst["user_id"])
        except ValueError:
            no_fields_failed = True
        _assert(no_fields_failed, "update_user_profile requires at least one permitted field")

        # Invalid roles rejected cleanly
        for bad_role in ("INGESTOR", "SUPERUSER", "", "owner"):
            invalid_role_failed = False
            try:
                auth.update_user_role(analyst["user_id"], bad_role)
            except auth.InvalidRoleError:
                invalid_role_failed = True
            _assert(invalid_role_failed, f"update_user_role rejects invalid role {bad_role!r}")

        # Self-demotion and self-deactivation blocked
        admin1_principal = auth.AuthenticatedPrincipal(
            principal_type="user",
            actor_id=admin1["user_id"],
            username=admin1["username"],
            display_name=admin1["display_name"],
            role="ADMIN",
            token_version=admin1["token_version"],
        )

        self_demote_blocked = False
        try:
            auth.update_user_role(admin1["user_id"], "ANALYST", actor=admin1_principal)
        except auth.SelfActionNotAllowedError:
            self_demote_blocked = True
        _assert(self_demote_blocked, "Self-demotion raises SelfActionNotAllowedError")

        self_deactivate_blocked = False
        try:
            auth.set_user_active(admin1["user_id"], False, actor=admin1_principal)
        except auth.SelfActionNotAllowedError:
            self_deactivate_blocked = True
        _assert(self_deactivate_blocked, "Self-deactivation raises SelfActionNotAllowedError")

        # Demoting another active ADMIN succeeds while admin1 remains active
        demoted_admin2 = auth.update_user_role(
            admin2["user_id"], "ANALYST", actor=admin1_principal
        )
        _assert(
            demoted_admin2["role"] == "ANALYST",
            "Admin can demote another ADMIN when at least one active ADMIN remains",
        )

        # Last-active-ADMIN protection (both demotion and deactivation blocked)
        last_demote_blocked = False
        try:
            auth.update_user_role(admin1["user_id"], "VIEWER")
        except auth.LastAdminProtectionError:
            last_demote_blocked = True
        _assert(last_demote_blocked, "Demoting last active ADMIN raises LastAdminProtectionError")

        last_deactivate_blocked = False
        try:
            auth.set_user_active(admin1["user_id"], False)
        except auth.LastAdminProtectionError:
            last_deactivate_blocked = True
        _assert(
            last_deactivate_blocked,
            "Deactivating last active ADMIN raises LastAdminProtectionError",
        )

        # Inactive ADMIN does not count as active ADMIN, and can be demoted safely
        inactive_admin = auth.create_user(
            "inactive_admin",
            "Inactive Admin",
            "InactiveAdmin!2026",
            "ADMIN",
            is_active=False,
        )
        last_still_blocked = False
        try:
            auth.set_user_active(admin1["user_id"], False)
        except auth.LastAdminProtectionError:
            last_still_blocked = True
        _assert(
            last_still_blocked,
            "Inactive ADMIN does not bypass last-active-ADMIN protection",
        )
        demoted_inactive = auth.update_user_role(
            inactive_admin["user_id"], "VIEWER", actor=admin1_principal
        )
        _assert(
            demoted_inactive["role"] == "VIEWER",
            "Already-inactive ADMIN can be demoted without affecting active ADMIN count",
        )

        # Viewer remains inactive and unverified fields stay accurate
        _assert(
            auth.get_user_by_id(viewer["user_id"])["is_active"] is False,
            "Inactive user account state persisted",
        )

        # Locking query construction for PostgreSQL READ COMMITTED
        # (Note: SQLite ignores FOR UPDATE and does not provide PostgreSQL row locking.)
        pg_lock_sql = str(
            auth._build_active_admin_lock_query().compile(dialect=postgresql.dialect())
        )
        _assert(
            "FOR UPDATE" in pg_lock_sql.upper()
            and "ORDER BY AIOPS_USERS.ID ASC" in pg_lock_sql.upper()
            and "AIOPS_USERS.ROLE =" in pg_lock_sql.upper()
            and "AIOPS_USERS.IS_ACTIVE IS TRUE" in pg_lock_sql.upper(),
            "_build_active_admin_lock_query() emits deterministic ORDER BY id ASC ... FOR UPDATE for PostgreSQL",
            pg_lock_sql,
        )


def test_actor_authorization_and_pagination_boundaries() -> None:
    print("\n[6b] Service-layer actor authorization, incomplete actors & pagination boundaries")
    with _isolated_auth_store():
        admin = auth.create_user("authz_admin", "Authz Admin", "AuthzAdmin!2026", "ADMIN")
        analyst = auth.create_user("authz_analyst", "Authz Analyst", "AuthzAnalyst!2026", "ANALYST")
        viewer = auth.create_user("authz_viewer", "Authz Viewer", "AuthzViewer!2026", "VIEWER")

        # Incomplete actor dictionaries rejected
        for bad_actor in ({}, {"user_id": admin["user_id"]}, {"role": "ADMIN"}, {"actor_id": "", "role": "ADMIN"}):
            bad_dict_failed = False
            try:
                auth.update_user_role(analyst["user_id"], "VIEWER", actor=bad_actor)
            except ValueError:
                bad_dict_failed = True
            _assert(bad_dict_failed, f"Incomplete actor dict {bad_actor!r} rejected")

        # Unpaired actor_id / actor_role rejected (prevents bypassing ADMIN checks by omitting role)
        for op_name, op_fn in (
            ("reset_user_password(no role)", lambda: auth.reset_user_password(viewer["user_id"], "NewValidPass!2026", actor_id=analyst["user_id"])),
            ("reset_user_password(no id)", lambda: auth.reset_user_password(viewer["user_id"], "NewValidPass!2026", actor_role="ADMIN")),
            ("create_user(no role)", lambda: auth.create_user("unpaired_u", "Unpaired", "NewValidPass!2026", "VIEWER", actor_id=admin["user_id"])),
            ("update_user_profile(no role)", lambda: auth.update_user_profile(viewer["user_id"], display_name="X", actor_id=admin["user_id"])),
            ("update_user_role(no role)", lambda: auth.update_user_role(viewer["user_id"], "ANALYST", actor_id=admin["user_id"])),
            ("set_user_active(no role)", lambda: auth.set_user_active(viewer["user_id"], False, actor_id=admin["user_id"])),
            ("create_api_key(no role)", lambda: auth.create_api_key("unpaired-key", actor_id=admin["user_id"])),
            ("revoke_api_key(no role)", lambda: auth.revoke_api_key("KEY-nonexistent01", actor_id=admin["user_id"])),
            ("change_user_password(no role)", lambda: auth.change_user_password(viewer["user_id"], "AuthzViewer!2026", "NewValidPass!2026", actor_id=viewer["user_id"])),
            ("record_admin_audit_event(no role)", lambda: auth.record_admin_audit_event(action="test_ev", target_type="user", target_id=viewer["user_id"], actor_id=admin["user_id"])),
        ):
            unpaired_failed = False
            try:
                op_fn()
            except ValueError:
                unpaired_failed = True
            _assert(unpaired_failed, f"Unpaired actor rejected in {op_name}")

        # Non-ADMIN actors (ANALYST, VIEWER, INGESTOR) rejected on admin-only write operations
        for non_admin_role, non_admin_id in (("ANALYST", analyst["user_id"]), ("VIEWER", viewer["user_id"])):
            for op_name, op_fn in (
                ("create_user", lambda r=non_admin_role, i=non_admin_id: auth.create_user("blocked_u", "Blocked", "NewValidPass!2026", "VIEWER", actor_id=i, actor_role=r)),
                ("update_user_profile", lambda r=non_admin_role, i=non_admin_id: auth.update_user_profile(viewer["user_id"], display_name="Blocked", actor_id=i, actor_role=r)),
                ("update_user_role", lambda r=non_admin_role, i=non_admin_id: auth.update_user_role(viewer["user_id"], "ANALYST", actor_id=i, actor_role=r)),
                ("set_user_active", lambda r=non_admin_role, i=non_admin_id: auth.set_user_active(viewer["user_id"], False, actor_id=i, actor_role=r)),
                ("reset_user_password", lambda r=non_admin_role, i=non_admin_id: auth.reset_user_password(viewer["user_id"], "NewValidPass!2026", actor_id=i, actor_role=r)),
                ("create_api_key", lambda r=non_admin_role, i=non_admin_id: auth.create_api_key("blocked-key", actor_id=i, actor_role=r)),
                ("revoke_api_key", lambda r=non_admin_role, i=non_admin_id: auth.revoke_api_key("KEY-missing000001", actor_id=i, actor_role=r)),
            ):
                role_denied = False
                try:
                    op_fn()
                except auth.InsufficientRoleError:
                    role_denied = True
                _assert(role_denied, f"{non_admin_role} actor denied on {op_name}")

        ingestor_denied = False
        try:
            auth.create_api_key("ingestor-key", actor_id="KEY-ingestor0001", actor_role="INGESTOR")
        except auth.InvalidRoleError:
            ingestor_denied = True
        _assert(ingestor_denied, "INGESTOR role rejected on admin create_api_key")

        # Stale ADMIN actor dict/principal rejected after DB demotion or deactivation
        stale_admin_principal = auth.AuthenticatedPrincipal(
            principal_type="user",
            actor_id=analyst["user_id"],
            username=analyst["username"],
            display_name=analyst["display_name"],
            role="ADMIN",
            token_version=1,
        )
        stale_rejected = False
        try:
            auth.reset_user_password(
                viewer["user_id"],
                "StalePrincipalReset!2026",
                actor=stale_admin_principal,
            )
        except auth.InsufficientRoleError:
            stale_rejected = True
        _assert(stale_rejected, "Stale ADMIN principal rejected against live non-ADMIN DB role")

        # Omitted actor remains allowed only for trusted internal/system calls and records NULL actor
        sys_user = auth.create_user("sys_created_u", "Sys User", "SysUserPass!2026", "VIEWER")
        sys_events = auth.list_admin_audit_events(target_id=sys_user["user_id"])
        _assert(
            len(sys_events) == 1
            and sys_events[0]["actor_id"] is None
            and sys_events[0]["actor_role"] is None,
            "Omitted actor internal call records actor_id=None and actor_role=None (not ADMIN)",
        )

        # Pagination boundaries (zero, excessive, negative, boolean, string)
        for bad_limit in (0, -1, auth.MAX_ADMIN_LIST_LIMIT + 1, True, False, "10"):
            for list_name, list_fn in (
                ("list_users", lambda bl=bad_limit: auth.list_users(limit=bl)),
                ("list_api_keys", lambda bl=bad_limit: auth.list_api_keys(limit=bl)),
                ("list_admin_audit_events", lambda bl=bad_limit: auth.list_admin_audit_events(limit=bl)),
            ):
                bad_lim_failed = False
                try:
                    list_fn()
                except ValueError:
                    bad_lim_failed = True
                _assert(bad_lim_failed, f"{list_name} rejects invalid limit={bad_limit!r}")

        for bad_offset in (-1, auth.MAX_ADMIN_LIST_OFFSET + 1, True, False, "0"):
            for list_name, list_fn in (
                ("list_users", lambda bo=bad_offset: auth.list_users(offset=bo)),
                ("list_api_keys", lambda bo=bad_offset: auth.list_api_keys(offset=bo)),
                ("list_admin_audit_events", lambda bo=bad_offset: auth.list_admin_audit_events(offset=bo)),
            ):
                bad_off_failed = False
                try:
                    list_fn()
                except ValueError:
                    bad_off_failed = True
                _assert(bad_off_failed, f"{list_name} rejects invalid offset={bad_offset!r}")


def test_passwords_token_invalidation_and_reactivation() -> None:
    print("\n[7-10] Password change/reset, min-12 enforcement, legacy hash compat & deactivation")
    handler = _MemoryLogHandler()
    auth.logger.addHandler(handler)
    try:
        with _isolated_auth_store(), _isolated_auth_env(
            {"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": _TEST_SECRET}
        ):
            admin = auth.create_user("pw_admin", "PW Admin", "AdminPassword!2026", "ADMIN")
            op = auth.create_user("pw_operator", "PW Operator", "Exact12Chars", "ANALYST")
            _assert(
                op["token_version"] == 1,
                "12-character boundary password accepted in create_user",
            )

            # Enforce >= 12 characters on create, change, and reset
            for short_pw in ("11chars!Abc", "short", "   "):
                c_fail = False
                try:
                    auth.create_user("short_u", "Short U", short_pw, "VIEWER")
                except auth.InvalidPasswordError:
                    c_fail = True
                _assert(c_fail, f"create_user rejects short password (len={len(short_pw)})")

                chg_fail = False
                try:
                    auth.change_user_password(op["user_id"], "Exact12Chars", short_pw)
                except auth.InvalidPasswordError:
                    chg_fail = True
                _assert(
                    chg_fail,
                    f"change_user_password rejects short new password (len={len(short_pw)})",
                )

                rst_fail = False
                try:
                    auth.reset_user_password(
                        op["user_id"],
                        short_pw,
                        actor_id=admin["user_id"],
                        actor_role="ADMIN",
                    )
                except auth.InvalidPasswordError:
                    rst_fail = True
                _assert(
                    rst_fail,
                    f"reset_user_password rejects short new password (len={len(short_pw)})",
                )

            # Enforce <= 128 characters on create, change, and reset
            oversized_pw = "A" * 129
            for op_label, over_fn in (
                ("create_user", lambda: auth.create_user("over_u", "Over U", oversized_pw, "VIEWER")),
                ("change_user_password", lambda: auth.change_user_password(op["user_id"], "Exact12Chars", oversized_pw)),
                ("reset_user_password", lambda: auth.reset_user_password(op["user_id"], oversized_pw, actor_id=admin["user_id"], actor_role="ADMIN")),
            ):
                over_failed = False
                try:
                    over_fn()
                except auth.InvalidPasswordError:
                    over_failed = True
                _assert(over_failed, f"{op_label} rejects >128-char password")

            # Reject changing another user's password
            other_actor_pw_fail = False
            try:
                auth.change_user_password(
                    op["user_id"],
                    "Exact12Chars",
                    "AnotherStrongPass!2026",
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )
            except auth.InsufficientRoleError:
                other_actor_pw_fail = True
            _assert(other_actor_pw_fail, "change_user_password rejects another user's actor_id")

            # Wrong current password rejected
            wrong_cur_failed = False
            try:
                auth.change_user_password(
                    op["user_id"],
                    "WrongCurrentPass",
                    "NewStrongPassword!1",
                )
            except auth.InvalidCredentialsError:
                wrong_cur_failed = True
            _assert(wrong_cur_failed, "change_user_password rejects incorrect current password")

            # Issue JWT before password change
            op_tok_v1 = auth.create_access_token(op)["access_token"]
            _assert(
                auth.verify_bearer_token(op_tok_v1).token_version == 1,
                "Pre-change JWT verifies while token_version == 1",
            )

            # Successful password change increments token_version & invalidates old JWT
            new_pw_1 = "RotatedOperatorPass!2026"
            changed = auth.change_user_password(
                op["user_id"],
                "Exact12Chars",
                new_pw_1,
                actor_id=op["user_id"],
                actor_role="ANALYST",
            )
            old_tok_revoked = False
            try:
                auth.verify_bearer_token(op_tok_v1)
            except auth.InvalidTokenError:
                old_tok_revoked = True
            _assert(
                changed["token_version"] == 2
                and old_tok_revoked
                and auth.authenticate_user("pw_operator", new_pw_1).token_version == 2,
                "change_user_password increments token_version, revokes old JWT, and accepts new password",
            )

            # Non-admin actor cannot reset another user's password
            non_admin_reset_blocked = False
            try:
                auth.reset_user_password(
                    op["user_id"],
                    "UnauthorizedReset!2026",
                    actor_id=op["user_id"],
                    actor_role="ANALYST",
                )
            except auth.InsufficientRoleError:
                non_admin_reset_blocked = True
            _assert(non_admin_reset_blocked, "Non-ADMIN actor blocked from reset_user_password")

            # Admin reset increments token_version & invalidates v2 JWT
            op_tok_v2 = auth.create_access_token(changed)["access_token"]
            reset_pw = "AdminResetPassword!2026"
            after_reset = auth.reset_user_password(
                op["user_id"],
                reset_pw,
                actor_id=admin["user_id"],
                actor_role="ADMIN",
            )
            v2_revoked = False
            try:
                auth.verify_bearer_token(op_tok_v2)
            except auth.InvalidTokenError:
                v2_revoked = True
            old_pw_fails = False
            try:
                auth.authenticate_user("pw_operator", new_pw_1)
            except auth.InvalidCredentialsError:
                old_pw_fails = True
            _assert(
                after_reset["token_version"] == 3
                and v2_revoked
                and old_pw_fails
                and auth.authenticate_user("pw_operator", reset_pw).token_version == 3,
                "reset_user_password bumps token_version, invalidates JWT, and updates password",
            )

            # Legacy hash compatibility (<12-char existing hash can verify and upgrade)
            legacy_short_pw = "Legacy8!"
            legacy_hash = auth.hash_password(legacy_short_pw)
            with auth._open_session() as s:
                s.add(
                    AiopsUser(
                        user_id="USR-LEGACY000001",
                        username="legacy_op",
                        display_name="Legacy Operator",
                        password_hash=legacy_hash,
                        role="VIEWER",
                        is_active=True,
                        token_version=1,
                    )
                )
                s.commit()

            _assert(
                auth.authenticate_user("legacy_op", legacy_short_pw).actor_id
                == "USR-LEGACY000001",
                "Existing legacy short-password Argon2id hash still verifies on login",
            )
            upgraded_legacy = auth.change_user_password(
                "USR-LEGACY000001",
                legacy_short_pw,
                "UpgradedStrongPass!2026",
            )
            _assert(
                upgraded_legacy["token_version"] == 2
                and auth.authenticate_user("legacy_op", "UpgradedStrongPass!2026").token_version
                == 2,
                "Legacy user can verify current short password and upgrade to >=12 char password",
            )

            # Deactivation invalidates JWT and reactivation does NOT restore old token
            op_tok_v3 = auth.create_access_token(after_reset)["access_token"]
            deactivated = auth.set_user_active(
                op["user_id"],
                False,
                actor_id=admin["user_id"],
                actor_role="ADMIN",
            )
            deact_rejected = False
            try:
                auth.verify_bearer_token(op_tok_v3)
            except auth.InactiveAccountError:
                deact_rejected = True
            inactive_pw_change_rejected = False
            try:
                auth.change_user_password(
                    op["user_id"],
                    reset_pw,
                    "InactiveChangePass!2026",
                    actor_id=op["user_id"],
                    actor_role="ANALYST",
                )
            except auth.InactiveAccountError:
                inactive_pw_change_rejected = True
            _assert(
                deactivated["is_active"] is False
                and deactivated["token_version"] == 4
                and deact_rejected
                and inactive_pw_change_rejected,
                "Deactivation increments token_version, invalidates JWT, and blocks change_user_password",
            )

            reactivated = auth.set_user_active(
                op["user_id"],
                True,
                actor_id=admin["user_id"],
                actor_role="ADMIN",
            )
            old_still_revoked = False
            try:
                auth.verify_bearer_token(op_tok_v3)
            except auth.InvalidTokenError:
                old_still_revoked = True
            op_tok_v4 = auth.create_access_token(reactivated)["access_token"]
            _assert(
                reactivated["is_active"] is True
                and reactivated["token_version"] == 4
                and old_still_revoked
                and auth.verify_bearer_token(op_tok_v4).token_version == 4,
                "Reactivation preserves bumped token_version and never restores pre-deactivation JWTs",
            )

            # Confirm zero password/hash/JWT leakage in logs
            secret_material = (
                "Exact12Chars",
                new_pw_1,
                reset_pw,
                legacy_short_pw,
                "UpgradedStrongPass!2026",
                "$argon2id$",
                op_tok_v1,
                op_tok_v2,
                op_tok_v3,
                op_tok_v4,
            )
            leaked = any(
                needle in msg or needle in str(ctx)
                for msg, ctx in handler.records
                for needle in secret_material
            )
            _assert(
                not leaked,
                "Passwords, Argon2id hashes, and JWT strings never appear in auth logs",
            )
    finally:
        auth.logger.removeHandler(handler)


def test_api_key_provisioning_listing_expiry_and_revocation() -> None:
    print("\n[11-12] API-key provisioning, one-time raw key, expiry validation, listing & revocation")
    handler = _MemoryLogHandler()
    auth.logger.addHandler(handler)
    try:
        with _isolated_auth_store():
            admin = auth.create_user("key_admin", "Key Admin", "KeyAdminPass!2026", "ADMIN")
            future_exp = datetime.now(timezone.utc) + timedelta(days=30)

            created = auth.create_api_key(
                "prod-shipper-1",
                expires_at=future_exp,
                actor_id=admin["user_id"],
                actor_role="ADMIN",
            )
            raw_key = created.get("api_key", "")
            _assert(
                created["key_id"].startswith("KEY-")
                and created["role"] == "INGESTOR"
                and created["created_by"] == admin["user_id"]
                and raw_key.startswith(created["key_prefix"] + ".")
                and "key_hash" not in created,
                "create_api_key provisions INGESTOR key and returns raw api_key once",
            )

            # Verify stored hash vs prefix
            with auth._open_session() as s:
                db_key = s.execute(
                    select(AiopsApiKey).where(AiopsApiKey.key_id == created["key_id"])
                ).scalar_one()
                _assert(
                    db_key.key_hash.startswith("sha256:")
                    and raw_key not in db_key.key_hash
                    and db_key.key_prefix == created["key_prefix"],
                    "Stored API key retains only SHA-256 hash and key_prefix",
                )

            # Listing and single retrieval never expose raw key or hash
            listed = auth.list_api_keys()
            fetched = auth.get_api_key_by_id(created["key_id"])
            _assert(
                len(listed) == 1
                and "api_key" not in listed[0]
                and "key_hash" not in listed[0]
                and "api_key" not in fetched
                and "key_hash" not in fetched
                and raw_key not in json.dumps(listed)
                and raw_key not in json.dumps(fetched),
                "list_api_keys and get_api_key_by_id never expose raw api_key or key_hash",
            )

            missing_key_err = False
            try:
                auth.get_api_key_by_id("KEY-missing000001")
            except auth.ApiKeyNotFoundError:
                missing_key_err = True
            _assert(missing_key_err, "get_api_key_by_id raises ApiKeyNotFoundError for unknown ID")

            # Already-expired or past timestamps rejected in create_api_key
            for bad_exp in (
                datetime.now(timezone.utc) - timedelta(seconds=1),
                datetime.now(timezone.utc),
            ):
                exp_rejected = False
                try:
                    auth.create_api_key(
                        "expired-new-key",
                        expires_at=bad_exp,
                        actor_id=admin["user_id"],
                        actor_role="ADMIN",
                    )
                except ValueError:
                    exp_rejected = True
                _assert(exp_rejected, "create_api_key rejects already-expired expires_at timestamp")

            # Authentication works before revocation, fails after revocation
            _assert(
                auth.authenticate_api_key(raw_key).actor_id == created["key_id"],
                "Provisioned API key authenticates as INGESTOR",
            )
            _assert(
                auth.revoke_api_key(
                    created["key_id"],
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )
                is True,
                "revoke_api_key returns True for existing key",
            )
            _assert(
                auth.revoke_api_key("KEY-missing000001") is False,
                "revoke_api_key returns False for missing key_id",
            )
            _assert(
                len(auth.list_api_keys(include_inactive=False)) == 0
                and auth.get_api_key_by_id(created["key_id"])["is_active"] is False,
                "Revoked API key filtered when include_inactive=False",
            )

            revoked_rejected = False
            try:
                auth.authenticate_api_key(raw_key)
            except auth.InvalidCredentialsError:
                revoked_rejected = True
            _assert(revoked_rejected, "Revoked API key rejected by authenticate_api_key")

            raw_leaked = any(
                raw_key in msg or raw_key in str(ctx) for msg, ctx in handler.records
            )
            _assert(not raw_leaked, "Raw provisioned API key never written to auth logs")
    finally:
        auth.logger.removeHandler(handler)


def test_audit_sanitization_retention_and_rollback_safety() -> None:
    print("\n[13-16] Audit sanitization, append-only retention on file SQLite, & transaction rollbacks")
    with tempfile.TemporaryDirectory(prefix="aiops_stage_2_2_") as tmpdir:
        db_path = Path(tmpdir) / "stage_2_2_audit.db"
        file_engine = _new_file_sqlite_engine(db_path)
        try:
            with _isolated_auth_store(file_engine):
                admin = auth.create_user("audit_adm", "Audit Admin", "AuditAdmin!2026", "ADMIN")
                target = auth.create_user(
                    "audit_target",
                    "Audit Target",
                    "AuditTarget!2026",
                    "VIEWER",
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )
                auth.update_user_role(
                    target["user_id"],
                    "ANALYST",
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )
                auth.reset_user_password(
                    target["user_id"],
                    "ResetAuditTarget!2026",
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )
                key_res = auth.create_api_key(
                    "audit-shipper",
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )
                raw_api_key = key_res["api_key"]
                auth.revoke_api_key(
                    key_res["key_id"],
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )

                # Metadata sanitization test (including expanded sensitive keys & punctuation-ending secrets)
                fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJVU1ItMTIzIn0.sig-ending-dash-"
                hyphen_api_key = "ak_1234abcd.urlsafeSecretValueWithTrailing-"
                fake_hash = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$hashvalue"
                recorded = auth.record_admin_audit_event(
                    action="custom_policy_check",
                    target_type="user",
                    target_id=target["user_id"],
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                    details={
                        "password": "PlaintextPassword123!",
                        "password_plain": "PlaintextPassword234!",
                        "passphrase": "MySecretPassphrase!",
                        "password_hash": fake_hash,
                        "api_key": raw_api_key,
                        "key_hash": "sha256:" + ("a" * 64),
                        "jwt": fake_jwt,
                        "authorization": f"Bearer {fake_jwt}",
                        "auth_header": "X-Custom-Auth-Secret",
                        "secret": "super-secret-value",
                        "secret_key": "hmac-secret-key-val",
                        "private_key": "pem-private-key-val",
                        "token_version": 2,
                        "previous_token_version": 1,
                        "key_prefix": "ak_1234abcd",
                        "reason": "operator_rotation",
                        "note": (
                            f"Attempted with Bearer {fake_jwt} and {hyphen_api_key} "
                            f"and {fake_jwt}"
                        ),
                        "trailing_key_note": f"end={hyphen_api_key}",
                        "nested": {
                            "current_password": "OldPassword123!",
                            "secret_key": "nested-secret-key",
                            "new_token_version": 3,
                            "safe_flag": True,
                        },
                    },
                )
                serialized_dump = json.dumps(recorded)
                _assert(
                    "PlaintextPassword123!" not in serialized_dump
                    and "PlaintextPassword234!" not in serialized_dump
                    and "MySecretPassphrase!" not in serialized_dump
                    and "OldPassword123!" not in serialized_dump
                    and fake_hash not in serialized_dump
                    and raw_api_key not in serialized_dump
                    and hyphen_api_key not in serialized_dump
                    and fake_jwt not in serialized_dump
                    and "super-secret-value" not in serialized_dump
                    and "hmac-secret-key-val" not in serialized_dump
                    and "pem-private-key-val" not in serialized_dump
                    and "X-Custom-Auth-Secret" not in serialized_dump
                    and "nested-secret-key" not in serialized_dump
                    and ("a" * 64) not in serialized_dump
                    and recorded["details"].get("token_version") == 2
                    and recorded["details"].get("previous_token_version") == 1
                    and recorded["details"].get("key_prefix") == "ak_1234abcd"
                    and recorded["details"].get("reason") == "operator_rotation"
                    and recorded["details"].get("nested")
                    == {"new_token_version": 3, "safe_flag": True}
                    and recorded["details"].get("trailing_key_note") == "end=[REDACTED]"
                    and recorded["details"].get("note")
                    == "Attempted with [REDACTED] and [REDACTED] and [REDACTED]",
                    "Audit metadata drops expanded sensitive keys, redacts punctuation-ending secrets, and preserves safe metadata",
                )

                # Invalid created_at types rejected in append_admin_audit_event
                for bad_ts in ("2026-12-19T00:00:00Z", 1700000000, date(2026, 12, 19)):
                    bad_ts_failed = False
                    try:
                        with auth._open_session() as s:
                            auth.append_admin_audit_event(
                                s,
                                action="ts_check",
                                target_type="user",
                                target_id=target["user_id"],
                                created_at=bad_ts,
                            )
                    except ValueError:
                        bad_ts_failed = True
                    _assert(
                        bad_ts_failed,
                        f"append_admin_audit_event rejects invalid created_at type {type(bad_ts).__name__}",
                    )

                # Audit filtering by action, target_type, target_id, and actor_id
                filtered_events = auth.list_admin_audit_events(
                    action="user_role_changed",
                    target_type="user",
                    target_id=target["user_id"],
                    actor_id=admin["user_id"],
                )
                _assert(
                    len(filtered_events) == 1
                    and filtered_events[0]["action"] == "user_role_changed"
                    and filtered_events[0]["target_id"] == target["user_id"],
                    "list_admin_audit_events filters cleanly by action, target_type, target_id, and actor_id",
                )

                # Append-only surface check
                _assert(
                    not hasattr(auth, "delete_admin_audit_event")
                    and not hasattr(auth, "update_admin_audit_event"),
                    "Auth service exposes no update/delete operations on admin audit trail",
                )

                # Create an active key before rollback tests so revoke_api_key rollback can be exercised
                active_key_res = auth.create_api_key(
                    "rollback-revoke-shipper",
                    actor_id=admin["user_id"],
                    actor_role="ADMIN",
                )

                # Transaction rollback tests
                events_before = auth.list_admin_audit_events(limit=500)
                before_count = len(events_before)

                # 1) Duplicate username rollback vs unrelated IntegrityError mapping
                dup_failed = False
                try:
                    auth.create_user(
                        "audit_target",
                        "Dup Target",
                        "DupTargetPass!2026",
                        "VIEWER",
                        actor_id=admin["user_id"],
                        actor_role="ADMIN",
                    )
                except auth.DuplicateUsernameError:
                    dup_failed = True
                _assert(
                    dup_failed and len(auth.list_admin_audit_events(limit=500)) == before_count,
                    "Failed duplicate create_user rolls back audit row cleanly",
                )

                with patch.object(
                    auth,
                    "append_admin_audit_event",
                    side_effect=IntegrityError("INSERT", {}, Exception("ck_other_constraint failed")),
                ):
                    unrelated_integrity_mapped = False
                    try:
                        auth.create_user(
                            "unrelated_int_u",
                            "Unrelated Int",
                            "UnrelatedPass!2026",
                            "VIEWER",
                            actor_id=admin["user_id"],
                            actor_role="ADMIN",
                        )
                    except auth.AuthDatabaseError:
                        unrelated_integrity_mapped = True
                    _assert(
                        unrelated_integrity_mapped
                        and auth.list_users(role="VIEWER") is not None
                        and all(u["username"] != "unrelated_int_u" for u in auth.list_users())
                        and len(auth.list_admin_audit_events(limit=500)) == before_count,
                        "Unrelated IntegrityError in create_user maps to AuthDatabaseError (not DuplicateUsernameError) and rolls back",
                    )

                # 2) Simulated audit write failure rolls back profile/role/status/password/key mutations
                with patch.object(
                    auth,
                    "append_admin_audit_event",
                    side_effect=RuntimeError("simulated audit failure"),
                ):
                    for fn_label, op_call in (
                        (
                            "update_user_profile",
                            lambda: auth.update_user_profile(
                                target["user_id"],
                                display_name="Rolled Back Profile",
                                actor_id=admin["user_id"],
                                actor_role="ADMIN",
                            ),
                        ),
                        (
                            "update_user_role",
                            lambda: auth.update_user_role(
                                target["user_id"],
                                "VIEWER",
                                actor_id=admin["user_id"],
                                actor_role="ADMIN",
                            ),
                        ),
                        (
                            "set_user_active",
                            lambda: auth.set_user_active(
                                target["user_id"],
                                False,
                                actor_id=admin["user_id"],
                                actor_role="ADMIN",
                            ),
                        ),
                        (
                            "change_user_password",
                            lambda: auth.change_user_password(
                                target["user_id"],
                                "ResetAuditTarget!2026",
                                "RolledBackSelfPw!2026",
                                actor_id=target["user_id"],
                                actor_role="ANALYST",
                            ),
                        ),
                        (
                            "reset_user_password",
                            lambda: auth.reset_user_password(
                                target["user_id"],
                                "RolledBackPassword!2026",
                                actor_id=admin["user_id"],
                                actor_role="ADMIN",
                            ),
                        ),
                        (
                            "create_api_key",
                            lambda: auth.create_api_key(
                                "rolled-back-key",
                                actor_id=admin["user_id"],
                                actor_role="ADMIN",
                            ),
                        ),
                        (
                            "revoke_api_key",
                            lambda: auth.revoke_api_key(
                                active_key_res["key_id"],
                                actor_id=admin["user_id"],
                                actor_role="ADMIN",
                            ),
                        ),
                    ):
                        op_failed = False
                        try:
                            op_call()
                        except RuntimeError:
                            op_failed = True
                        _assert(op_failed, f"{fn_label} propagates transaction failure cleanly")

                after_rollback_target = auth.get_user_by_id(target["user_id"])
                _assert(
                    after_rollback_target["display_name"] == "Audit Target"
                    and after_rollback_target["role"] == "ANALYST"
                    and after_rollback_target["is_active"] is True
                    and after_rollback_target["token_version"] == 2
                    and auth.authenticate_user("audit_target", "ResetAuditTarget!2026").actor_id
                    == target["user_id"]
                    and len(auth.list_api_keys()) == 2
                    and auth.get_api_key_by_id(active_key_res["key_id"])["is_active"] is True
                    and len(auth.list_admin_audit_events(limit=500)) == before_count,
                    "Failed mutations roll back profile, role, active state, password, token_version, key, and audit changes atomically",
                )

                # Delete acting ADMIN directly from SQLite and verify audit records survive across reopen
                with auth._open_session() as s:
                    admin_row = s.execute(
                        select(AiopsUser).where(AiopsUser.user_id == admin["user_id"])
                    ).scalar_one()
                    s.delete(admin_row)
                    s.commit()

            # Reopen fresh engine pointing to the same temporary SQLite file
            reopened_engine = _new_file_sqlite_engine(db_path)
            try:
                with _isolated_auth_store(reopened_engine):
                    survived = auth.list_admin_audit_events(
                        actor_id=admin["user_id"],
                        limit=500,
                    )
                    actions = {ev["action"] for ev in survived}
                    _assert(
                        len(survived) >= 6
                        and {
                            "user_created",
                            "user_role_changed",
                            "user_password_reset",
                            "api_key_created",
                            "api_key_revoked",
                            "custom_policy_check",
                        }.issubset(actions),
                        "All admin audit records survive actor deletion across SQLite file reopen",
                    )
            finally:
                reopened_engine.dispose()
        finally:
            file_engine.dispose()


def run_all_tests() -> int:
    print("=" * 70)
    print("  STAGE 2.2 — AUTH ADMIN & PROVISIONING SERVICE TESTS")
    print("=" * 70)

    test_user_listing_retrieval_profile_and_role_guards()
    test_actor_authorization_and_pagination_boundaries()
    test_passwords_token_invalidation_and_reactivation()
    test_api_key_provisioning_listing_expiry_and_revocation()
    test_audit_sanitization_retention_and_rollback_safety()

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
