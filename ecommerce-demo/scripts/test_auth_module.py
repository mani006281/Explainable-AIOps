"""
ecommerce-demo/scripts/test_auth_module.py
========================================
Stage B4.2.3 isolated SQLite tests for `ecommerce-demo/app/auth.py`.

Safety:
* Uses ONLY isolated in-memory SQLite (`StaticPool`, `PRAGMA foreign_keys=ON`).
* Snapshots and restores `auth._active_engine`, `auth._SessionLocal`,
  `auth._tables_initialized`, and environment variables in `finally`.
* NEVER connects to, writes to, or executes migrations against `ecommerce_db`.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import sys
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import jwt
from fastapi import Depends, FastAPI
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.auth as auth
import app.database as app_db
from app.incident_models import AiopsApiKey, AiopsUser


_passed = 0
_failed = 0
_failed_names: list[str] = []

_TEST_SECRET = "stage-b4-2-3-unit-test-secret-key-min-32-chars!"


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


_auth_env_depth = 0


@contextmanager
def _isolated_auth_env(overrides: dict[str, str | None]):
    global _auth_env_depth
    keys = set(overrides.keys()) | {
        "APP_ENV",
        "AIOPS_AUTH_ENABLED",
        "AIOPS_AUTH_SECRET",
        "AIOPS_AUTH_TOKEN_TTL_MINUTES",
    }
    saved = {k: os.environ.get(k) for k in keys}
    entered_depth = _auth_env_depth
    _auth_env_depth += 1
    try:
        if entered_depth == 0 and "APP_ENV" not in overrides:
            os.environ.pop("APP_ENV", None)
        for k, v in overrides.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        _auth_env_depth -= 1
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextmanager
def _isolated_auth_store():
    engine = _new_isolated_sqlite_engine()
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
        engine.dispose()


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[tuple[str, dict]] = []

    def emit(self, record: logging.LogRecord) -> None:
        ctx = getattr(record, "context", None)
        self.records.append((record.getMessage(), dict(ctx) if isinstance(ctx, dict) else {}))


async def _asgi_request(
    fastapi_app: FastAPI,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    raw_headers = [(b"host", b"testserver")]
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent_once = False

    async def receive():
        nonlocal sent_once
        sent_once = True
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    resp_headers: dict[str, str] = {}
    resp_chunks: list[bytes] = []

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            resp_chunks.append(message.get("body", b""))

    await fastapi_app(scope, receive, send)
    raw_body = b"".join(resp_chunks)
    parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
    return status_code, parsed, resp_headers


def test_configuration_and_secret_validation() -> None:
    print("\n[1-2] Auth configuration & missing/weak secret fail-closed enforcement")
    with _isolated_auth_env(
        {
            "APP_ENV": None,
            "AIOPS_AUTH_ENABLED": None,
            "AIOPS_AUTH_SECRET": None,
            "AIOPS_AUTH_TOKEN_TTL_MINUTES": None,
        }
    ):
        cfg = auth.load_auth_config()
        _assert(
            cfg.auth_enabled is False
            and cfg.auth_secret is None
            and cfg.access_token_ttl_minutes == 480,
            "Disabled auth config tolerates unset secret (safe for existing tests)",
        )

    with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": None}):
        missing_failed = False
        try:
            auth.load_auth_config()
        except auth.AuthConfigurationError:
            missing_failed = True
        _assert(missing_failed, "Enabled auth fails closed when AIOPS_AUTH_SECRET is missing")

    with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": " " * 40}):
        blank_failed = False
        try:
            auth.load_auth_config()
        except auth.AuthConfigurationError:
            blank_failed = True
        _assert(blank_failed, "Enabled auth rejects whitespace-only AIOPS_AUTH_SECRET")

    with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": "x" * 31}):
        short_failed = False
        try:
            auth.load_auth_config()
        except auth.AuthConfigurationError:
            short_failed = True
        _assert(short_failed, "Enabled auth rejects AIOPS_AUTH_SECRET shorter than 32 chars")

    for bad_ws_secret, ws_label in (
        ("a" * 10 + " " * 22 + "b" * 10, "fewer than 32 non-whitespace chars despite len >= 32"),
        ("a" * 10 + " " * 25, "trimmed length below 32 chars"),
        (" " + _TEST_SECRET, "leading whitespace"),
        (_TEST_SECRET + "\n", "trailing whitespace"),
    ):
        with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": bad_ws_secret}):
            ws_failed = False
            try:
                auth.load_auth_config()
            except auth.AuthConfigurationError:
                ws_failed = True
            _assert(ws_failed, f"Enabled auth rejects AIOPS_AUTH_SECRET with {ws_label}")

    with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "maybe", "AIOPS_AUTH_SECRET": _TEST_SECRET}):
        bad_bool = False
        try:
            auth.load_auth_config()
        except auth.AuthConfigurationError:
            bad_bool = True
        _assert(bad_bool, "Invalid boolean AIOPS_AUTH_ENABLED raises AuthConfigurationError")

    for bad_ttl in ("not-an-int", "4", "10081"):
        with _isolated_auth_env(
            {
                "AIOPS_AUTH_ENABLED": "true",
                "AIOPS_AUTH_SECRET": _TEST_SECRET,
                "AIOPS_AUTH_TOKEN_TTL_MINUTES": bad_ttl,
            }
        ):
            ttl_failed = False
            try:
                auth.load_auth_config()
            except auth.AuthConfigurationError:
                ttl_failed = True
            _assert(ttl_failed, f"Out-of-bounds/invalid TTL '{bad_ttl}' rejected")

    with _isolated_auth_env(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _TEST_SECRET,
            "AIOPS_AUTH_TOKEN_TTL_MINUTES": "10080",
        }
    ):
        valid_cfg = auth.load_auth_config()
        _assert(
            valid_cfg.auth_enabled is True
            and valid_cfg.auth_secret == _TEST_SECRET
            and valid_cfg.access_token_ttl_minutes == 10080,
            "Valid enabled AuthConfig loads cleanly with boundary TTL=10080",
        )

    for prod_env in ("production", "prod", " PRODUCTION "):
        with _isolated_auth_env(
            {
                "APP_ENV": prod_env,
                "AIOPS_AUTH_ENABLED": None,
                "AIOPS_AUTH_SECRET": _TEST_SECRET,
            }
        ):
            prod_unset_failed = False
            try:
                auth.load_auth_config()
            except auth.AuthConfigurationError:
                prod_unset_failed = True
            _assert(
                prod_unset_failed,
                f"APP_ENV={prod_env!r} with unset AIOPS_AUTH_ENABLED fails closed",
            )

        with _isolated_auth_env(
            {
                "APP_ENV": prod_env,
                "AIOPS_AUTH_ENABLED": "false",
                "AIOPS_AUTH_SECRET": _TEST_SECRET,
            }
        ):
            prod_false_failed = False
            try:
                auth.load_auth_config()
            except auth.AuthConfigurationError:
                prod_false_failed = True
            _assert(
                prod_false_failed,
                f"APP_ENV={prod_env!r} with AIOPS_AUTH_ENABLED=false fails closed",
            )

    with _isolated_auth_env(
        {
            "APP_ENV": "development",
            "AIOPS_AUTH_ENABLED": "false",
            "AIOPS_AUTH_SECRET": None,
        }
    ):
        dev_disabled_cfg = auth.load_auth_config()
        _assert(
            dev_disabled_cfg.auth_enabled is False
            and dev_disabled_cfg.auth_secret is None,
            "APP_ENV=development with AIOPS_AUTH_ENABLED=false remains allowed",
        )

    with _isolated_auth_env(
        {
            "APP_ENV": "production",
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _TEST_SECRET,
        }
    ):
        prod_valid_cfg = auth.load_auth_config()
        _assert(
            prod_valid_cfg.auth_enabled is True
            and prod_valid_cfg.auth_secret == _TEST_SECRET,
            "APP_ENV=production with AIOPS_AUTH_ENABLED=true and valid secret loads cleanly",
        )

    for bad_prod_secret, secret_desc in (
        (None, "missing"),
        ("too-short-secret", "short"),
    ):
        with _isolated_auth_env(
            {
                "APP_ENV": "production",
                "AIOPS_AUTH_ENABLED": "true",
                "AIOPS_AUTH_SECRET": bad_prod_secret,
            }
        ):
            prod_bad_secret_failed = False
            try:
                auth.load_auth_config()
            except auth.AuthConfigurationError:
                prod_bad_secret_failed = True
            _assert(
                prod_bad_secret_failed,
                f"APP_ENV=production with AIOPS_AUTH_ENABLED=true and {secret_desc} secret fails closed",
            )

    for staging_env in ("staging", " STAGING "):
        for auth_val in (None, "false"):
            with _isolated_auth_env(
                {
                    "APP_ENV": staging_env,
                    "AIOPS_AUTH_ENABLED": auth_val,
                    "AIOPS_AUTH_SECRET": _TEST_SECRET,
                }
            ):
                staging_failed = False
                try:
                    auth.load_auth_config()
                except auth.AuthConfigurationError:
                    staging_failed = True
                _assert(
                    staging_failed,
                    f"APP_ENV={staging_env!r} with AIOPS_AUTH_ENABLED={auth_val!r} fails closed",
                )

        with _isolated_auth_env(
            {
                "APP_ENV": staging_env,
                "AIOPS_AUTH_ENABLED": "true",
                "AIOPS_AUTH_SECRET": _TEST_SECRET,
            }
        ):
            staging_cfg = auth.load_auth_config()
            _assert(
                staging_cfg.auth_enabled is True
                and staging_cfg.auth_secret == _TEST_SECRET,
                f"APP_ENV={staging_env!r} with AIOPS_AUTH_ENABLED=true and valid secret loads cleanly",
            )

    for local_env, expected_norm in (
        (None, ""),
        ("", ""),
        ("   ", ""),
        ("development", "development"),
        (" DEVELOPMENT ", "development"),
        ("test", "test"),
        ("testing", "testing"),
        (" TeStInG ", "testing"),
    ):
        for auth_val in (None, "false"):
            with _isolated_auth_env(
                {
                    "APP_ENV": local_env,
                    "AIOPS_AUTH_ENABLED": auth_val,
                    "AIOPS_AUTH_SECRET": None,
                }
            ):
                norm_env = auth.load_app_env()
                local_cfg = auth.load_auth_config()
                _assert(
                    norm_env == expected_norm
                    and local_cfg.auth_enabled is False
                    and local_cfg.auth_secret is None,
                    f"APP_ENV={local_env!r} (norm={expected_norm!r}) preserves local behavior "
                    f"with AIOPS_AUTH_ENABLED={auth_val!r}",
                )

    for unknown_env in ("producton", "stage", "local"):
        for auth_val, secret_val in (
            (None, None),
            ("false", None),
            ("true", _TEST_SECRET),
        ):
            with _isolated_auth_env(
                {
                    "APP_ENV": unknown_env,
                    "AIOPS_AUTH_ENABLED": auth_val,
                    "AIOPS_AUTH_SECRET": secret_val,
                }
            ):
                unknown_cfg_failed = False
                try:
                    auth.load_auth_config()
                except auth.AuthConfigurationError:
                    unknown_cfg_failed = True
                _assert(
                    unknown_cfg_failed,
                    f"Unknown APP_ENV={unknown_env!r} fails closed in load_auth_config() "
                    f"(AIOPS_AUTH_ENABLED={auth_val!r})",
                )

                unknown_cors_failed = False
                try:
                    auth.load_cors_origins()
                except auth.AuthConfigurationError:
                    unknown_cors_failed = True
                _assert(
                    unknown_cors_failed,
                    f"Unknown APP_ENV={unknown_env!r} fails closed in load_cors_origins()",
                )


def test_password_hashing_and_dummy_verification() -> None:
    print("\n[3-5] Argon2id hashing, empty/oversized checks, and dummy verification")
    pw = "S3cure!Pass#2026"
    h1 = auth.hash_password(pw)
    h2 = auth.hash_password(pw)
    _assert(
        h1.startswith("$argon2id$") and h1 != h2 and pw not in h1,
        "hash_password uses Argon2id with unique salts",
    )
    _assert(auth.verify_password(pw, h1) is True, "verify_password succeeds for matching password")
    _assert(auth.verify_password("WrongPass!", h1) is False, "verify_password fails on mismatch")
    _assert(auth.verify_password(pw, "$2b$12$notargon2") is False, "verify_password rejects non-Argon2id hash")
    _assert(auth.verify_password("a" * 129, h1) is False, "verify_password rejects >128 char password")

    _assert(len(auth.hash_password("a" * 128)) > 0, "128-char boundary password accepted")
    for bad_pw, label in (("", "empty"), ("   ", "whitespace"), ("a" * 129, "129-char"), ("bad\x00pw", "nul-byte")):
        rejected = False
        try:
            auth.hash_password(bad_pw)
        except auth.InvalidPasswordError:
            rejected = True
        _assert(rejected, f"hash_password rejects {label} password")

    with _isolated_auth_store():
        class _SpyHasher:
            def __init__(self, inner):
                self._inner = inner
                self.verify_calls = 0

            def hash(self, password: str) -> str:
                return self._inner.hash(password)

            def verify(self, hash_str: str, plain: str) -> bool:
                self.verify_calls += 1
                return self._inner.verify(hash_str, plain)

        spy_hasher = _SpyHasher(auth._PASSWORD_HASHER)
        with patch.object(auth, "_PASSWORD_HASHER", new=spy_hasher):
            unknown_rejected = False
            try:
                auth.authenticate_user("does_not_exist", "SomePass123!")
            except auth.InvalidCredentialsError:
                unknown_rejected = True
        _assert(
            unknown_rejected and spy_hasher.verify_calls == 1,
            "Unknown username triggers constant-time dummy Argon2id verification",
        )


def test_user_lifecycle_and_log_safety() -> None:
    print("\n[6-8] User creation, duplicate rejection, login last_login_at, & inactive users")
    handler = _MemoryLogHandler()
    auth.logger.addHandler(handler)
    try:
        with _isolated_auth_store():
            secret_pw = "Admin-Secret-Pass-987!"
            admin = auth.create_user("alice_admin", "Alice Admin", secret_pw, "ADMIN")
            _assert(
                admin["user_id"].startswith("USR-")
                and admin["role"] == "ADMIN"
                and admin["is_active"] is True
                and admin["token_version"] == 1
                and admin["last_login_at"] is None
                and "password_hash" not in admin,
                "create_user persists user without exposing password_hash",
            )

            dup_rejected = False
            try:
                auth.create_user("alice_admin", "Dup Alice", "AnotherPass123!", "VIEWER")
            except auth.DuplicateUsernameError:
                dup_rejected = True
            _assert(dup_rejected, "Duplicate username raises DuplicateUsernameError")

            bad_role = False
            try:
                auth.create_user("badrole_op", "Bad Role", "AnotherPass123!", "INGESTOR")
            except auth.InvalidRoleError:
                bad_role = True
            _assert(bad_role, "User role cannot be INGESTOR or outside ADMIN/ANALYST/VIEWER")

            bad_login = False
            try:
                auth.authenticate_user("alice_admin", "WrongPassword!")
            except auth.InvalidCredentialsError:
                bad_login = True
            _assert(bad_login, "Wrong password rejected with InvalidCredentialsError")

            principal = auth.authenticate_user("alice_admin", secret_pw)
            _assert(
                principal.principal_type == "user"
                and principal.actor_id == admin["user_id"]
                and principal.role == "ADMIN"
                and principal.token_version == 1,
                "authenticate_user returns AuthenticatedPrincipal",
            )

            with auth._open_session() as s:
                row = s.execute(
                    select(AiopsUser).where(AiopsUser.user_id == admin["user_id"])
                ).scalar_one()
                _assert(row.last_login_at is not None, "Successful login updates last_login_at")

            backup_admin_pw = "Backup-Admin-Pass-987!"
            backup_admin = auth.create_user(
                "backup_admin", "Backup Admin", backup_admin_pw, "ADMIN"
            )

            with _isolated_auth_env(
                {"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": _TEST_SECRET}
            ):
                pre_deactivation_tok = auth.create_access_token(admin)["access_token"]

                deactivated = auth.set_user_active(
                    admin["user_id"],
                    False,
                    actor_id=backup_admin["user_id"],
                    actor_role="ADMIN",
                )
                _assert(
                    deactivated["is_active"] is False
                    and deactivated["token_version"] == 2,
                    "Deactivating ADMIN with another active ADMIN available increments token_version",
                )

                inactive_rejected = False
                try:
                    auth.authenticate_user("alice_admin", secret_pw)
                except auth.InactiveAccountError:
                    inactive_rejected = True
                _assert(inactive_rejected, "Inactive user rejected during authenticate_user()")

                inactive_tok_rejected = False
                try:
                    auth.verify_bearer_token(pre_deactivation_tok)
                except auth.InactiveAccountError:
                    inactive_tok_rejected = True
                _assert(
                    inactive_tok_rejected,
                    "Pre-deactivation JWT rejected while account is inactive",
                )

                reactivated = auth.set_user_active(
                    admin["user_id"],
                    True,
                    actor_id=backup_admin["user_id"],
                    actor_role="ADMIN",
                )
                old_tv_still_invalid = False
                try:
                    auth.verify_bearer_token(pre_deactivation_tok)
                except auth.InvalidTokenError:
                    old_tv_still_invalid = True
                reauth_principal = auth.authenticate_user("alice_admin", secret_pw)
                _assert(
                    reactivated["is_active"] is True
                    and reactivated["token_version"] == 2
                    and old_tv_still_invalid
                    and reauth_principal.token_version == 2,
                    "Reactivated account preserves bumped token_version and keeps old JWT invalid",
                )

            leaked = any(
                secret_pw in msg
                or backup_admin_pw in msg
                or pre_deactivation_tok in msg
                or "$argon2id$" in msg
                or secret_pw in str(ctx)
                or backup_admin_pw in str(ctx)
                or pre_deactivation_tok in str(ctx)
                for msg, ctx in handler.records
            )
            _assert(not leaked, "Auth logs never contain plaintext passwords, hashes, or JWTs")
    finally:
        auth.logger.removeHandler(handler)


def test_jwt_security_revocation_and_role_updates() -> None:
    print("\n[9-13] JWT verification, alg=none/tampering rejection, token_version & role updates")
    with _isolated_auth_store(), _isolated_auth_env(
        {"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": _TEST_SECRET}
    ):
        user = auth.create_user("bob_analyst", "Bob Analyst", "AnalystPass!2026", "ANALYST")
        tok_data = auth.create_access_token(user)
        token_str = tok_data["access_token"]

        decoded_raw = jwt.decode(
            token_str,
            _TEST_SECRET,
            algorithms=["HS256"],
            issuer=auth.JWT_ISSUER,
            audience=auth.JWT_AUDIENCE,
        )
        required_claims = {"exp", "iat", "sub", "tv", "role", "iss", "aud", "jti"}
        _assert(
            required_claims.issubset(decoded_raw.keys())
            and tok_data["token_type"] == "bearer",
            "JWT includes all required claims (exp, iat, sub, tv, role, iss, aud, jti)",
        )

        verified = auth.verify_bearer_token(token_str)
        _assert(
            verified.actor_id == user["user_id"] and verified.role == "ANALYST",
            "verify_bearer_token validates valid HS256 JWT against live DB row",
        )

        # Missing/weak secret fails closed even if token was previously created
        with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": "too-short"}):
            weak_failed = False
            try:
                auth.verify_bearer_token(token_str)
            except auth.AuthConfigurationError:
                weak_failed = True
            _assert(weak_failed, "verify_bearer_token fails closed on weak AIOPS_AUTH_SECRET")

        # Expired token
        now_dt = datetime.now(timezone.utc)
        expired_tok = jwt.encode(
            {
                "sub": user["user_id"],
                "tv": 1,
                "role": "ANALYST",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "iat": int((now_dt - timedelta(hours=2)).timestamp()),
                "exp": int((now_dt - timedelta(minutes=5)).timestamp()),
                "jti": uuid.uuid4().hex,
            },
            _TEST_SECRET,
            algorithm="HS256",
        )
        expired_failed = False
        try:
            auth.verify_bearer_token(expired_tok)
        except auth.InvalidTokenError:
            expired_failed = True
        _assert(expired_failed, "Expired JWT rejected")

        # Tampered token & wrong secret
        tampered_tok = token_str[:-4] + ("AAAA" if token_str[-4:] != "AAAA" else "BBBB")
        tamper_failed = False
        try:
            auth.verify_bearer_token(tampered_tok)
        except auth.InvalidTokenError:
            tamper_failed = True
        _assert(tamper_failed, "Tampered/invalid-signature JWT rejected")

        malformed_failed = False
        try:
            auth.verify_bearer_token("not.a.jwt")
        except auth.InvalidTokenError:
            malformed_failed = True
        _assert(malformed_failed, "Malformed JWT rejected")

        # alg=none rejection (RFC 7519 unsigned token)
        def _b64u(raw_bytes: bytes) -> str:
            return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")

        alg_none_header = _b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
        alg_none_payload = _b64u(
            json.dumps(
                {
                    "sub": user["user_id"],
                    "tv": 1,
                    "role": "ANALYST",
                    "iss": auth.JWT_ISSUER,
                    "aud": auth.JWT_AUDIENCE,
                    "iat": int(now_dt.timestamp()),
                    "exp": int((now_dt + timedelta(minutes=30)).timestamp()),
                    "jti": uuid.uuid4().hex,
                }
            ).encode("utf-8")
        )
        alg_none_tok = f"{alg_none_header}.{alg_none_payload}."
        alg_none_failed = False
        try:
            auth.verify_bearer_token(alg_none_tok)
        except auth.InvalidTokenError:
            alg_none_failed = True
        _assert(alg_none_failed, "alg=none unsigned JWT strictly rejected")

        # Boolean tv claim must not pass as int 1
        bool_tv_tok = jwt.encode(
            {
                "sub": user["user_id"],
                "tv": True,
                "role": "ANALYST",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "iat": int(now_dt.timestamp()),
                "exp": int((now_dt + timedelta(minutes=30)).timestamp()),
                "jti": uuid.uuid4().hex,
            },
            _TEST_SECRET,
            algorithm="HS256",
        )
        bool_tv_failed = False
        try:
            auth.verify_bearer_token(bool_tv_tok)
        except auth.InvalidTokenError:
            bool_tv_failed = True
        _assert(bool_tv_failed, "Boolean token_version claim rejected strictly")

        # Invalid timestamps: NaN iat, Infinity exp, negative iat
        def _sign_hs256_claims(claims_dict: dict) -> str:
            hdr_b64 = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
            pay_b64 = _b64u(json.dumps(claims_dict, allow_nan=True).encode("utf-8"))
            signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
            sig = hmac.new(_TEST_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
            return f"{hdr_b64}.{pay_b64}.{_b64u(sig)}"

        nan_iat_tok = _sign_hs256_claims(
            {
                "sub": user["user_id"],
                "tv": 1,
                "role": "ANALYST",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "iat": float("nan"),
                "exp": int((now_dt + timedelta(minutes=30)).timestamp()),
                "jti": uuid.uuid4().hex,
            }
        )
        nan_iat_failed = False
        try:
            auth.verify_bearer_token(nan_iat_tok)
        except auth.InvalidTokenError:
            nan_iat_failed = True
        _assert(nan_iat_failed, "JWT with NaN iat rejected")

        inf_exp_tok = _sign_hs256_claims(
            {
                "sub": user["user_id"],
                "tv": 1,
                "role": "ANALYST",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "iat": int(now_dt.timestamp()),
                "exp": float("inf"),
                "jti": uuid.uuid4().hex,
            }
        )
        inf_exp_failed = False
        try:
            auth.verify_bearer_token(inf_exp_tok)
        except auth.InvalidTokenError:
            inf_exp_failed = True
        _assert(inf_exp_failed, "JWT with Infinity exp rejected")

        neg_iat_tok = jwt.encode(
            {
                "sub": user["user_id"],
                "tv": 1,
                "role": "ANALYST",
                "iss": auth.JWT_ISSUER,
                "aud": auth.JWT_AUDIENCE,
                "iat": -10,
                "exp": int((now_dt + timedelta(minutes=30)).timestamp()),
                "jti": uuid.uuid4().hex,
            },
            _TEST_SECRET,
            algorithm="HS256",
        )
        neg_iat_failed = False
        try:
            auth.verify_bearer_token(neg_iat_tok)
        except auth.InvalidTokenError:
            neg_iat_failed = True
        _assert(neg_iat_failed, "JWT with negative iat rejected")

        # Live DB role change immediately changes authorization authority
        with auth._open_session() as s:
            row = s.execute(select(AiopsUser).where(AiopsUser.user_id == user["user_id"])).scalar_one()
            row.role = "VIEWER"
            s.commit()

        demoted_principal = auth.verify_bearer_token(token_str)
        _assert(
            demoted_principal.role == "VIEWER",
            "verify_bearer_token authorizes using current DB role instead of JWT role",
        )

        # Inactive user rejected on existing valid JWT, and deactivation bumps token_version permanently
        deactivated_user = auth.set_user_active(user["user_id"], False)
        _assert(
            deactivated_user["is_active"] is False and deactivated_user["token_version"] == 2,
            "Deactivating user increments token_version from 1 to 2",
        )
        inactive_tok_failed = False
        try:
            auth.verify_bearer_token(token_str)
        except auth.InactiveAccountError:
            inactive_tok_failed = True
        _assert(inactive_tok_failed, "Deactivated user rejected immediately on valid JWT")
        reactivated_user = auth.set_user_active(user["user_id"], True)
        old_tok_still_revoked = False
        try:
            auth.verify_bearer_token(token_str)
        except auth.InvalidTokenError:
            old_tok_still_revoked = True
        _assert(
            reactivated_user["is_active"] is True
            and reactivated_user["token_version"] == 2
            and old_tok_still_revoked,
            "Reactivation preserves bumped token_version and keeps pre-deactivation JWT invalid",
        )

        fresh_v2 = auth.create_access_token(
            {"user_id": user["user_id"], "role": "VIEWER", "token_version": 2}
        )
        # token_version bump immediately revokes older token
        new_tv = auth.bump_token_version(user["user_id"])
        revoked_old = False
        try:
            auth.verify_bearer_token(fresh_v2["access_token"])
        except auth.InvalidTokenError:
            revoked_old = True
        _assert(new_tv == 3 and revoked_old, "bump_token_version() immediately revokes older JWTs")

        fresh_tok = auth.create_access_token(
            {"user_id": user["user_id"], "role": "VIEWER", "token_version": new_tv}
        )
        _assert(
            auth.verify_bearer_token(fresh_tok["access_token"]).token_version == 3,
            "New token with bumped token_version succeeds",
        )


def test_api_keys_expiry_revocation_and_ingestor_only() -> None:
    print("\n[14-16] API key hashing, prefix lookup, expiry, revocation, & INGESTOR scope")
    handler = _MemoryLogHandler()
    auth.logger.addHandler(handler)
    try:
        with _isolated_auth_store():
            created = auth.generate_api_key("log-shipper-alpha", created_by="USR-admin001")
            raw_key = created.get("api_key", "")
            _assert(
                created["key_id"].startswith("KEY-")
                and created["role"] == "INGESTOR"
                and raw_key.startswith(created["key_prefix"] + ".")
                and "key_hash" not in created,
                "generate_api_key returns plaintext secret once and restricts role to INGESTOR",
            )

            expected_hash = "sha256:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
            with auth._open_session() as s:
                row = s.execute(
                    select(AiopsApiKey).where(AiopsApiKey.key_id == created["key_id"])
                ).scalar_one()
                _assert(
                    row.key_hash == expected_hash and raw_key not in row.key_hash,
                    "DB stores SHA-256 hash only, never plaintext API key",
                )

            p1 = auth.authenticate_api_key(raw_key)
            _assert(
                p1.principal_type == "api_key"
                and p1.actor_id == created["key_id"]
                and p1.role == "INGESTOR",
                "authenticate_api_key succeeds and returns INGESTOR principal",
            )

            with auth._open_session() as s:
                row = s.execute(
                    select(AiopsApiKey).where(AiopsApiKey.key_id == created["key_id"])
                ).scalar_one()
                first_used = row.last_used_at
                _assert(first_used is not None, "First API key authentication records last_used_at")

            # Throttled last_used_at: second immediate call avoids unnecessary write
            auth.authenticate_api_key(raw_key)
            with auth._open_session() as s:
                row = s.execute(
                    select(AiopsApiKey).where(AiopsApiKey.key_id == created["key_id"])
                ).scalar_one()
                _assert(
                    row.last_used_at == first_used,
                    "Rapid repeat API key authentication throttles last_used_at writes",
                )

            wrong_key_failed = False
            try:
                auth.authenticate_api_key(created["key_prefix"] + ".wrong_secret_material_here")
            except auth.InvalidCredentialsError:
                wrong_key_failed = True
            _assert(wrong_key_failed, "Wrong API key secret with matching prefix rejected")

            # Expired key
            expired_created = auth.generate_api_key(
                "expired-shipper",
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=2),
            )
            expired_failed = False
            try:
                auth.authenticate_api_key(expired_created["api_key"])
            except auth.InvalidCredentialsError:
                expired_failed = True
            _assert(expired_failed, "Expired API key rejected")

            # Revocation
            _assert(auth.revoke_api_key(created["key_id"]) is True, "revoke_api_key returns True")
            revoked_failed = False
            try:
                auth.authenticate_api_key(raw_key)
            except auth.InvalidCredentialsError:
                revoked_failed = True
            _assert(revoked_failed, "Revoked API key rejected")

            # INGESTOR cannot be added to require_roles()
            ingestor_role_blocked = False
            try:
                auth.require_roles("INGESTOR")
            except auth.InvalidRoleError:
                ingestor_role_blocked = True
            _assert(ingestor_role_blocked, "require_roles() rejects INGESTOR (operator roles only)")

            key_leaked = any(
                raw_key in msg or raw_key in str(ctx) for msg, ctx in handler.records
            )
            _assert(not key_leaked, "Plaintext API key never written to application logs")
    finally:
        auth.logger.removeHandler(handler)


def test_db_failures_and_fastapi_dependencies() -> None:
    print("\n[17-18] AuthDatabaseError fail-closed & FastAPI 401/403/503 dependency checks")
    with _isolated_auth_store(), _isolated_auth_env(
        {"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": _TEST_SECRET}
    ):
        admin = auth.create_user("admin_di", "Admin DI", "AdminPass!2026", "ADMIN")
        analyst = auth.create_user("analyst_di", "Analyst DI", "AnalystPass!2026", "ANALYST")
        viewer = auth.create_user("viewer_di", "Viewer DI", "ViewerPass!2026", "VIEWER")
        api_key_obj = auth.generate_api_key("ingest-di")

        admin_tok = auth.create_access_token(admin)["access_token"]
        analyst_tok = auth.create_access_token(analyst)["access_token"]
        viewer_tok = auth.create_access_token(viewer)["access_token"]

        # DB failure raises AuthDatabaseError directly (no memory fallback)
        class _BrokenSessionCtx:
            def __enter__(self):
                raise OperationalError("SELECT 1", {}, Exception("simulated pg outage"))

            def __exit__(self, exc_type, exc, tb):
                return False

        with patch.object(auth, "_open_session", return_value=_BrokenSessionCtx()):
            for fn_name, call in (
                ("authenticate_user", lambda: auth.authenticate_user("admin_di", "AdminPass!2026")),
                ("verify_bearer_token", lambda: auth.verify_bearer_token(admin_tok)),
                ("authenticate_api_key", lambda: auth.authenticate_api_key(api_key_obj["api_key"])),
            ):
                raised_db_err = False
                try:
                    call()
                except auth.AuthDatabaseError:
                    raised_db_err = True
                _assert(raised_db_err, f"{fn_name} raises AuthDatabaseError on SQL outage")

        # FastAPI dependency tests using an isolated temporary FastAPI app (main.py untouched)
        test_app = FastAPI()

        @test_app.get("/me")
        async def me_route(principal: auth.AuthenticatedPrincipal = Depends(auth.get_current_user)):
            return {"actor_id": principal.actor_id, "role": principal.role}

        @test_app.post("/triage")
        async def triage_route(
            principal: auth.AuthenticatedPrincipal = Depends(auth.require_roles("ADMIN", "ANALYST")),
        ):
            return {"actor_id": principal.actor_id, "role": principal.role}

        @test_app.post("/admin-only")
        async def admin_route(
            principal: auth.AuthenticatedPrincipal = Depends(auth.require_roles("ADMIN")),
        ):
            return {"actor_id": principal.actor_id, "role": principal.role}

        @test_app.post("/ingest")
        async def ingest_route(
            principal: auth.AuthenticatedPrincipal = Depends(auth.require_ingestor_api_key),
        ):
            return {"actor_id": principal.actor_id, "role": principal.role}

        async def _run_http_checks():
            # 401 when missing/invalid credentials
            st, body, hdrs = await _asgi_request(test_app, "GET", "/me")
            _assert(
                st == 401 and "www-authenticate" in hdrs,
                "Missing Bearer token returns 401 with WWW-Authenticate header",
            )
            st, _, _ = await _asgi_request(
                test_app, "GET", "/me", headers={"Authorization": "Bearer invalid.jwt.token"}
            )
            _assert(st == 401, "Invalid Bearer token returns 401")

            st, _, _ = await _asgi_request(
                test_app, "GET", "/me", headers={"Authorization": "Basic dXNlcjpwYXNz"}
            )
            _assert(st == 401, "Non-Bearer Authorization scheme returns 401")

            st, _, _ = await _asgi_request(test_app, "POST", "/ingest")
            _assert(st == 401, "Missing X-API-Key returns 401")

            st, _, _ = await _asgi_request(
                test_app, "POST", "/ingest", headers={"Authorization": f"Bearer {admin_tok}"}
            )
            _assert(st == 401, "Bearer JWT alone does not satisfy require_ingestor_api_key")

            # 403 for insufficient role, 200 for authorized role
            st, _, _ = await _asgi_request(
                test_app, "POST", "/triage", headers={"Authorization": f"Bearer {viewer_tok}"}
            )
            _assert(st == 403, "VIEWER receives 403 on ADMIN/ANALYST route")

            st, body, _ = await _asgi_request(
                test_app, "POST", "/triage", headers={"Authorization": f"Bearer {analyst_tok}"}
            )
            _assert(st == 200 and body.get("role") == "ANALYST", "ANALYST allowed on ADMIN/ANALYST route")

            st, _, _ = await _asgi_request(
                test_app, "POST", "/admin-only", headers={"Authorization": f"Bearer {analyst_tok}"}
            )
            _assert(st == 403, "ANALYST receives 403 on ADMIN-only route")

            # Immediate role demotion reflects in FastAPI dependency without re-login
            with auth._open_session() as s:
                row = s.execute(select(AiopsUser).where(AiopsUser.user_id == analyst["user_id"])).scalar_one()
                row.role = "VIEWER"
                s.commit()
            st, _, _ = await _asgi_request(
                test_app, "POST", "/triage", headers={"Authorization": f"Bearer {analyst_tok}"}
            )
            _assert(st == 403, "Role demotion in DB returns 403 immediately using existing JWT")

            st, body, _ = await _asgi_request(
                test_app, "POST", "/admin-only", headers={"Authorization": f"Bearer {admin_tok}"}
            )
            _assert(st == 200 and body.get("role") == "ADMIN", "ADMIN allowed on ADMIN-only route")

            st, body, _ = await _asgi_request(
                test_app, "POST", "/ingest", headers={"X-API-Key": api_key_obj["api_key"]}
            )
            _assert(st == 200 and body.get("role") == "INGESTOR", "Valid X-API-Key allowed on ingest route")

            # 503 when auth secret missing/weak
            with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": None}):
                st, _, _ = await _asgi_request(
                    test_app, "GET", "/me", headers={"Authorization": f"Bearer {admin_tok}"}
                )
                _assert(st == 503, "Missing AIOPS_AUTH_SECRET returns 503 on authenticated endpoint")

            with _isolated_auth_env({"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": "short"}):
                st, _, _ = await _asgi_request(
                    test_app, "GET", "/me", headers={"Authorization": f"Bearer {admin_tok}"}
                )
                _assert(st == 503, "Weak AIOPS_AUTH_SECRET returns 503 on authenticated endpoint")

            # 503 when DB raises AuthDatabaseError
            with patch.object(auth, "_open_session", return_value=_BrokenSessionCtx()):
                st, _, _ = await _asgi_request(
                    test_app, "GET", "/me", headers={"Authorization": f"Bearer {admin_tok}"}
                )
                _assert(st == 503, "Database outage returns 503 for Bearer token dependency")
                st, _, _ = await _asgi_request(
                    test_app, "POST", "/ingest", headers={"X-API-Key": api_key_obj["api_key"]}
                )
                _assert(st == 503, "Database outage returns 503 for API key dependency")

        asyncio.run(_run_http_checks())


def test_store_state_restoration() -> None:
    print("\n[19] Auth store snapshot/restore isolation verification")
    with auth._db_lock:
        before_engine = auth._active_engine
        before_session = auth._SessionLocal
        before_init = auth._tables_initialized

    _assert(
        before_engine is app_db.engine,
        "Baseline auth store starts bound to default_engine before test",
    )

    with _isolated_auth_store() as temp_engine:
        with auth._db_lock:
            _assert(
                auth._active_engine is temp_engine and auth._active_engine is not before_engine,
                "Inside _isolated_auth_store, auth binds to temporary SQLite engine",
            )

    with auth._db_lock:
        after_engine = auth._active_engine
        after_session = auth._SessionLocal
        after_init = auth._tables_initialized

    _assert(
        after_engine is before_engine
        and after_session is before_session
        and after_init == before_init,
        "_isolated_auth_store restores exact original _active_engine, _SessionLocal, and _tables_initialized",
    )


def run_all_tests() -> int:
    print("=" * 70)
    print("  STAGE B4.2.3 — AUTH MODULE ISOLATED SECURITY & DI TESTS")
    print("=" * 70)

    test_configuration_and_secret_validation()
    test_password_hashing_and_dummy_verification()
    test_user_lifecycle_and_log_safety()
    test_jwt_security_revocation_and_role_updates()
    test_api_keys_expiry_revocation_and_ingestor_only()
    test_db_failures_and_fastapi_dependencies()
    test_store_state_restoration()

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
