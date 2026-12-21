"""
ecommerce-demo/app/auth.py
==========================
Stage B4.2.3: Standalone AIOps authentication, password hashing, JWT bearer
verification, INGESTOR API key verification, and FastAPI security dependencies.

Security guarantees:
* Fails closed when authentication is enabled and AIOPS_AUTH_SECRET is missing
  or shorter than 32 characters (never uses a hardcoded fallback secret).
* Never falls back to unauthenticated or in-memory bypass when SQL storage is
  unavailable; database errors raise AuthDatabaseError (HTTP 503).
* Uses Argon2id directly via argon2-cffi with bounded password length (<= 128)
  and constant-time dummy verification for unknown usernames.
* Uses HS256-only PyJWT tokens with strict claim validation and mandatory live
  AiopsUser checks (is_active, token_version, authoritative DB role).
* Restricts API keys to role='INGESTOR', stores only SHA-256 hashes, looks up
  by indexed key_prefix, and compares digests using hmac.compare_digest.
* Never logs plaintext passwords, password hashes, JWT strings, API keys, or
  signing secrets.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import os
import re
import secrets
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Union

import jwt
from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import and_, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.database import engine as default_engine
from app.incident_models import (
    AiopsAdminAuditEvent,
    AiopsApiKey,
    AiopsBase,
    AiopsUser,
)
from app.logging.logger import get_logger


logger = get_logger()

USER_ROLES: tuple[str, ...] = ("ADMIN", "ANALYST", "VIEWER")
API_KEY_ROLE: str = "INGESTOR"

LOCAL_APP_ENVS: tuple[str, ...] = ("", "development", "test", "testing")
STRICT_AUTH_APP_ENVS: tuple[str, ...] = ("staging", "production", "prod")
ALLOWED_APP_ENVS: tuple[str, ...] = LOCAL_APP_ENVS + STRICT_AUTH_APP_ENVS

MIN_AUTH_SECRET_LENGTH: int = 32
DEFAULT_AUTH_ENABLED: bool = False
DEFAULT_TOKEN_TTL_MINUTES: int = 480
MIN_TOKEN_TTL_MINUTES: int = 5
MAX_TOKEN_TTL_MINUTES: int = 10080

MIN_PASSWORD_LENGTH: int = 12
MAX_PASSWORD_LENGTH: int = 128
MAX_DISPLAY_NAME_LENGTH: int = 128
MAX_API_KEY_NAME_LENGTH: int = 64
DEFAULT_ADMIN_LIST_LIMIT: int = 100
MAX_ADMIN_LIST_LIMIT: int = 500
# Bounded offset aligned with log search pagination to prevent deep-offset DB scans.
MAX_ADMIN_LIST_OFFSET: int = 10000
MAX_TOKEN_LENGTH: int = 4096
MAX_API_KEY_LENGTH: int = 256
API_KEY_HASH_PREFIX: str = "sha256:"
LAST_USED_UPDATE_INTERVAL_SECONDS: int = 60

JWT_ALGORITHM: str = "HS256"
JWT_ISSUER: str = "explainable-aiops"
JWT_AUDIENCE: str = "aiops-dashboard"

DEFAULT_DEV_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
)

_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_AUDIT_ACTION_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{2,64}$")
_AUDIT_TARGET_TYPE_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{2,32}$")

_AUDIT_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "current_password",
        "new_password",
        "confirm_password",
        "password_hash",
        "password_plain",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "secret_key",
        "auth_secret",
        "signing_secret",
        "signing_key",
        "encryption_key",
        "master_key",
        "private_key",
        "jwt",
        "token",
        "access_token",
        "refresh_token",
        "bearer_token",
        "id_token",
        "api_key",
        "raw_key",
        "key_hash",
        "authorization",
        "authorization_header",
        "auth_header",
        "cookie",
        "set_cookie",
        "credential",
        "credentials",
        "session_key",
    }
)
_AUDIT_SAFE_TOKEN_OR_KEY_FIELDS: frozenset[str] = frozenset(
    {
        "token_version",
        "key_id",
        "key_prefix",
    }
)
_AUDIT_SENSITIVE_KEY_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "api_key",
    "key_hash",
    "private_key",
    "signing_key",
    "encryption_key",
    "master_key",
    "auth_header",
    "authorization",
    "bearer",
    "jwt",
    "cookie",
    "credential",
    "raw_key",
)
_AUDIT_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\$argon2[a-z0-9$+,./=_-]+", re.IGNORECASE),
    re.compile(r"\bak_[0-9a-f]{4,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"),
    re.compile(r"\bsha256:[0-9a-fA-F]{16,}\b"),
    re.compile(r"\bBearer\s+\S+", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])"),
)

_PASSWORD_HASHER = PasswordHasher(type=Argon2Type.ID)
_DUMMY_HASH_LOCK = threading.Lock()
_DUMMY_ARGON2_HASH: Optional[str] = None

# Thread-safe database engine/session state (follows incident_store.py pattern)
_db_lock = threading.Lock()
_active_engine: Engine = default_engine
_SessionLocal = sessionmaker(
    bind=_active_engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)
_tables_initialized: bool = False


# ---------------------------------------------------------------------------
# Typed Domain & Configuration Exceptions
# ---------------------------------------------------------------------------

class AuthConfigurationError(RuntimeError):
    """Raised when auth configuration is invalid or secret is missing/weak."""


class AuthDatabaseError(RuntimeError):
    """Raised when persistent auth storage is unavailable (fail closed -> 503)."""


class InvalidCredentialsError(ValueError):
    """Raised when login credentials, bearer token presence, or API key fail."""


class InactiveAccountError(InvalidCredentialsError):
    """Raised when a matching user or API key is deactivated."""


class InvalidTokenError(ValueError):
    """Raised when a JWT fails signature, claim, expiry, or revocation checks."""


class InsufficientRoleError(PermissionError):
    """Raised when an authenticated principal lacks a required role (HTTP 403)."""


class InvalidUsernameError(ValueError):
    """Raised when a username violates format constraints."""


class InvalidRoleError(ValueError):
    """Raised when a role is outside allowed AIOps user roles."""


class InvalidPasswordError(ValueError):
    """Raised when a password violates non-empty or maximum-length rules."""


class DuplicateUsernameError(ValueError):
    """Raised when creating a user with an already-registered username."""


class UserNotFoundError(LookupError):
    """Raised when a referenced user_id does not exist."""


class ApiKeyNotFoundError(LookupError):
    """Raised when a referenced key_id does not exist."""


class AdminSafetyError(ValueError):
    """Base error for administrative safety guard violations."""


class SelfActionNotAllowedError(AdminSafetyError):
    """Raised when an operator attempts self-deactivation or self-role-change."""


class LastAdminProtectionError(AdminSafetyError):
    """Raised when an operation would deactivate or demote the last active ADMIN."""


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuthConfig:
    """Validated runtime authentication configuration."""

    auth_enabled: bool = DEFAULT_AUTH_ENABLED
    auth_secret: Optional[str] = None
    access_token_ttl_minutes: int = DEFAULT_TOKEN_TTL_MINUTES
    issuer: str = JWT_ISSUER
    audience: str = JWT_AUDIENCE


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified identity returned to FastAPI routes and audit-trail callers."""

    principal_type: str  # "user" or "api_key"
    actor_id: str        # USR-... or KEY-...
    username: str        # username or API key name
    display_name: str
    role: str            # ADMIN, ANALYST, VIEWER, or INGESTOR
    token_version: Optional[int] = None


# ---------------------------------------------------------------------------
# Internal Formatting & Validation Helpers
# ---------------------------------------------------------------------------

def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_dt(dt: Optional[datetime]) -> Optional[str]:
    utc_dt = _as_utc(dt)
    return utc_dt.isoformat() if utc_dt is not None else None


def _get_dummy_password_hash() -> str:
    global _DUMMY_ARGON2_HASH
    with _DUMMY_HASH_LOCK:
        if _DUMMY_ARGON2_HASH is None:
            _DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash(secrets.token_urlsafe(24))
        return _DUMMY_ARGON2_HASH


def _run_dummy_password_verify(plain_password: Any) -> None:
    probe = (
        plain_password
        if isinstance(plain_password, str) and 0 < len(plain_password) <= MAX_PASSWORD_LENGTH
        else "dummy-probe-password"
    )
    try:
        _PASSWORD_HASHER.verify(_get_dummy_password_hash(), probe)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off"):
        return False
    raise AuthConfigurationError(f"Invalid boolean environment variable {name}.")


def _parse_int_env(
    name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip()
    try:
        value = int(cleaned)
    except ValueError as exc:
        raise AuthConfigurationError(
            f"Invalid integer environment variable {name}."
        ) from exc
    if value < min_value or value > max_value:
        raise AuthConfigurationError(
            f"Environment variable {name} must be between {min_value} and {max_value}."
        )
    return value


def _validate_secret_value(raw_secret: Optional[str], *, required: bool) -> Optional[str]:
    if raw_secret is None or raw_secret == "":
        if required:
            raise AuthConfigurationError(
                "AIOPS_AUTH_SECRET must be set to at least 32 non-whitespace characters."
            )
        return None
    if raw_secret != raw_secret.strip():
        raise AuthConfigurationError(
            "AIOPS_AUTH_SECRET must not contain leading or trailing whitespace."
        )
    non_whitespace_len = sum(1 for ch in raw_secret if not ch.isspace())
    if len(raw_secret) < MIN_AUTH_SECRET_LENGTH or non_whitespace_len < MIN_AUTH_SECRET_LENGTH:
        raise AuthConfigurationError(
            f"AIOPS_AUTH_SECRET must contain at least {MIN_AUTH_SECRET_LENGTH} non-whitespace characters."
        )
    return raw_secret


def load_app_env() -> str:
    """
    Read, normalize, and validate APP_ENV against the allowed environment names.

    Empty string (unset or whitespace-only) is permitted to preserve local and
    non-auth test defaults; any unknown or misspelled non-empty value fails
    closed with AuthConfigurationError.
    """
    app_env = os.getenv("APP_ENV", "").strip().lower()
    if app_env not in ALLOWED_APP_ENVS:
        raise AuthConfigurationError(
            "Invalid APP_ENV value. Allowed values are: "
            "development, test, testing, staging, production, prod (or unset)."
        )
    return app_env


def load_auth_config(*, require_secret: Optional[bool] = None) -> AuthConfig:
    """
    Load and validate authentication environment configuration.

    APP_ENV must normalize to empty or one of: development, test, testing,
    staging, production, prod (unknown values fail closed with AuthConfigurationError).
    When APP_ENV is "staging", "production", or "prod", AIOPS_AUTH_ENABLED=true
    (along with a valid >= 32-char AIOPS_AUTH_SECRET) is strictly required and
    fails closed with AuthConfigurationError if missing or false.
    In local/test environments (empty, development, test, testing),
    AIOPS_AUTH_ENABLED=false tolerates an unset AIOPS_AUTH_SECRET unless
    require_secret=True so local development and non-auth tests run safely.
    """
    app_env = load_app_env()
    auth_enabled = _parse_bool_env("AIOPS_AUTH_ENABLED", DEFAULT_AUTH_ENABLED)
    if app_env in STRICT_AUTH_APP_ENVS and not auth_enabled:
        raise AuthConfigurationError(
            "Authentication must be enabled when APP_ENV is 'staging', 'production', or 'prod' "
            "(set AIOPS_AUTH_ENABLED=true and a >= 32-character AIOPS_AUTH_SECRET)."
        )
    ttl_minutes = _parse_int_env(
        "AIOPS_AUTH_TOKEN_TTL_MINUTES",
        DEFAULT_TOKEN_TTL_MINUTES,
        min_value=MIN_TOKEN_TTL_MINUTES,
        max_value=MAX_TOKEN_TTL_MINUTES,
    )
    must_have_secret = auth_enabled if require_secret is None else (require_secret or auth_enabled)
    secret = _validate_secret_value(
        os.getenv("AIOPS_AUTH_SECRET"),
        required=must_have_secret,
    )
    return AuthConfig(
        auth_enabled=auth_enabled,
        auth_secret=secret,
        access_token_ttl_minutes=ttl_minutes,
    )


def load_cors_origins() -> list[str]:
    """
    Load explicit allowed CORS origins from AIOPS_CORS_ORIGINS.

    Validates APP_ENV via load_app_env(). In development (APP_ENV=development),
    defaults to the four local Vite origins if AIOPS_CORS_ORIGINS is unset.
    Outside development, unset origins fail closed to an empty list and
    wildcard origins ('*') are always rejected.
    """
    app_env = load_app_env()
    is_dev = app_env == "development"
    raw = os.getenv("AIOPS_CORS_ORIGINS")

    if raw is None or not raw.strip():
        return list(DEFAULT_DEV_CORS_ORIGINS) if is_dev else []

    origins: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        cleaned = part.strip().rstrip("/")
        if not cleaned:
            continue
        if "*" in cleaned:
            raise AuthConfigurationError(
                "Wildcard CORS origins ('*') are not permitted in AIOPS_CORS_ORIGINS."
            )
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise AuthConfigurationError(
                f"Invalid CORS origin '{cleaned}': must start with http:// or https://."
            )
        if cleaned not in seen:
            seen.add(cleaned)
            origins.append(cleaned)

    if not origins:
        raise AuthConfigurationError(
            "AIOPS_CORS_ORIGINS must contain at least one valid origin when set."
        )
    return origins


# ---------------------------------------------------------------------------
# Database Engine Configuration & Initialization
# ---------------------------------------------------------------------------

def configure_auth_store(custom_engine: Optional[Engine] = None) -> None:
    """Bind the auth repository to a specific SQLAlchemy Engine (for tests)."""
    global _active_engine, _SessionLocal, _tables_initialized
    with _db_lock:
        _active_engine = custom_engine or default_engine
        _SessionLocal = sessionmaker(
            bind=_active_engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        _tables_initialized = False


def init_auth_store() -> bool:
    """Idempotently initialize AIOps auth tables under AiopsBase."""
    global _tables_initialized
    with _db_lock:
        if _tables_initialized:
            return True
        try:
            AiopsBase.metadata.create_all(bind=_active_engine, checkfirst=True)
            _tables_initialized = True
            return True
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to initialize persistent auth tables",
                extra={
                    "event": "auth_db_init_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )
            return False


def _open_session():
    if not init_auth_store():
        raise AuthDatabaseError("Persistent authentication store is unavailable.")
    with _db_lock:
        session_factory = _SessionLocal
    return session_factory()


# ---------------------------------------------------------------------------
# Password Security (Argon2id)
# ---------------------------------------------------------------------------

def _validate_password_input(
    plain_password: str,
    *,
    min_length: Optional[int] = None,
) -> str:
    if not isinstance(plain_password, str) or not plain_password or not plain_password.strip():
        raise InvalidPasswordError("Password must not be empty.")
    if "\x00" in plain_password:
        raise InvalidPasswordError("Password contains invalid characters.")
    if min_length is not None and len(plain_password) < min_length:
        raise InvalidPasswordError(
            f"Password must contain at least {min_length} characters."
        )
    if len(plain_password) > MAX_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )
    return plain_password


def _validate_new_password(plain_password: str) -> str:
    return _validate_password_input(plain_password, min_length=MIN_PASSWORD_LENGTH)


def hash_password(plain_password: str) -> str:
    """Hash a validated password with Argon2id via argon2-cffi."""
    validated = _validate_password_input(plain_password)
    return _PASSWORD_HASHER.hash(validated)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a password against an Argon2id hash safely in bounded length."""
    if (
        not isinstance(plain_password, str)
        or not plain_password
        or "\x00" in plain_password
        or len(plain_password) > MAX_PASSWORD_LENGTH
    ):
        return False
    if not isinstance(password_hash, str) or not password_hash.startswith("$argon2id$"):
        return False
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, plain_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ---------------------------------------------------------------------------
# Administrative Audit Recording & Sanitization (Append-Only)
# ---------------------------------------------------------------------------

def _is_sensitive_audit_key(key: str) -> bool:
    normalized = key.strip().lower()
    if (
        normalized in _AUDIT_SAFE_TOKEN_OR_KEY_FIELDS
        or normalized.endswith("_token_version")
    ):
        return False
    if normalized in _AUDIT_SENSITIVE_KEYS:
        return True
    if any(token in normalized for token in _AUDIT_SENSITIVE_KEY_SUBSTRINGS):
        return True
    if (
        normalized == "token"
        or normalized.endswith("_token")
        or normalized.startswith("token_")
    ):
        return True
    return False


def _scrub_audit_string(value: str) -> str:
    scrubbed = value
    for pattern in _AUDIT_SECRET_VALUE_PATTERNS:
        scrubbed = pattern.sub("[REDACTED]", scrubbed)
    if len(scrubbed) > 512:
        scrubbed = scrubbed[:509] + "..."
    return scrubbed


def _sanitize_audit_value(value: Any, *, _depth: int = 0) -> Any:
    if _depth >= 4:
        return "[TRUNCATED]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, datetime):
        return _format_dt(value)
    if isinstance(value, str):
        return _scrub_audit_string(value)
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_audit_value(item, _depth=_depth + 1)
            for item in list(value)[:50]
        ]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            key_str = str(raw_k).strip()
            if not key_str or _is_sensitive_audit_key(key_str):
                continue
            if len(key_str) > 64:
                key_str = key_str[:64]
            cleaned[key_str] = _sanitize_audit_value(raw_v, _depth=_depth + 1)
            if len(cleaned) >= 50:
                break
        return cleaned
    raise ValueError(f"Unsupported audit metadata value type: {type(value).__name__}.")


def _sanitize_audit_details(
    details: Optional[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    if details is None:
        return None
    if not isinstance(details, dict):
        raise ValueError("Audit details must be a dictionary.")
    return _sanitize_audit_value(details, _depth=0)


def _validate_role_for_actor(role: Any, *, allow_ingestor: bool = False) -> str:
    if not isinstance(role, str) or not role.strip():
        raise InvalidRoleError("Actor role must be a non-empty string.")
    cleaned_role = role.strip().upper()
    if allow_ingestor and cleaned_role == API_KEY_ROLE:
        return API_KEY_ROLE
    return _validate_user_role(cleaned_role)


def _resolve_actor(
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    *,
    allow_ingestor: bool = False,
) -> tuple[Optional[str], Optional[str]]:
    """
    Resolve and validate an optional actor principal or (actor_id, actor_role).

    * When no actor arguments are provided (all None), returns (None, None) to
      represent an internal/system call without an authenticated operator; callers
      must never treat (None, None) as an authenticated ADMIN.
    * When any actor argument is provided, both a valid actor_id and a valid
      actor_role are strictly required; incomplete dicts or unpaired IDs/roles
      fail closed.
    """
    from_actor_id: Optional[str] = None
    from_actor_role: Optional[str] = None

    if actor is not None:
        if isinstance(actor, AuthenticatedPrincipal):
            if actor.principal_type != "user" and not allow_ingestor:
                raise InvalidRoleError("Only operator users can perform this action.")
            from_actor_id = _validate_identifier(actor.actor_id, "actor_id")
            from_actor_role = _validate_role_for_actor(
                actor.role, allow_ingestor=allow_ingestor
            )
        elif isinstance(actor, dict):
            raw_id = actor.get("user_id") if "user_id" in actor else actor.get("actor_id")
            if raw_id is None or not str(raw_id).strip():
                raise ValueError(
                    "Actor dictionary must include a valid 'user_id' or 'actor_id'."
                )
            if "role" not in actor or actor.get("role") is None or not str(actor.get("role")).strip():
                raise ValueError("Actor dictionary must include a valid 'role'.")
            from_actor_id = _validate_identifier(str(raw_id), "actor_id")
            from_actor_role = _validate_role_for_actor(
                actor.get("role"), allow_ingestor=allow_ingestor
            )
        else:
            raise ValueError("actor must be an AuthenticatedPrincipal or dict.")

    explicit_actor_id = (
        _validate_identifier(actor_id, "actor_id")
        if actor_id is not None
        else None
    )
    explicit_actor_role = (
        _validate_role_for_actor(actor_role, allow_ingestor=allow_ingestor)
        if actor_role is not None
        else None
    )

    if (
        from_actor_id is not None
        and explicit_actor_id is not None
        and from_actor_id != explicit_actor_id
    ):
        raise ValueError("Conflicting actor_id arguments provided.")
    if (
        from_actor_role is not None
        and explicit_actor_role is not None
        and from_actor_role != explicit_actor_role
    ):
        raise ValueError("Conflicting actor_role arguments provided.")

    resolved_id = explicit_actor_id if explicit_actor_id is not None else from_actor_id
    resolved_role = (
        explicit_actor_role if explicit_actor_role is not None else from_actor_role
    )

    if (resolved_id is None) != (resolved_role is None):
        raise ValueError(
            "Both actor_id and actor_role must be supplied together when specifying an actor."
        )

    return resolved_id, resolved_role


def _require_admin_actor(
    resolved_actor_id: Optional[str],
    resolved_actor_role: Optional[str],
) -> None:
    """
    Enforce ADMIN authorization whenever an actor is supplied to an admin-only
    service helper. Omitted actors (None, None) are only allowed for explicitly
    trusted internal/system call sites and are never treated as authenticated ADMINs.
    """
    if resolved_actor_id is not None and resolved_actor_role != "ADMIN":
        raise InsufficientRoleError(
            "Only ADMIN operators can perform administrative write operations."
        )


def _verify_admin_actor_in_session(
    session,
    resolved_actor_id: Optional[str],
    resolved_actor_role: Optional[str],
) -> None:
    """Verify supplied actor role and, when persisted in DB, live active ADMIN status."""
    _require_admin_actor(resolved_actor_id, resolved_actor_role)
    if resolved_actor_id is None:
        return
    actor_row = session.execute(
        select(AiopsUser).where(AiopsUser.user_id == resolved_actor_id)
    ).scalar_one_or_none()
    if actor_row is not None and (
        not bool(actor_row.is_active) or actor_row.role != "ADMIN"
    ):
        raise InsufficientRoleError(
            "Acting operator account is inactive or lacks ADMIN role."
        )


def serialize_admin_audit_event(row: AiopsAdminAuditEvent) -> dict:
    """Serialize an AiopsAdminAuditEvent row without exposing sensitive fields."""
    details = (
        _sanitize_audit_details(row.details_json)
        if isinstance(row.details_json, dict)
        else row.details_json
    )
    return {
        "audit_id": row.audit_id,
        "action": row.action,
        "actor_id": row.actor_id,
        "actor_role": row.actor_role,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "details": details,
        "created_at": _format_dt(row.created_at),
    }


_serialize_admin_audit_event = serialize_admin_audit_event


def append_admin_audit_event(
    session,
    *,
    action: str,
    target_type: str,
    target_id: str,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
    created_at: Optional[datetime] = None,
) -> AiopsAdminAuditEvent:
    """
    Append an AiopsAdminAuditEvent inside an active SQLAlchemy session.

    Sanitizes details_json before adding the row; the caller owns transaction
    commit/rollback so primary mutations and audit records succeed or fail together.
    """
    if not isinstance(action, str) or not _AUDIT_ACTION_PATTERN.match(action.strip()):
        raise ValueError("Audit action must be 2-64 valid characters.")
    if not isinstance(target_type, str) or not _AUDIT_TARGET_TYPE_PATTERN.match(target_type.strip()):
        raise ValueError("Audit target_type must be 2-32 valid characters.")
    clean_target_id = _validate_identifier(target_id, "target_id")
    clean_actor_id, clean_actor_role = _resolve_actor(
        actor_id=actor_id,
        actor_role=actor_role,
        allow_ingestor=True,
    )
    if created_at is not None and not isinstance(created_at, datetime):
        raise ValueError("Audit created_at must be a datetime instance or None.")
    sanitized_details = _sanitize_audit_details(details)
    utc_created = _as_utc(created_at) or _utc_now()

    event_row = AiopsAdminAuditEvent(
        audit_id=f"AUD-{uuid.uuid4().hex[:16]}",
        action=action.strip(),
        actor_id=clean_actor_id,
        actor_role=clean_actor_role,
        target_type=target_type.strip(),
        target_id=clean_target_id,
        details_json=sanitized_details,
        created_at=utc_created,
    )
    session.add(event_row)
    return event_row


def record_admin_audit_event(
    *,
    action: str,
    target_type: str,
    target_id: str,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    details: Optional[dict[str, Any]] = None,
) -> dict:
    """Persist a single append-only AiopsAdminAuditEvent record atomically."""
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
        allow_ingestor=True,
    )
    try:
        with _open_session() as session:
            try:
                row = append_admin_audit_event(
                    session,
                    action=action,
                    target_type=target_type,
                    target_id=target_id,
                    actor_id=resolved_actor_id,
                    actor_role=resolved_actor_role,
                    details=details,
                )
                session.commit()
            except Exception:
                session.rollback()
                raise
            session.refresh(row)
            logger.info(
                "AIOps: Recorded administrative audit event",
                extra={
                    "event": "auth_admin_audit_recorded",
                    "context": {
                        "audit_id": row.audit_id,
                        "action": row.action,
                        "target_type": row.target_type,
                        "target_id": row.target_id,
                    },
                },
            )
            return serialize_admin_audit_event(row)
    except (ValueError, InvalidRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error recording admin audit event",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error recording administrative audit event.") from exc


def _validate_pagination(limit: int, offset: int) -> tuple[int, int]:
    if type(limit) is not int or limit < 1 or limit > MAX_ADMIN_LIST_LIMIT:
        raise ValueError(
            f"limit must be an integer between 1 and {MAX_ADMIN_LIST_LIMIT}."
        )
    if type(offset) is not int or offset < 0 or offset > MAX_ADMIN_LIST_OFFSET:
        raise ValueError(
            f"offset must be an integer between 0 and {MAX_ADMIN_LIST_OFFSET}."
        )
    return limit, offset


def list_admin_audit_events(
    *,
    limit: int = DEFAULT_ADMIN_LIST_LIMIT,
    offset: int = 0,
    action: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    actor_id: Optional[str] = None,
) -> list[dict]:
    """Read-only listing of append-only administrative audit events (newest first)."""
    clean_limit, clean_offset = _validate_pagination(limit, offset)
    stmt = select(AiopsAdminAuditEvent)
    if action is not None:
        if not isinstance(action, str) or not _AUDIT_ACTION_PATTERN.match(action.strip()):
            raise ValueError("Audit action must be 2-64 valid characters.")
        stmt = stmt.where(AiopsAdminAuditEvent.action == action.strip())
    if target_type is not None:
        if not isinstance(target_type, str) or not _AUDIT_TARGET_TYPE_PATTERN.match(target_type.strip()):
            raise ValueError("Audit target_type must be 2-32 valid characters.")
        stmt = stmt.where(AiopsAdminAuditEvent.target_type == target_type.strip())
    if target_id is not None:
        stmt = stmt.where(
            AiopsAdminAuditEvent.target_id == _validate_identifier(target_id, "target_id")
        )
    if actor_id is not None:
        stmt = stmt.where(
            AiopsAdminAuditEvent.actor_id == _validate_identifier(actor_id, "actor_id")
        )

    stmt = (
        stmt.order_by(
            AiopsAdminAuditEvent.created_at.desc(),
            AiopsAdminAuditEvent.audit_id.desc(),
        )
        .limit(clean_limit)
        .offset(clean_offset)
    )
    try:
        with _open_session() as session:
            rows = session.execute(stmt).scalars().all()
            return [serialize_admin_audit_event(row) for row in rows]
    except AuthDatabaseError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error listing admin audit events",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error listing administrative audit events.") from exc


# ---------------------------------------------------------------------------
# User Management
# ---------------------------------------------------------------------------

def _validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise InvalidUsernameError("Username must be a string.")
    cleaned = username.strip()
    if not _USERNAME_PATTERN.match(cleaned):
        raise InvalidUsernameError(
            "Username must be 3-64 characters using letters, digits, '.', '_', or '-'."
        )
    return cleaned


def _validate_display_name(display_name: str) -> str:
    if not isinstance(display_name, str) or not display_name.strip():
        raise ValueError("Display name must not be empty.")
    cleaned = display_name.strip()
    if len(cleaned) > MAX_DISPLAY_NAME_LENGTH:
        raise ValueError(
            f"Display name must not exceed {MAX_DISPLAY_NAME_LENGTH} characters."
        )
    return cleaned


def _validate_user_role(role: str) -> str:
    if not isinstance(role, str):
        raise InvalidRoleError("Role must be a string.")
    cleaned = role.strip().upper()
    if cleaned not in USER_ROLES:
        raise InvalidRoleError(f"Role must be one of {USER_ROLES}.")
    return cleaned


def _validate_identifier(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string.")
    cleaned = value.strip()
    if not _ID_PATTERN.match(cleaned):
        raise ValueError(f"Invalid {label} format.")
    return cleaned


def serialize_user(user: AiopsUser) -> dict:
    """Serialize an AiopsUser record without exposing password_hash."""
    return {
        "user_id": user.user_id,
        "username": user.username,
        "display_name": user.display_name,
        "role": user.role,
        "is_active": bool(user.is_active),
        "token_version": int(user.token_version),
        "created_at": _format_dt(user.created_at),
        "updated_at": _format_dt(user.updated_at),
        "last_login_at": _format_dt(user.last_login_at),
    }


_serialize_user = serialize_user


def _build_active_admin_lock_query():
    """
    Build the deterministic active-ADMIN locking query.

    In PostgreSQL READ COMMITTED, SELECT ... FOR UPDATE ordered by AiopsUser.id ASC
    serializes concurrent ADMIN deactivation/demotion transactions before counting.
    SQLite ignores FOR UPDATE and does not provide PostgreSQL row-level locking.
    """
    return (
        select(AiopsUser.user_id)
        .where(
            and_(
                AiopsUser.role == "ADMIN",
                AiopsUser.is_active.is_(True),
            )
        )
        .order_by(AiopsUser.id.asc())
        .with_for_update()
    )


def _ensure_not_last_active_admin(
    session,
    target_user: AiopsUser,
    *,
    action_label: str,
) -> None:
    if not (bool(target_user.is_active) and target_user.role == "ADMIN"):
        return
    locked_active_admin_ids = session.execute(
        _build_active_admin_lock_query()
    ).scalars().all()
    # Re-read target_user after acquiring row locks so concurrent PostgreSQL
    # READ COMMITTED transitions committed ahead of this transaction are observed.
    session.refresh(target_user)
    if not (bool(target_user.is_active) and target_user.role == "ADMIN"):
        return
    other_active_admins = sum(
        1 for admin_uid in locked_active_admin_ids if admin_uid != target_user.user_id
    )
    if other_active_admins == 0:
        raise LastAdminProtectionError(
            f"Cannot {action_label} the last active ADMIN account."
        )


def list_users(
    *,
    include_inactive: bool = True,
    role: Optional[str] = None,
    limit: int = DEFAULT_ADMIN_LIST_LIMIT,
    offset: int = 0,
) -> list[dict]:
    """List AIOps operator accounts with safe serialized fields."""
    if not isinstance(include_inactive, bool):
        raise ValueError("include_inactive must be a boolean.")
    clean_limit, clean_offset = _validate_pagination(limit, offset)
    clean_role = _validate_user_role(role) if role is not None else None

    stmt = select(AiopsUser)
    if not include_inactive:
        stmt = stmt.where(AiopsUser.is_active.is_(True))
    if clean_role is not None:
        stmt = stmt.where(AiopsUser.role == clean_role)
    stmt = (
        stmt.order_by(AiopsUser.created_at.asc(), AiopsUser.user_id.asc())
        .limit(clean_limit)
        .offset(clean_offset)
    )

    try:
        with _open_session() as session:
            rows = session.execute(stmt).scalars().all()
            return [serialize_user(user) for user in rows]
    except AuthDatabaseError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error listing operator accounts",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error listing users.") from exc


def get_user_by_id(user_id: str) -> dict:
    """Retrieve a single AIOps operator account by user_id."""
    clean_user_id = _validate_identifier(user_id, "user_id")
    try:
        with _open_session() as session:
            user = session.execute(
                select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise UserNotFoundError(f"User '{clean_user_id}' not found.")
            return serialize_user(user)
    except (UserNotFoundError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error retrieving operator account",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error retrieving user.") from exc


def create_user(
    username: str,
    display_name: str,
    password: str,
    role: str,
    *,
    is_active: bool = True,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """Create a persistent AIOps operator with an Argon2id password hash."""
    clean_username = _validate_username(username)
    clean_display = _validate_display_name(display_name)
    clean_role = _validate_user_role(role)
    if not isinstance(is_active, bool):
        raise ValueError("is_active must be a boolean.")
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)

    validated_password = _validate_new_password(password)
    pw_hash = _PASSWORD_HASHER.hash(validated_password)
    now_dt = _utc_now()
    user_id = f"USR-{uuid.uuid4().hex[:16]}"

    user = AiopsUser(
        user_id=user_id,
        username=clean_username,
        display_name=clean_display,
        password_hash=pw_hash,
        role=clean_role,
        is_active=is_active,
        token_version=1,
        created_at=now_dt,
        updated_at=now_dt,
        last_login_at=None,
    )

    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                session.add(user)
                append_admin_audit_event(
                    session,
                    action="user_created",
                    target_type="user",
                    target_id=user_id,
                    actor_id=resolved_actor_id,
                    actor_role=resolved_actor_role,
                    details={
                        "username": clean_username,
                        "role": clean_role,
                        "is_active": is_active,
                    },
                    created_at=now_dt,
                )
                session.commit()
            except IntegrityError as exc:
                session.rollback()
                existing_username = None
                try:
                    existing_username = session.execute(
                        select(AiopsUser.user_id).where(
                            AiopsUser.username == clean_username
                        )
                    ).scalar_one_or_none()
                except SQLAlchemyError:
                    existing_username = None
                err_detail = str(getattr(exc, "orig", exc) or exc).lower()
                if existing_username is not None or "username" in err_detail:
                    raise DuplicateUsernameError(
                        f"Username '{clean_username}' already exists."
                    ) from exc
                logger.error(
                    "AIOps: Database integrity error creating operator account",
                    extra={
                        "event": "auth_db_error",
                        "context": {"error_type": type(exc).__name__},
                    },
                )
                raise AuthDatabaseError("Database integrity error creating user.") from exc
            except Exception:
                session.rollback()
                raise
            session.refresh(user)
            logger.info(
                "AIOps: Created operator account",
                extra={
                    "event": "auth_user_created",
                    "context": {"user_id": user.user_id, "role": user.role},
                },
            )
            return serialize_user(user)
    except (DuplicateUsernameError, InsufficientRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error creating operator account",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error creating user.") from exc


def update_user_profile(
    user_id: str,
    *,
    display_name: Optional[str] = None,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """Update permitted profile fields (display_name) and record an audit event."""
    clean_user_id = _validate_identifier(user_id, "user_id")
    if display_name is None:
        raise ValueError("At least one permitted profile field must be provided.")
    clean_display = _validate_display_name(display_name)
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)

    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                user = session.execute(
                    select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError(f"User '{clean_user_id}' not found.")
                if user.display_name != clean_display:
                    now_dt = _utc_now()
                    user.display_name = clean_display
                    user.updated_at = now_dt
                    append_admin_audit_event(
                        session,
                        action="user_profile_updated",
                        target_type="user",
                        target_id=clean_user_id,
                        actor_id=resolved_actor_id,
                        actor_role=resolved_actor_role,
                        details={"updated_fields": ["display_name"]},
                        created_at=now_dt,
                    )
                    session.commit()
                    session.refresh(user)
                    logger.info(
                        "AIOps: Updated operator profile",
                        extra={
                            "event": "auth_user_profile_updated",
                            "context": {"user_id": clean_user_id},
                        },
                    )
                return serialize_user(user)
            except Exception:
                session.rollback()
                raise
    except (UserNotFoundError, InsufficientRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error updating operator profile",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error updating user profile.") from exc


def update_user_role(
    user_id: str,
    role: str,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Change an operator's role strictly within ADMIN/ANALYST/VIEWER.

    Prevents self-demotion/self-role-change and protects the last active ADMIN.
    """
    clean_user_id = _validate_identifier(user_id, "user_id")
    clean_role = _validate_user_role(role)
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)

    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                user = session.execute(
                    select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError(f"User '{clean_user_id}' not found.")

                if (
                    resolved_actor_id is not None
                    and resolved_actor_id == user.user_id
                    and clean_role != user.role
                ):
                    raise SelfActionNotAllowedError(
                        "Operators cannot change or demote their own role."
                    )

                if user.role == "ADMIN" and clean_role != "ADMIN":
                    _ensure_not_last_active_admin(
                        session,
                        user,
                        action_label="demote",
                    )

                if user.role != clean_role:
                    previous_role = user.role
                    now_dt = _utc_now()
                    user.role = clean_role
                    user.updated_at = now_dt
                    append_admin_audit_event(
                        session,
                        action="user_role_changed",
                        target_type="user",
                        target_id=clean_user_id,
                        actor_id=resolved_actor_id,
                        actor_role=resolved_actor_role,
                        details={
                            "previous_role": previous_role,
                            "new_role": clean_role,
                        },
                        created_at=now_dt,
                    )
                    session.commit()
                    session.refresh(user)
                    logger.info(
                        "AIOps: Updated operator role",
                        extra={
                            "event": "auth_user_role_updated",
                            "context": {
                                "user_id": clean_user_id,
                                "previous_role": previous_role,
                                "new_role": clean_role,
                            },
                        },
                    )
                return serialize_user(user)
            except Exception:
                session.rollback()
                raise
    except (
        UserNotFoundError,
        InsufficientRoleError,
        AdminSafetyError,
        AuthDatabaseError,
    ):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error updating operator role",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error updating user role.") from exc


def authenticate_user(username: str, password: str) -> AuthenticatedPrincipal:
    """Verify username and Argon2id password, updating last_login_at on success."""
    if not isinstance(username, str) or not username.strip() or not _USERNAME_PATTERN.match(username.strip()):
        _run_dummy_password_verify(password)
        raise InvalidCredentialsError("Invalid username or password.")

    clean_username = username.strip()
    try:
        with _open_session() as session:
            user = session.execute(
                select(AiopsUser).where(AiopsUser.username == clean_username)
            ).scalar_one_or_none()

            if user is None:
                _run_dummy_password_verify(password)
                raise InvalidCredentialsError("Invalid username or password.")

            if not verify_password(password, user.password_hash):
                raise InvalidCredentialsError("Invalid username or password.")

            if not user.is_active:
                raise InactiveAccountError("User account is inactive.")

            now_dt = _utc_now()
            user.last_login_at = now_dt
            session.commit()

            logger.info(
                "AIOps: Operator authenticated",
                extra={
                    "event": "auth_login_succeeded",
                    "context": {"user_id": user.user_id, "role": user.role},
                },
            )
            return AuthenticatedPrincipal(
                principal_type="user",
                actor_id=user.user_id,
                username=user.username,
                display_name=user.display_name,
                role=user.role,
                token_version=int(user.token_version),
            )
    except (InvalidCredentialsError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error authenticating user",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error during authentication.") from exc


def bump_token_version(user_id: str) -> int:
    """Increment token_version for a user, immediately revoking older JWTs."""
    clean_user_id = _validate_identifier(user_id, "user_id")
    try:
        with _open_session() as session:
            user = session.execute(
                select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise UserNotFoundError(f"User '{clean_user_id}' not found.")
            new_version = int(user.token_version) + 1
            user.token_version = new_version
            user.updated_at = _utc_now()
            session.commit()
            logger.info(
                "AIOps: Incremented operator token_version",
                extra={
                    "event": "auth_token_version_bumped",
                    "context": {"user_id": clean_user_id, "token_version": new_version},
                },
            )
            return new_version
    except (UserNotFoundError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error incrementing token_version",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error updating token version.") from exc


def set_user_active(
    user_id: str,
    is_active: bool,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Enable or disable an operator account safely with token revocation & audit trail.

    Deactivating an account increments token_version so existing JWTs remain
    invalidated even if the account is later reactivated. Prevents self-deactivation
    and prevents deactivation of the last active ADMIN.
    """
    clean_user_id = _validate_identifier(user_id, "user_id")
    if not isinstance(is_active, bool):
        raise ValueError("is_active must be a boolean.")
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)

    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                user = session.execute(
                    select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError(f"User '{clean_user_id}' not found.")

                if not is_active:
                    if resolved_actor_id is not None and resolved_actor_id == user.user_id:
                        raise SelfActionNotAllowedError(
                            "Administrators cannot deactivate their own account."
                        )
                    _ensure_not_last_active_admin(
                        session,
                        user,
                        action_label="deactivate",
                    )

                was_active = bool(user.is_active)
                if was_active != is_active:
                    now_dt = _utc_now()
                    user.is_active = is_active
                    user.updated_at = now_dt
                    if not is_active:
                        user.token_version = int(user.token_version) + 1
                    append_admin_audit_event(
                        session,
                        action="user_deactivated" if not is_active else "user_activated",
                        target_type="user",
                        target_id=clean_user_id,
                        actor_id=resolved_actor_id,
                        actor_role=resolved_actor_role,
                        details={
                            "previous_is_active": was_active,
                            "new_is_active": is_active,
                            "token_version": int(user.token_version),
                        },
                        created_at=now_dt,
                    )
                    session.commit()
                    session.refresh(user)
                    logger.info(
                        "AIOps: Updated operator active status",
                        extra={
                            "event": "auth_user_status_updated",
                            "context": {
                                "user_id": clean_user_id,
                                "is_active": is_active,
                                "token_version": int(user.token_version),
                            },
                        },
                    )
                return serialize_user(user)
            except Exception:
                session.rollback()
                raise
    except (
        UserNotFoundError,
        InsufficientRoleError,
        AdminSafetyError,
        AuthDatabaseError,
    ):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error updating user active status",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error updating user active state.") from exc


def change_user_password(
    user_id: str,
    current_password: str,
    new_password: str,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Change an active user's password after verifying current_password.

    Enforces MIN_PASSWORD_LENGTH on new_password while preserving verification
    compatibility for legacy password hashes. Increments token_version and
    records a non-sensitive audit event in the same transaction.
    """
    clean_user_id = _validate_identifier(user_id, "user_id")
    validated_new = _validate_new_password(new_password)
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )

    try:
        with _open_session() as session:
            try:
                user = session.execute(
                    select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError(f"User '{clean_user_id}' not found.")
                if resolved_actor_id is not None and resolved_actor_id != user.user_id:
                    raise InsufficientRoleError(
                        "Users may only change their own password."
                    )
                if not user.is_active:
                    raise InactiveAccountError("User account is inactive.")
                if not verify_password(current_password, user.password_hash):
                    raise InvalidCredentialsError("Current password is incorrect.")

                now_dt = _utc_now()
                new_version = int(user.token_version) + 1
                user.password_hash = _PASSWORD_HASHER.hash(validated_new)
                user.token_version = new_version
                user.updated_at = now_dt
                append_admin_audit_event(
                    session,
                    action="user_password_changed",
                    target_type="user",
                    target_id=clean_user_id,
                    actor_id=resolved_actor_id or user.user_id,
                    actor_role=resolved_actor_role or user.role,
                    details={"token_version": new_version},
                    created_at=now_dt,
                )
                session.commit()
                session.refresh(user)
                logger.info(
                    "AIOps: Operator password updated",
                    extra={
                        "event": "auth_user_password_changed",
                        "context": {
                            "user_id": clean_user_id,
                            "token_version": new_version,
                        },
                    },
                )
                return serialize_user(user)
            except Exception:
                session.rollback()
                raise
    except (
        UserNotFoundError,
        InsufficientRoleError,
        InvalidCredentialsError,
        AuthDatabaseError,
    ):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error changing user password",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error changing password.") from exc


def reset_user_password(
    user_id: str,
    new_password: str,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Administrator-initiated password reset.

    Requires new_password >= MIN_PASSWORD_LENGTH, increments token_version,
    and records a non-sensitive audit event in the same transaction.
    """
    clean_user_id = _validate_identifier(user_id, "user_id")
    validated_new = _validate_new_password(new_password)
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)

    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                user = session.execute(
                    select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
                ).scalar_one_or_none()
                if user is None:
                    raise UserNotFoundError(f"User '{clean_user_id}' not found.")

                now_dt = _utc_now()
                new_version = int(user.token_version) + 1
                user.password_hash = _PASSWORD_HASHER.hash(validated_new)
                user.token_version = new_version
                user.updated_at = now_dt
                append_admin_audit_event(
                    session,
                    action="user_password_reset",
                    target_type="user",
                    target_id=clean_user_id,
                    actor_id=resolved_actor_id,
                    actor_role=resolved_actor_role,
                    details={"token_version": new_version},
                    created_at=now_dt,
                )
                session.commit()
                session.refresh(user)
                logger.info(
                    "AIOps: Administrator reset operator password",
                    extra={
                        "event": "auth_user_password_reset",
                        "context": {
                            "user_id": clean_user_id,
                            "token_version": new_version,
                        },
                    },
                )
                return serialize_user(user)
            except Exception:
                session.rollback()
                raise
    except (UserNotFoundError, InsufficientRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error resetting user password",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error resetting password.") from exc


# ---------------------------------------------------------------------------
# JWT Creation & Live DB Verification
# ---------------------------------------------------------------------------

def create_access_token(
    principal: Union[AuthenticatedPrincipal, dict],
    *,
    config: Optional[AuthConfig] = None,
) -> dict:
    """Mint a signed HS256 JWT with required claims; fails closed without strong secret."""
    cfg = config if config is not None else load_auth_config(require_secret=True)
    secret = _validate_secret_value(cfg.auth_secret, required=True)

    if isinstance(principal, AuthenticatedPrincipal):
        if principal.principal_type != "user":
            raise InvalidRoleError("Only operator users can be issued JWT access tokens.")
        actor_id = principal.actor_id
        role = principal.role
        token_version = principal.token_version
    elif isinstance(principal, dict):
        actor_id = principal.get("user_id") or principal.get("actor_id")
        role = principal.get("role")
        token_version = principal.get("token_version")
    else:
        raise ValueError("Principal must be an AuthenticatedPrincipal or dict.")

    clean_actor_id = _validate_identifier(str(actor_id or ""), "user_id")
    clean_role = _validate_user_role(str(role or ""))
    if type(token_version) is not int or token_version < 1:
        raise ValueError("token_version must be a positive integer.")

    now_dt = _utc_now()
    exp_dt = now_dt + timedelta(minutes=cfg.access_token_ttl_minutes)
    payload = {
        "sub": clean_actor_id,
        "tv": token_version,
        "role": clean_role,
        "iss": cfg.issuer,
        "aud": cfg.audience,
        "iat": int(now_dt.timestamp()),
        "exp": int(exp_dt.timestamp()),
        "jti": uuid.uuid4().hex,
    }
    encoded_token = jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)
    return {
        "access_token": encoded_token,
        "token_type": "bearer",
        "expires_at": exp_dt.isoformat(),
        "expires_in_seconds": cfg.access_token_ttl_minutes * 60,
    }


def verify_bearer_token(
    token: str,
    *,
    config: Optional[AuthConfig] = None,
) -> AuthenticatedPrincipal:
    """
    Verify HS256 JWT signature, required claims, timestamps, and live AiopsUser state.

    Authorizes using the current database role rather than the JWT role claim.
    """
    cfg = config if config is not None else load_auth_config(require_secret=True)
    secret = _validate_secret_value(cfg.auth_secret, required=True)

    if not isinstance(token, str):
        raise InvalidTokenError("Invalid authentication token.")
    clean_token = token.strip()
    if not clean_token or len(clean_token) > MAX_TOKEN_LENGTH or any(ch.isspace() for ch in clean_token):
        raise InvalidTokenError("Invalid authentication token.")

    try:
        header = jwt.get_unverified_header(clean_token)
        if not isinstance(header, dict) or header.get("alg") != JWT_ALGORITHM:
            raise InvalidTokenError("Unsupported JWT signing algorithm.")

        claims = jwt.decode(
            clean_token,
            secret,
            algorithms=[JWT_ALGORITHM],
            issuer=cfg.issuer,
            audience=cfg.audience,
            options={
                "require": ["exp", "iat", "sub", "tv", "role", "iss", "aud", "jti"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except InvalidTokenError:
        raise
    except jwt.PyJWTError as exc:
        raise InvalidTokenError("Invalid or expired authentication token.") from exc

    sub = claims.get("sub")
    tv = claims.get("tv")
    jwt_role = claims.get("role")
    jti = claims.get("jti")
    iat = claims.get("iat")
    exp = claims.get("exp")

    if not isinstance(sub, str) or not _ID_PATTERN.match(sub.strip()):
        raise InvalidTokenError("Invalid token subject.")
    if type(tv) is not int or tv < 1:
        raise InvalidTokenError("Invalid token_version claim.")
    if not isinstance(jwt_role, str) or jwt_role not in USER_ROLES:
        raise InvalidTokenError("Invalid token role claim.")
    if not isinstance(jti, str) or not jti.strip():
        raise InvalidTokenError("Invalid token identifier.")
    if (
        type(iat) not in (int, float)
        or type(exp) not in (int, float)
        or not math.isfinite(iat)
        or not math.isfinite(exp)
    ):
        raise InvalidTokenError("Invalid token timestamp claims.")
    now_ts = _utc_now().timestamp()
    if iat < 0 or iat > now_ts + 30 or exp <= iat:
        raise InvalidTokenError("Invalid token timestamps.")

    clean_sub = sub.strip()
    try:
        with _open_session() as session:
            user = session.execute(
                select(AiopsUser).where(AiopsUser.user_id == clean_sub)
            ).scalar_one_or_none()
            if user is None:
                raise InvalidTokenError("Authentication principal not found.")
            if not user.is_active:
                raise InactiveAccountError("User account is inactive.")
            if int(user.token_version) != tv:
                raise InvalidTokenError("Authentication token has been revoked.")
            if user.role not in USER_ROLES:
                raise InvalidTokenError("Account role is invalid.")

            return AuthenticatedPrincipal(
                principal_type="user",
                actor_id=user.user_id,
                username=user.username,
                display_name=user.display_name,
                role=user.role,
                token_version=int(user.token_version),
            )
    except (InvalidTokenError, InactiveAccountError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error verifying bearer token",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error verifying authentication token.") from exc


# ---------------------------------------------------------------------------
# API Key Management & Verification (INGESTOR only)
# ---------------------------------------------------------------------------

def _hash_api_key(raw_key: str) -> str:
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return f"{API_KEY_HASH_PREFIX}{digest}"


def _extract_api_key_prefix(raw_key: str) -> Optional[str]:
    if not isinstance(raw_key, str):
        return None
    cleaned = raw_key.strip()
    if not cleaned or len(cleaned) > MAX_API_KEY_LENGTH or "." not in cleaned:
        return None
    prefix, secret_part = cleaned.split(".", 1)
    if not (3 <= len(prefix) <= 16) or len(secret_part) < 16:
        return None
    return prefix


def serialize_api_key(row: AiopsApiKey) -> dict:
    """Serialize an AiopsApiKey row without exposing key_hash or plaintext key."""
    return {
        "key_id": row.key_id,
        "name": row.name,
        "key_prefix": row.key_prefix,
        "role": row.role,
        "is_active": bool(row.is_active),
        "expires_at": _format_dt(row.expires_at),
        "created_by": row.created_by,
        "created_at": _format_dt(row.created_at),
        "last_used_at": _format_dt(row.last_used_at),
    }


_serialize_api_key = serialize_api_key


def _validate_api_key_name(name: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ValueError("API key name must not be empty.")
    cleaned = name.strip()
    if len(cleaned) > MAX_API_KEY_NAME_LENGTH:
        raise ValueError(
            f"API key name must not exceed {MAX_API_KEY_NAME_LENGTH} characters."
        )
    return cleaned


def _validate_api_key_expiry(
    expires_at: Optional[datetime],
    *,
    allow_expired: bool = False,
) -> Optional[datetime]:
    if expires_at is None:
        return None
    if not isinstance(expires_at, datetime):
        raise ValueError("expires_at must be a datetime instance.")
    utc_expires_at = _as_utc(expires_at)
    if utc_expires_at is None:
        return None
    if not allow_expired and utc_expires_at <= _utc_now():
        raise ValueError("API key expiration timestamp must be in the future.")
    return utc_expires_at


def _create_api_key_record(
    name: str,
    *,
    created_by: Optional[str] = None,
    expires_at: Optional[datetime] = None,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    allow_expired: bool = False,
) -> dict:
    clean_name = _validate_api_key_name(name)
    clean_created_by: Optional[str] = None
    if created_by is not None:
        clean_created_by = _validate_identifier(created_by, "created_by")

    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)
    utc_expires_at = _validate_api_key_expiry(
        expires_at,
        allow_expired=allow_expired,
    )

    effective_created_by = (
        clean_created_by if clean_created_by is not None else resolved_actor_id
    )

    now_dt = _utc_now()
    key_id = f"KEY-{uuid.uuid4().hex[:16]}"
    key_prefix = f"ak_{secrets.token_hex(4)}"
    raw_key = f"{key_prefix}.{secrets.token_urlsafe(32)}"
    key_hash = _hash_api_key(raw_key)

    row = AiopsApiKey(
        key_id=key_id,
        name=clean_name,
        key_prefix=key_prefix,
        key_hash=key_hash,
        role=API_KEY_ROLE,
        is_active=True,
        expires_at=utc_expires_at,
        created_by=effective_created_by,
        created_at=now_dt,
        last_used_at=None,
    )

    audit_details: dict[str, Any] = {
        "name": clean_name,
        "key_prefix": key_prefix,
        "role": API_KEY_ROLE,
        "expires_at": _format_dt(utc_expires_at),
    }
    if effective_created_by is not None:
        audit_details["created_by"] = effective_created_by

    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                session.add(row)
                append_admin_audit_event(
                    session,
                    action="api_key_created",
                    target_type="api_key",
                    target_id=key_id,
                    actor_id=resolved_actor_id,
                    actor_role=resolved_actor_role,
                    details=audit_details,
                    created_at=now_dt,
                )
                session.commit()
            except Exception:
                session.rollback()
                raise
            session.refresh(row)
            logger.info(
                "AIOps: Generated INGESTOR API key",
                extra={
                    "event": "auth_api_key_created",
                    "context": {
                        "key_id": row.key_id,
                        "key_prefix": row.key_prefix,
                        "role": row.role,
                    },
                },
            )
            payload = serialize_api_key(row)
            payload["api_key"] = raw_key
            return payload
    except (InsufficientRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error generating API key",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error creating API key.") from exc


def create_api_key(
    name: str,
    *,
    created_by: Optional[str] = None,
    expires_at: Optional[datetime] = None,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Provision an INGESTOR-only API key with future-expiry enforcement and audit logging.

    Stage 2.3 API-key provisioning routes must call create_api_key() exclusively.
    Returns serialized metadata plus the plaintext api_key ONCE in the creation result.
    """
    return _create_api_key_record(
        name,
        created_by=created_by,
        expires_at=expires_at,
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
        allow_expired=False,
    )


def generate_api_key(
    name: str,
    *,
    created_by: Optional[str] = None,
    expires_at: Optional[datetime] = None,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
    allow_expired: bool = True,
) -> dict:
    """
    Legacy/internal INGESTOR API key generator retained for existing callers/tests.

    Preserves `allow_expired=True` by default for existing test fixtures;
    administrative provisioning routes (Stage 2.3+) must use `create_api_key()`,
    which strictly rejects already-expired timestamps.
    """
    # Legacy compatibility wrapper: keep allow_expired=True default for existing callers.
    return _create_api_key_record(
        name,
        created_by=created_by,
        expires_at=expires_at,
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
        allow_expired=allow_expired,
    )


def list_api_keys(
    *,
    include_inactive: bool = True,
    limit: int = DEFAULT_ADMIN_LIST_LIMIT,
    offset: int = 0,
) -> list[dict]:
    """List provisioned INGESTOR API keys without exposing raw keys or hashes."""
    if not isinstance(include_inactive, bool):
        raise ValueError("include_inactive must be a boolean.")
    clean_limit, clean_offset = _validate_pagination(limit, offset)

    stmt = select(AiopsApiKey)
    if not include_inactive:
        stmt = stmt.where(AiopsApiKey.is_active.is_(True))
    stmt = (
        stmt.order_by(AiopsApiKey.created_at.desc(), AiopsApiKey.key_id.asc())
        .limit(clean_limit)
        .offset(clean_offset)
    )

    try:
        with _open_session() as session:
            rows = session.execute(stmt).scalars().all()
            return [serialize_api_key(row) for row in rows]
    except AuthDatabaseError:
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error listing API keys",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error listing API keys.") from exc


def get_api_key_by_id(key_id: str) -> dict:
    """Retrieve a single INGESTOR API key record without exposing raw key or hash."""
    clean_key_id = _validate_identifier(key_id, "key_id")
    try:
        with _open_session() as session:
            row = session.execute(
                select(AiopsApiKey).where(AiopsApiKey.key_id == clean_key_id)
            ).scalar_one_or_none()
            if row is None:
                raise ApiKeyNotFoundError(f"API key '{clean_key_id}' not found.")
            return serialize_api_key(row)
    except (ApiKeyNotFoundError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error retrieving API key",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error retrieving API key.") from exc


def authenticate_api_key(raw_key: str) -> AuthenticatedPrincipal:
    """Authenticate an X-API-Key credential against active, non-expired INGESTOR keys."""
    if not isinstance(raw_key, str):
        raise InvalidCredentialsError("Invalid API key.")
    clean_key = raw_key.strip()
    prefix = _extract_api_key_prefix(clean_key)
    if prefix is None:
        raise InvalidCredentialsError("Invalid API key.")

    expected_hash = _hash_api_key(clean_key)
    now_dt = _utc_now()

    try:
        with _open_session() as session:
            candidates = (
                session.execute(
                    select(AiopsApiKey).where(
                        and_(
                            AiopsApiKey.is_active.is_(True),
                            AiopsApiKey.key_prefix == prefix,
                        )
                    )
                )
                .scalars()
                .all()
            )

            matched_row: Optional[AiopsApiKey] = None
            for candidate in candidates:
                if hmac.compare_digest(candidate.key_hash, expected_hash):
                    matched_row = candidate

            if matched_row is None:
                raise InvalidCredentialsError("Invalid or revoked API key.")

            if matched_row.role != API_KEY_ROLE:
                raise InsufficientRoleError("API key role is not permitted.")

            expires_utc = _as_utc(matched_row.expires_at)
            if expires_utc is not None and expires_utc <= now_dt:
                raise InvalidCredentialsError("API key has expired.")

            principal = AuthenticatedPrincipal(
                principal_type="api_key",
                actor_id=matched_row.key_id,
                username=matched_row.name,
                display_name=matched_row.name,
                role=matched_row.role,
                token_version=None,
            )
            matched_id = matched_row.id
            prev_used = _as_utc(matched_row.last_used_at)
    except (InvalidCredentialsError, InsufficientRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error authenticating API key",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error authenticating API key.") from exc

    # Throttled, best-effort last_used_at update to avoid write contention during ingestion bursts.
    if (
        prev_used is None
        or (now_dt - prev_used).total_seconds() >= LAST_USED_UPDATE_INTERVAL_SECONDS
    ):
        cutoff_dt = now_dt - timedelta(seconds=LAST_USED_UPDATE_INTERVAL_SECONDS)
        try:
            with _open_session() as write_session:
                write_session.execute(
                    update(AiopsApiKey)
                    .where(
                        and_(
                            AiopsApiKey.id == matched_id,
                            (AiopsApiKey.last_used_at.is_(None))
                            | (AiopsApiKey.last_used_at <= cutoff_dt),
                        )
                    )
                    .values(last_used_at=now_dt)
                )
                write_session.commit()
        except (OperationalError, SQLAlchemyError):
            pass

    return principal


def _revoke_api_key_record_internal(
    key_id: str,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    clean_key_id = _validate_identifier(key_id, "key_id")
    resolved_actor_id, resolved_actor_role = _resolve_actor(
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    _require_admin_actor(resolved_actor_id, resolved_actor_role)
    try:
        with _open_session() as session:
            try:
                _verify_admin_actor_in_session(
                    session, resolved_actor_id, resolved_actor_role
                )
                row = session.execute(
                    select(AiopsApiKey).where(AiopsApiKey.key_id == clean_key_id)
                ).scalar_one_or_none()
                if row is None:
                    raise ApiKeyNotFoundError(f"API key '{clean_key_id}' not found.")
                if row.is_active:
                    now_dt = _utc_now()
                    row.is_active = False
                    append_admin_audit_event(
                        session,
                        action="api_key_revoked",
                        target_type="api_key",
                        target_id=clean_key_id,
                        actor_id=resolved_actor_id,
                        actor_role=resolved_actor_role,
                        details={
                            "name": row.name,
                            "key_prefix": row.key_prefix,
                        },
                        created_at=now_dt,
                    )
                    session.commit()
                    session.refresh(row)
                    logger.info(
                        "AIOps: Revoked API key",
                        extra={
                            "event": "auth_api_key_revoked",
                            "context": {
                                "key_id": row.key_id,
                                "key_prefix": row.key_prefix,
                            },
                        },
                    )
                return serialize_api_key(row)
            except Exception:
                session.rollback()
                raise
    except (ApiKeyNotFoundError, InsufficientRoleError, AuthDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error revoking API key",
            extra={
                "event": "auth_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        raise AuthDatabaseError("Database error revoking API key.") from exc


def revoke_api_key_record(
    key_id: str,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Deactivate an INGESTOR API key, record its audit event, and return its safe
    serialized metadata from the same transaction (never exposing raw key or hash).
    """
    return _revoke_api_key_record_internal(
        key_id,
        actor=actor,
        actor_id=actor_id,
        actor_role=actor_role,
    )


def revoke_api_key(
    key_id: str,
    *,
    actor: Optional[Union[AuthenticatedPrincipal, dict]] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> bool:
    """Deactivate an INGESTOR API key by key_id and record an audit event. Returns True if found."""
    try:
        _revoke_api_key_record_internal(
            key_id,
            actor=actor,
            actor_id=actor_id,
            actor_role=actor_role,
        )
        return True
    except ApiKeyNotFoundError:
        return False


# ---------------------------------------------------------------------------
# FastAPI Security Dependencies (for Stage B4.2.4 wiring)
# ---------------------------------------------------------------------------

bearer_scheme = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def _raise_http_auth_error(exc: Exception) -> None:
    if isinstance(exc, AuthConfigurationError):
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration is unavailable or invalid.",
        ) from exc
    if isinstance(exc, AuthDatabaseError):
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        ) from exc
    if isinstance(exc, InsufficientRoleError):
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions for this operation.",
        ) from exc
    if isinstance(exc, (InvalidCredentialsError, InvalidTokenError, InactiveAccountError)):
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    raise exc


async def _authenticate_bearer_credentials(
    credentials: Optional[HTTPAuthorizationCredentials],
    cfg: AuthConfig,
) -> AuthenticatedPrincipal:
    if (
        credentials is None
        or not credentials.scheme
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
        or not credentials.credentials.strip()
    ):
        raise HTTPException(
            status_code=401,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        return await asyncio.to_thread(
            verify_bearer_token,
            credentials.credentials,
            config=cfg,
        )
    except Exception as exc:
        _raise_http_auth_error(exc)


async def _authenticate_api_key_header(
    api_key: Optional[str],
) -> AuthenticatedPrincipal:
    if api_key is None or not api_key.strip():
        raise HTTPException(
            status_code=401,
            detail="API key is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        principal = await asyncio.to_thread(authenticate_api_key, api_key)
    except Exception as exc:
        _raise_http_auth_error(exc)

    if principal.role != API_KEY_ROLE:
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions for this operation.",
        )
    return principal


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> AuthenticatedPrincipal:
    """Validate Bearer JWT token against live AiopsUser database state."""
    try:
        cfg = load_auth_config(require_secret=True)
    except AuthConfigurationError as exc:
        _raise_http_auth_error(exc)

    return await _authenticate_bearer_credentials(credentials, cfg)


def require_roles(*allowed_roles: str):
    """Build a FastAPI dependency enforcing operator membership in allowed_roles."""
    if not allowed_roles:
        raise ValueError("require_roles() requires at least one role.")
    normalized = frozenset(_validate_user_role(role) for role in allowed_roles)

    async def _require_role_dependency(
        principal: AuthenticatedPrincipal = Depends(get_current_user),
    ) -> AuthenticatedPrincipal:
        if principal.principal_type != "user" or principal.role not in normalized:
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions for this operation.",
            )
        return principal

    return _require_role_dependency


def require_roles_if_enabled(*allowed_roles: str):
    """
    Build a FastAPI dependency enforcing operator roles when AIOPS_AUTH_ENABLED=true.

    When AIOPS_AUTH_ENABLED=false, returns None to preserve legacy compatibility.
    When AIOPS_AUTH_ENABLED=true, fails closed on missing/weak secret (503),
    missing/invalid JWT (401), or insufficient role (403).
    """
    if not allowed_roles:
        raise ValueError("require_roles_if_enabled() requires at least one role.")
    normalized = frozenset(_validate_user_role(role) for role in allowed_roles)

    async def _require_role_if_enabled_dependency(
        credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    ) -> Optional[AuthenticatedPrincipal]:
        try:
            cfg = load_auth_config(require_secret=None)
        except AuthConfigurationError as exc:
            _raise_http_auth_error(exc)

        if not cfg.auth_enabled:
            return None

        principal = await _authenticate_bearer_credentials(credentials, cfg)
        if principal.principal_type != "user" or principal.role not in normalized:
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions for this operation.",
            )
        return principal

    return _require_role_if_enabled_dependency


async def require_ingestor_api_key(
    api_key: Optional[str] = Security(api_key_header),
) -> AuthenticatedPrincipal:
    """Validate X-API-Key header for automated INGESTOR log ingestion requests."""
    try:
        load_auth_config(require_secret=False)
    except AuthConfigurationError as exc:
        _raise_http_auth_error(exc)

    return await _authenticate_api_key_header(api_key)


async def require_ingestor_if_enabled(
    api_key: Optional[str] = Security(api_key_header),
) -> Optional[AuthenticatedPrincipal]:
    """
    Validate X-API-Key (INGESTOR only) when AIOPS_AUTH_ENABLED=true.

    Returns None when AIOPS_AUTH_ENABLED=false; fails closed when enabled.
    """
    try:
        cfg = load_auth_config(require_secret=None)
    except AuthConfigurationError as exc:
        _raise_http_auth_error(exc)

    if not cfg.auth_enabled:
        return None

    return await _authenticate_api_key_header(api_key)
