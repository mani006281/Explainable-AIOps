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
from app.incident_models import AiopsApiKey, AiopsBase, AiopsUser
from app.logging.logger import get_logger


logger = get_logger()

USER_ROLES: tuple[str, ...] = ("ADMIN", "ANALYST", "VIEWER")
API_KEY_ROLE: str = "INGESTOR"

MIN_AUTH_SECRET_LENGTH: int = 32
DEFAULT_AUTH_ENABLED: bool = False
DEFAULT_TOKEN_TTL_MINUTES: int = 480
MIN_TOKEN_TTL_MINUTES: int = 5
MAX_TOKEN_TTL_MINUTES: int = 10080

MAX_PASSWORD_LENGTH: int = 128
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


def load_auth_config(*, require_secret: Optional[bool] = None) -> AuthConfig:
    """
    Load and validate authentication environment configuration.

    When APP_ENV is "production" or "prod", AIOPS_AUTH_ENABLED=true (along with a
    valid >= 32-char AIOPS_AUTH_SECRET) is strictly required and fails closed with
    AuthConfigurationError if missing or false.
    Outside production, AIOPS_AUTH_ENABLED=false tolerates an unset AIOPS_AUTH_SECRET
    unless require_secret=True so local development and non-auth tests run safely.
    """
    app_env = os.getenv("APP_ENV", "").strip().lower()
    auth_enabled = _parse_bool_env("AIOPS_AUTH_ENABLED", DEFAULT_AUTH_ENABLED)
    if app_env in ("production", "prod") and not auth_enabled:
        raise AuthConfigurationError(
            "Authentication must be enabled when APP_ENV is 'production' or 'prod' "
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

    In development (APP_ENV=development), defaults to the four local Vite origins
    if AIOPS_CORS_ORIGINS is unset. Outside development, unset origins fail closed
    to an empty list and wildcard origins ('*') are always rejected.
    """
    app_env = os.getenv("APP_ENV", "").strip().lower()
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

def _validate_password_input(plain_password: str) -> str:
    if not isinstance(plain_password, str) or not plain_password or not plain_password.strip():
        raise InvalidPasswordError("Password must not be empty.")
    if "\x00" in plain_password:
        raise InvalidPasswordError("Password contains invalid characters.")
    if len(plain_password) > MAX_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )
    return plain_password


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


def _serialize_user(user: AiopsUser) -> dict:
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


def create_user(
    username: str,
    display_name: str,
    password: str,
    role: str,
    *,
    is_active: bool = True,
) -> dict:
    """Create a persistent AIOps operator with an Argon2id password hash."""
    clean_username = _validate_username(username)
    if not isinstance(display_name, str) or not display_name.strip():
        raise ValueError("Display name must not be empty.")
    clean_display = display_name.strip()
    if len(clean_display) > 128:
        raise ValueError("Display name must not exceed 128 characters.")
    clean_role = _validate_user_role(role)
    if not isinstance(is_active, bool):
        raise ValueError("is_active must be a boolean.")

    pw_hash = hash_password(password)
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
            session.add(user)
            try:
                session.commit()
            except IntegrityError as exc:
                session.rollback()
                raise DuplicateUsernameError(
                    f"Username '{clean_username}' already exists."
                ) from exc
            session.refresh(user)
            logger.info(
                "AIOps: Created operator account",
                extra={
                    "event": "auth_user_created",
                    "context": {"user_id": user.user_id, "role": user.role},
                },
            )
            return _serialize_user(user)
    except DuplicateUsernameError:
        raise
    except AuthDatabaseError:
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


def set_user_active(user_id: str, is_active: bool) -> dict:
    """Enable or disable an operator account in PostgreSQL."""
    clean_user_id = _validate_identifier(user_id, "user_id")
    if not isinstance(is_active, bool):
        raise ValueError("is_active must be a boolean.")
    try:
        with _open_session() as session:
            user = session.execute(
                select(AiopsUser).where(AiopsUser.user_id == clean_user_id)
            ).scalar_one_or_none()
            if user is None:
                raise UserNotFoundError(f"User '{clean_user_id}' not found.")
            user.is_active = is_active
            user.updated_at = _utc_now()
            session.commit()
            session.refresh(user)
            logger.info(
                "AIOps: Updated operator active status",
                extra={
                    "event": "auth_user_status_updated",
                    "context": {"user_id": clean_user_id, "is_active": is_active},
                },
            )
            return _serialize_user(user)
    except (UserNotFoundError, AuthDatabaseError):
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


def _serialize_api_key(row: AiopsApiKey) -> dict:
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


def generate_api_key(
    name: str,
    *,
    created_by: Optional[str] = None,
    expires_at: Optional[datetime] = None,
) -> dict:
    """
    Generate an INGESTOR-only API key, persist only prefix + SHA-256 hash,
    and return the plaintext secret ONCE in the response dict.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("API key name must not be empty.")
    clean_name = name.strip()
    if len(clean_name) > 64:
        raise ValueError("API key name must not exceed 64 characters.")

    clean_created_by: Optional[str] = None
    if created_by is not None:
        clean_created_by = _validate_identifier(created_by, "created_by")

    utc_expires_at = _as_utc(expires_at)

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
        created_by=clean_created_by,
        created_at=_utc_now(),
        last_used_at=None,
    )

    try:
        with _open_session() as session:
            session.add(row)
            session.commit()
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
            payload = _serialize_api_key(row)
            payload["api_key"] = raw_key
            return payload
    except AuthDatabaseError:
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


def revoke_api_key(key_id: str) -> bool:
    """Deactivate an INGESTOR API key by key_id. Returns True if found."""
    clean_key_id = _validate_identifier(key_id, "key_id")
    try:
        with _open_session() as session:
            row = session.execute(
                select(AiopsApiKey).where(AiopsApiKey.key_id == clean_key_id)
            ).scalar_one_or_none()
            if row is None:
                return False
            row.is_active = False
            session.commit()
            logger.info(
                "AIOps: Revoked API key",
                extra={
                    "event": "auth_api_key_revoked",
                    "context": {"key_id": row.key_id, "key_prefix": row.key_prefix},
                },
            )
            return True
    except AuthDatabaseError:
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
