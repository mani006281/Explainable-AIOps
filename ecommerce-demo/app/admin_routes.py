"""
ecommerce-demo/app/admin_routes.py
==================================
Stage 2.3: FastAPI router for AIOps administrator user management, password
change/reset workflows, INGESTOR API-key provisioning/revocation, and
read-only administrative audit-log access.

Security guarantees:
* All administrator endpoints enforce JWT Bearer authentication + ADMIN role
  via `require_roles("ADMIN")`.
* Authenticated self-service password change uses `get_current_user`.
* Actor attribution (`actor=principal`) is derived strictly from the verified
  `AuthenticatedPrincipal`, never from client-supplied payloads.
* Delegates business logic, transaction boundaries, token-version revocation,
  last-active-ADMIN protection, and audit recording to `app.auth`.
* Uses `create_api_key()` exclusively (never legacy `generate_api_key()`).
* Never exposes password hashes, plaintext passwords, API-key hashes, or
  internal database errors in responses or validation errors.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictBool

from app.auth import (
    AdminSafetyError,
    ApiKeyNotFoundError,
    AuthConfigurationError,
    AuthDatabaseError,
    AuthenticatedPrincipal,
    DEFAULT_ADMIN_LIST_LIMIT,
    DuplicateUsernameError,
    InactiveAccountError,
    InsufficientRoleError,
    InvalidCredentialsError,
    InvalidPasswordError,
    InvalidRoleError,
    InvalidUsernameError,
    LastAdminProtectionError,
    MAX_ADMIN_LIST_LIMIT,
    MAX_ADMIN_LIST_OFFSET,
    MAX_API_KEY_NAME_LENGTH,
    MAX_DISPLAY_NAME_LENGTH,
    SelfActionNotAllowedError,
    UserNotFoundError,
    change_user_password,
    create_api_key,
    create_user,
    get_current_user,
    get_user_by_id,
    list_admin_audit_events,
    list_api_keys,
    list_users,
    require_roles,
    reset_user_password,
    revoke_api_key_record,
    set_user_active,
    update_user_profile,
    update_user_role,
)


router = APIRouter(tags=["AIOps Admin"])


# ---------------------------------------------------------------------------
# Strict Request Schemas
# ---------------------------------------------------------------------------

class AdminUserCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=64)
    display_name: str = Field(..., min_length=1, max_length=MAX_DISPLAY_NAME_LENGTH)
    password: SecretStr
    role: str = Field(..., min_length=1, max_length=24)
    is_active: StrictBool = True


class AdminUserProfileUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(..., min_length=1, max_length=MAX_DISPLAY_NAME_LENGTH)


class AdminUserRoleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(..., min_length=1, max_length=24)


class AdminUserStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: StrictBool


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: SecretStr
    new_password: SecretStr


class AdminPasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_password: SecretStr


class AdminApiKeyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=MAX_API_KEY_NAME_LENGTH)
    expires_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Centralized Safe Service-Exception Mapping
# ---------------------------------------------------------------------------

def _raise_admin_http_error(exc: Exception) -> None:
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
    if isinstance(exc, InactiveAccountError):
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    if isinstance(exc, InvalidCredentialsError):
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    if isinstance(exc, (UserNotFoundError, ApiKeyNotFoundError)):
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        ) from exc
    if isinstance(
        exc,
        (
            DuplicateUsernameError,
            LastAdminProtectionError,
            SelfActionNotAllowedError,
        ),
    ):
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from exc
    if isinstance(
        exc,
        (
            AdminSafetyError,
            InvalidUsernameError,
            InvalidRoleError,
            InvalidPasswordError,
            ValueError,
        ),
    ):
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    raise exc


# ---------------------------------------------------------------------------
# Password Management (Self-Service & Admin Reset)
# ---------------------------------------------------------------------------

@router.post("/aiops/auth/password", tags=["AIOps Auth"])
async def aiops_change_own_password(
    payload: PasswordChangeRequest,
    principal: AuthenticatedPrincipal = Depends(get_current_user),
):
    """Change the currently authenticated operator's password and invalidate prior JWTs."""
    try:
        updated_user = await asyncio.to_thread(
            change_user_password,
            principal.actor_id,
            payload.current_password.get_secret_value(),
            payload.new_password.get_secret_value(),
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "Password updated successfully. Existing sessions have been invalidated.",
        "user": updated_user,
    }


# ---------------------------------------------------------------------------
# User Management (ADMIN only)
# ---------------------------------------------------------------------------

@router.get("/aiops/admin/users")
async def aiops_admin_list_users(
    include_inactive: bool = Query(default=True),
    role: Optional[str] = Query(default=None),
    limit: int = Query(default=DEFAULT_ADMIN_LIST_LIMIT, ge=1, le=MAX_ADMIN_LIST_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_ADMIN_LIST_OFFSET),
    _principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """List AIOps operator accounts safely without exposing password hashes."""
    try:
        users = await asyncio.to_thread(
            list_users,
            include_inactive=include_inactive,
            role=role,
            limit=limit,
            offset=offset,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "user_count": len(users),
        "limit": limit,
        "offset": offset,
        "users": users,
    }


@router.get("/aiops/admin/users/{user_id}")
async def aiops_admin_get_user(
    user_id: str,
    _principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Retrieve a single AIOps operator account by user_id."""
    try:
        user = await asyncio.to_thread(get_user_by_id, user_id)
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "user": user,
    }


@router.post("/aiops/admin/users", status_code=201)
async def aiops_admin_create_user(
    payload: AdminUserCreateRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Create a new AIOps operator account with ADMIN/ANALYST/VIEWER role."""
    try:
        created_user = await asyncio.to_thread(
            create_user,
            payload.username,
            payload.display_name,
            payload.password.get_secret_value(),
            payload.role,
            is_active=payload.is_active,
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "Operator account created.",
        "user": created_user,
    }


@router.patch("/aiops/admin/users/{user_id}")
async def aiops_admin_update_user_profile(
    user_id: str,
    payload: AdminUserProfileUpdateRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Update permitted profile fields (display_name) for an AIOps operator."""
    try:
        updated_user = await asyncio.to_thread(
            update_user_profile,
            user_id,
            display_name=payload.display_name,
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "Operator profile updated.",
        "user": updated_user,
    }


@router.patch("/aiops/admin/users/{user_id}/role")
async def aiops_admin_update_user_role(
    user_id: str,
    payload: AdminUserRoleUpdateRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Change an operator's role (prevents self-demotion and last-active-ADMIN loss)."""
    try:
        updated_user = await asyncio.to_thread(
            update_user_role,
            user_id,
            payload.role,
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "Operator role updated.",
        "user": updated_user,
    }


@router.patch("/aiops/admin/users/{user_id}/status")
async def aiops_admin_update_user_status(
    user_id: str,
    payload: AdminUserStatusUpdateRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Activate or deactivate an operator account (revokes JWTs on deactivation)."""
    try:
        updated_user = await asyncio.to_thread(
            set_user_active,
            user_id,
            payload.is_active,
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "Operator status updated.",
        "user": updated_user,
    }


@router.post("/aiops/admin/users/{user_id}/password-reset")
async def aiops_admin_reset_user_password(
    user_id: str,
    payload: AdminPasswordResetRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Administrator-initiated password reset that invalidates target user's JWTs."""
    try:
        updated_user = await asyncio.to_thread(
            reset_user_password,
            user_id,
            payload.new_password.get_secret_value(),
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "Operator password reset successfully. Existing sessions have been invalidated.",
        "user": updated_user,
    }


# ---------------------------------------------------------------------------
# API-Key Provisioning & Revocation (ADMIN only, INGESTOR-only keys)
# ---------------------------------------------------------------------------

@router.get("/aiops/admin/api-keys")
async def aiops_admin_list_api_keys(
    include_inactive: bool = Query(default=True),
    limit: int = Query(default=DEFAULT_ADMIN_LIST_LIMIT, ge=1, le=MAX_ADMIN_LIST_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_ADMIN_LIST_OFFSET),
    _principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """List INGESTOR API keys with safe metadata (never raw keys or hashes)."""
    try:
        api_keys = await asyncio.to_thread(
            list_api_keys,
            include_inactive=include_inactive,
            limit=limit,
            offset=offset,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "api_key_count": len(api_keys),
        "limit": limit,
        "offset": offset,
        "api_keys": api_keys,
    }


@router.post("/aiops/admin/api-keys", status_code=201)
async def aiops_admin_create_api_key(
    payload: AdminApiKeyCreateRequest,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """
    Provision a new INGESTOR-only API key using create_api_key() exclusively.

    Returns the plaintext `api_key` exactly once in the creation response.
    """
    try:
        created_key = await asyncio.to_thread(
            create_api_key,
            payload.name,
            expires_at=payload.expires_at,
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "INGESTOR API key provisioned. Store the api_key securely now; it will not be shown again.",
        "api_key": created_key,
    }


@router.post("/aiops/admin/api-keys/{key_id}/revoke")
async def aiops_admin_revoke_api_key(
    key_id: str,
    principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """Revoke an INGESTOR API key by key_id and return safe metadata from one transaction."""
    try:
        key_record = await asyncio.to_thread(
            revoke_api_key_record,
            key_id,
            actor=principal,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "message": "API key revoked.",
        "api_key": key_record,
    }


# ---------------------------------------------------------------------------
# Administrative Audit Log Access (ADMIN only, strictly read-only)
# ---------------------------------------------------------------------------

@router.get("/aiops/admin/audit-events")
async def aiops_admin_list_audit_events(
    limit: int = Query(default=DEFAULT_ADMIN_LIST_LIMIT, ge=1, le=MAX_ADMIN_LIST_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_ADMIN_LIST_OFFSET),
    action: Optional[str] = Query(default=None, max_length=64),
    target_type: Optional[str] = Query(default=None, max_length=32),
    target_id: Optional[str] = Query(default=None, max_length=64),
    actor_id: Optional[str] = Query(default=None, max_length=64),
    _principal: AuthenticatedPrincipal = Depends(require_roles("ADMIN")),
):
    """List append-only administrative audit events (newest first)."""
    try:
        events = await asyncio.to_thread(
            list_admin_audit_events,
            limit=limit,
            offset=offset,
            action=action,
            target_type=target_type,
            target_id=target_id,
            actor_id=actor_id,
        )
    except Exception as exc:
        _raise_admin_http_error(exc)

    return {
        "service": "ecommerce-aiops",
        "event_count": len(events),
        "limit": limit,
        "offset": offset,
        "events": events,
    }
