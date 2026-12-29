import asyncio
import json
import re
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Optional, Union

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy.exc import SQLAlchemyError

import app.auth as auth_module
import app.incident_store as incident_store_module
from app.auth import (
    AuthConfigurationError,
    AuthDatabaseError,
    AuthenticatedPrincipal,
    InactiveAccountError,
    InvalidCredentialsError,
    UserNotFoundError,
    authenticate_user,
    bump_token_version,
    create_access_token,
    get_current_user,
    init_auth_store,
    load_app_env,
    load_auth_config,
    load_cors_origins,
    require_ingestor_if_enabled,
    require_roles_if_enabled,
)
from app.database import engine as default_engine, test_database_connection
from app.logging.logger import (
    get_logger,
    get_request_id,
    reset_request_id,
    set_request_id,
)

from app.anomaly_detection import (
    AnomalyResult,
    get_detector_status,
    record_observation,
)

from app.incident_store import (
    DEFAULT_ANALYTICS_ENDPOINT_LIMIT,
    DEFAULT_INVESTIGATION_RELATED_LIMIT,
    DEFAULT_INVESTIGATION_TIMELINE_LIMIT,
    DEFAULT_INVESTIGATION_WINDOW_MINUTES,
    DEFAULT_MIN_PATTERN_OCCURRENCES,
    DEFAULT_PATTERN_LIMIT,
    DEFAULT_PATTERN_WINDOW_DAYS,
    EXPLANATION_DISCLAIMER,
    IncidentDatabaseError,
    IncidentNotFoundError,
    InvalidIncidentIdError,
    InvalidIncidentStatusError,
    InvalidStatusTransitionError,
    InvalidTriageUpdateError,
    MAX_ANALYTICS_ENDPOINT_LIMIT,
    MAX_INCIDENTS,
    MAX_INCIDENT_PATH_LENGTH,
    MAX_INCIDENT_QUERY_OFFSET,
    MAX_INCIDENT_SEARCH_LENGTH,
    MAX_INVESTIGATION_RELATED_LIMIT,
    MAX_INVESTIGATION_TIMELINE_LIMIT,
    MAX_INVESTIGATION_WINDOW_MINUTES,
    MAX_MIN_PATTERN_OCCURRENCES,
    MAX_OPERATOR_NOTE_LENGTH,
    MAX_PATTERN_LIMIT,
    MAX_PATTERN_WINDOW_DAYS,
    MAX_RESPONSE_ACTION_LENGTH,
    MAX_TRIAGE_SUMMARY_LENGTH,
    get_incident_analytics,
    get_incident_by_id,
    get_incident_investigation,
    get_incident_patterns,
    get_incident_summary,
    init_incident_store,
    query_incidents_page,
    record_incident,
    update_incident_status,
    update_incident_triage,
)

from app.log_ingestion import (
    DEFAULT_LOG_QUERY_LIMIT,
    DEFAULT_SUMMARY_SERVICES_LIMIT,
    LogDatabaseError,
    MAX_BATCH_INGEST_SIZE,
    MAX_CORRELATION_WINDOW_SECONDS,
    MAX_LOG_QUERY_LIMIT,
    MAX_LOG_QUERY_OFFSET,
    MAX_SEARCH_QUERY_LENGTH,
    MAX_SUMMARY_SERVICES_LIMIT,
    get_incident_logs,
    get_log_summary,
    ingest_log_batch,
    init_log_store,
    query_logs,
    sanitize_log_text,
    sanitize_value,
)

from app.log_anomaly_pipeline import (
    get_pipeline_status_snapshot,
    get_pipeline_worker_status,
    init_pipeline_store,
    notify_pipeline_worker,
    start_pipeline_worker,
    stop_pipeline_worker,
)

from app.admin_routes import router as admin_router
from app.routes.products import router as products_router
from app.routes.users import router as users_router
from app.routes.orders import router as orders_router
from app.routes.order_items import router as order_items_router
from app.routes.payments import router as payments_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Safely initialize AIOps persistent stores, auth validation, and pipeline worker."""
    cfg = load_auth_config(require_secret=None)
    load_cors_origins()
    primary_exc: Optional[BaseException] = None
    try:
        await asyncio.to_thread(init_incident_store)
        await asyncio.to_thread(init_log_store)
        if cfg.auth_enabled or (
            incident_store_module._active_engine is default_engine
            or auth_module._active_engine is not default_engine
        ):
            await asyncio.to_thread(init_auth_store)
        await asyncio.to_thread(init_pipeline_store)
        await asyncio.to_thread(start_pipeline_worker)
        yield
    except BaseException as exc:
        primary_exc = exc
        raise
    finally:
        try:
            stopped = await asyncio.to_thread(stop_pipeline_worker)
            worker_status = get_pipeline_worker_status()
            worker_alive = bool(worker_status.get("thread_alive"))

            if not stopped or worker_alive:
                logger.warning(
                    "AIOps: Pipeline worker remained alive after shutdown; "
                    "skipping default database engine disposal",
                    extra={
                        "event": "lifespan_engine_dispose_skipped",
                        "context": {
                            "stopped": bool(stopped),
                            "thread_alive": worker_alive,
                        },
                    },
                )
            else:
                await asyncio.to_thread(default_engine.dispose)
        except Exception as cleanup_exc:
            logger.warning(
                "AIOps: Error during lifespan shutdown cleanup",
                extra={
                    "event": "lifespan_cleanup_error",
                    "context": {"error_type": type(cleanup_exc).__name__},
                },
            )
            if primary_exc is None:
                raise


app = FastAPI(
    title="E-Commerce Demo Application",
    description=(
        "Production-style e-commerce application "
        "for the Explainable AIOps project"
    ),
    version="0.1.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------
# CORS Configuration
# ---------------------------------------------------------

def get_cors_middleware_kwargs() -> dict[str, Any]:
    """Build strict, environment-driven CORS middleware parameters."""
    return {
        "allow_origins": load_cors_origins(),
        "allow_credentials": False,
        "allow_methods": ["GET", "POST", "PATCH", "OPTIONS"],
        "allow_headers": [
            "Authorization",
            "Content-Type",
            "X-API-Key",
            "X-Request-ID",
        ],
        "expose_headers": ["X-Request-ID"],
    }


app.add_middleware(CORSMiddleware, **get_cors_middleware_kwargs())


logger = get_logger()


# ---------------------------------------------------------
# Anomaly Detector State & Formatter
# ---------------------------------------------------------

_latest_detection_result: Optional[dict] = None


def _format_anomaly_result(result: AnomalyResult) -> dict:
    """
    Format an AnomalyResult for the public /aiops/status endpoint.
    Excludes internal artifact paths and credentials.
    """

    top_contributor = None

    if result.per_feature_errors:
        top_contributor = result.per_feature_errors[0]

    return {
        "window_ready": result.window_ready,
        "is_anomaly": result.is_anomaly,
        "reconstruction_error": (
            round(result.reconstruction_error, 6)
            if result.reconstruction_error is not None
            else None
        ),
        "threshold": round(result.threshold, 6),
        "window_size": result.window_size,
        "top_feature_contributor": top_contributor,
        "error_message": result.error_message,
    }


# ---------------------------------------------------------
# HTTP Request Logging & AIOps Middleware
# ---------------------------------------------------------

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{4,64}$")


def _resolve_request_id(request: Request) -> str:
    """
    Accept a valid incoming X-Request-ID header (^[A-Za-z0-9._-]{4,64}$)
    or generate a safe server-side request ID. Prevents CRLF/header injection.
    """
    raw = request.headers.get("x-request-id")
    if raw is not None:
        cleaned = raw.strip()
        if _REQUEST_ID_PATTERN.match(cleaned):
            return cleaned
    return f"req-{uuid.uuid4().hex[:16]}"


@app.middleware("http")
async def request_logging_middleware(
    request: Request,
    call_next,
):
    global _latest_detection_result

    start_time = time.perf_counter()
    status_code = 500
    req_id = _resolve_request_id(request)
    request.state.request_id = req_id
    req_token = set_request_id(req_id)

    try:
        response = await call_next(request)

        status_code = response.status_code
        response.headers["X-Request-ID"] = req_id

        return response

    finally:
        try:
            response_time_ms = round(
                (time.perf_counter() - start_time) * 1000,
                2,
            )

            logger.info(
                "HTTP request completed",
                extra={
                    "event": "http_request",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "response_time_ms": response_time_ms,
                },
            )

            # Exclude internal monitoring requests from anomaly observations.
            # Dashboard polling must not contaminate e-commerce traffic windows.
            req_path = request.url.path.rstrip("/") or "/"

            EXCLUDED_OBSERVATION_PATHS = {
                "/health",
                "/health/database",
            }
            is_monitoring_path = (
                req_path in EXCLUDED_OBSERVATION_PATHS
                or req_path == "/aiops"
                or req_path.startswith("/aiops/")
            )

            if (
                request.method != "OPTIONS"
                and not is_monitoring_path
            ):
                try:
                    # Offload to worker thread so TensorFlow inference
                    # does not block the asyncio event loop.

                    detection_result = await asyncio.to_thread(
                        record_observation,
                        request.url.path,
                        status_code,
                        response_time_ms,
                    )

                    _latest_detection_result = _format_anomaly_result(
                        detection_result
                    )

                    if detection_result.is_anomaly:

                        logger.warning(
                            "AIOps: Anomaly detected in HTTP request",
                            extra={
                                "event": "anomaly_detected",
                                "method": request.method,
                                "path": request.url.path,
                                "status_code": status_code,
                                "response_time_ms": response_time_ms,
                                "reconstruction_error": (
                                    detection_result.reconstruction_error
                                ),
                                "threshold": detection_result.threshold,
                                "top_contributor": (
                                    detection_result.per_feature_errors[0]
                                    if detection_result.per_feature_errors
                                    else None
                                ),
                            },
                        )

                        # Record incident in persistent PostgreSQL store (with safe fallback).

                        try:
                            await asyncio.to_thread(
                                record_incident,
                                path=request.url.path,
                                status_code=status_code,
                                response_time_ms=response_time_ms,
                                reconstruction_error=(
                                    detection_result.reconstruction_error
                                ),
                                threshold=detection_result.threshold,
                                per_feature_errors=(
                                    detection_result.per_feature_errors
                                ),
                                request_id=req_id,
                            )

                        except Exception as inc_exc:

                            # Incident recording failure must never
                            # break the HTTP response.

                            logger.error(
                                "AIOps: Failed to record incident in history",
                                extra={
                                    "event": "incident_record_error",
                                    "error_type": type(inc_exc).__name__,
                                    "error_message": str(inc_exc),
                                },
                            )

                except Exception as exc:

                    # Anomaly detection failures must never
                    # fail an HTTP request.

                    logger.error(
                        "AIOps: Anomaly detection middleware processing error",
                        extra={
                            "event": "anomaly_detection_error",
                            "error_type": type(exc).__name__,
                            "error_message": str(exc),
                        },
                    )
        finally:
            reset_request_id(req_token)


# ---------------------------------------------------------
# Validation & Global Exception Handlers
# ---------------------------------------------------------

def _sanitize_validation_errors(errors: Any) -> list[dict]:
    """
    Sanitize Pydantic / FastAPI validation errors so sensitive values
    (passwords, tokens, JWTs, cookies, PII) are never echoed in 422 responses,
    while preserving FastAPI's standard validation error structure.
    """
    sanitized_list: list[dict] = []
    for err in errors:
        item = dict(err)
        if "input" in item:
            item["input"] = sanitize_value(item["input"])
        if "ctx" in item:
            item["ctx"] = sanitize_value(item["ctx"])
        if "msg" in item:
            item["msg"] = sanitize_log_text(str(item["msg"]))
        sanitized_list.append(jsonable_encoder(item))
    return sanitized_list


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    req_id = getattr(request.state, "request_id", None) or get_request_id()
    headers = {"X-Request-ID": req_id} if req_id else None
    return JSONResponse(
        status_code=422,
        content={"detail": _sanitize_validation_errors(exc.errors())},
        headers=headers,
    )


@app.exception_handler(Exception)
async def global_exception_handler(
    request: Request,
    exc: Exception,
):
    req_id = getattr(request.state, "request_id", None) or get_request_id()
    headers = {"X-Request-ID": req_id} if req_id else None

    logger.exception(
        "Unhandled application error",
        extra={
            "event": "application_error",
            "request_id": req_id,
            "context": {
                "method": request.method,
                "path": request.url.path,
                "error_type": type(exc).__name__,
                "error_message": str(exc),
            },
        },
    )

    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
        },
        headers=headers,
    )


# ---------------------------------------------------------
# API Routers
# ---------------------------------------------------------

app.include_router(products_router)
app.include_router(users_router)
app.include_router(orders_router)
app.include_router(order_items_router)
app.include_router(payments_router)
app.include_router(admin_router)


# ---------------------------------------------------------
# Basic Health Endpoints
# ---------------------------------------------------------

@app.get("/")
def root():

    return {
        "message": "E-Commerce Demo Application is running",
        "status": "healthy",
    }


@app.get("/health")
def health_check():

    return {
        "status": "healthy",
    }


@app.get("/health/database")
def database_health():
    try:
        test_database_connection()
    except SQLAlchemyError as exc:
        logger.warning(
            "Database health check failed",
            extra={
                "event": "database_health_check_failed",
                "context": {"error_type": type(exc).__name__},
            },
        )
        return JSONResponse(
            status_code=503,
            content={
                "database": "postgresql",
                "status": "unavailable",
            },
        )

    return {
        "database": "postgresql",
        "status": "connected",
    }


# ---------------------------------------------------------
# AIOps Authentication Endpoints
# ---------------------------------------------------------

class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


@app.post("/aiops/auth/login", tags=["AIOps Auth"])
async def aiops_auth_login(payload: LoginRequest):
    """
    Authenticate an AIOps operator and issue an HS256 JWT access token.
    Always validates credentials regardless of AIOPS_AUTH_ENABLED.
    """
    try:
        cfg = load_auth_config(require_secret=True)
        principal = await asyncio.to_thread(
            authenticate_user,
            payload.username,
            payload.password,
        )
        token_info = create_access_token(principal, config=cfg)
    except AuthConfigurationError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication configuration is unavailable or invalid.",
        ) from exc
    except AuthDatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        ) from exc
    except (InvalidCredentialsError, InactiveAccountError) as exc:
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    return {
        "service": "ecommerce-aiops",
        "access_token": token_info["access_token"],
        "token_type": token_info["token_type"],
        "expires_at": token_info["expires_at"],
        "expires_in_seconds": token_info["expires_in_seconds"],
        "user": {
            "user_id": principal.actor_id,
            "username": principal.username,
            "display_name": principal.display_name,
            "role": principal.role,
        },
    }


@app.get("/aiops/auth/me", tags=["AIOps Auth"])
async def aiops_auth_me(
    principal: AuthenticatedPrincipal = Depends(get_current_user),
):
    """Return the currently authenticated AIOps operator profile."""
    return {
        "service": "ecommerce-aiops",
        "user": {
            "user_id": principal.actor_id,
            "username": principal.username,
            "display_name": principal.display_name,
            "role": principal.role,
            "token_version": principal.token_version,
        },
    }


@app.post("/aiops/auth/logout", tags=["AIOps Auth"])
async def aiops_auth_logout(
    principal: AuthenticatedPrincipal = Depends(get_current_user),
):
    """Invalidate active JWTs for the current operator by incrementing token_version."""
    try:
        await asyncio.to_thread(bump_token_version, principal.actor_id)
    except AuthDatabaseError as exc:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        ) from exc
    except UserNotFoundError as exc:
        raise HTTPException(
            status_code=401,
            detail="Authentication principal not found.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    return {
        "service": "ecommerce-aiops",
        "message": "Logged out successfully.",
    }


# ---------------------------------------------------------
# AIOps Status Endpoint
# ---------------------------------------------------------

@app.get("/aiops/status", tags=["AIOps"])
def aiops_status(
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Read-only status endpoint for the Explainable AIOps anomaly detector.

    Exposes readiness, window size, saved threshold, and latest result.

    Does NOT expose credentials, database settings,
    or internal filesystem paths.
    """

    raw_status = get_detector_status()

    return {
        "service": "ecommerce-aiops",
        "detector_ready": raw_status.get(
            "window_ready",
            False,
        ),
        "window_size": raw_status.get(
            "window_size",
            0,
        ),
        "window_capacity": raw_status.get(
            "window_capacity",
            10,
        ),
        "saved_threshold": raw_status.get(
            "threshold",
            0.0,
        ),
        "artifacts_loaded": raw_status.get(
            "artifacts_loaded",
            False,
        ),
        "load_error": raw_status.get(
            "load_error"
        ),
        "latest_detection_result": _latest_detection_result,
    }


@app.get("/aiops/pipeline/status", tags=["AIOps"])
async def aiops_pipeline_status(
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Read-only diagnostics endpoint exposing background log-to-LSTM pipeline
    worker health, checkpoint activation state, and persisted queue counts.

    Never starts, stops, or wakes the worker and never initializes DB tables.
    """
    return await asyncio.to_thread(get_pipeline_status_snapshot)


# ---------------------------------------------------------
# AIOps Incidents Endpoints
# ---------------------------------------------------------

class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., description="Target status: Open, Acknowledged, or Resolved")
    description: Optional[str] = Field(
        default=None,
        max_length=500,
        description="Optional operator note recorded in the incident audit log",
    )


class IncidentTriageUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rca_summary: Optional[str] = Field(
        default=None,
        max_length=MAX_TRIAGE_SUMMARY_LENGTH,
        description="Analyst root-cause analysis summary (null or empty clears; omit preserves)",
    )
    response_action: Optional[str] = Field(
        default=None,
        max_length=MAX_RESPONSE_ACTION_LENGTH,
        description="Analyst mitigation/response action (null or empty clears; omit preserves)",
    )
    operator_note: Optional[str] = Field(
        default=None,
        max_length=MAX_OPERATOR_NOTE_LENGTH,
        description="Optional operator audit note recorded in aiops_incident_events",
    )

    @model_validator(mode="after")
    def _ensure_at_least_one_triage_field(self) -> "IncidentTriageUpdate":
        if (
            "rca_summary" not in self.model_fields_set
            and "response_action" not in self.model_fields_set
        ):
            raise ValueError(
                "At least one of 'rca_summary' or 'response_action' must be provided."
            )
        return self


@app.get("/aiops/incidents", tags=["AIOps"])
async def aiops_incidents(
    limit: int = Query(default=MAX_INCIDENTS, ge=1, le=MAX_INCIDENTS),
    offset: int = Query(default=0, ge=0, le=MAX_INCIDENT_QUERY_OFFSET),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    start_time: Optional[str] = Query(default=None, max_length=64),
    end_time: Optional[str] = Query(default=None, max_length=64),
    q: Optional[str] = Query(default=None, max_length=MAX_INCIDENT_SEARCH_LENGTH),
    sort_by: str = Query(default="timestamp_utc"),
    include_priority: bool = Query(default=False),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Retrieve persistent incident history (newest first by default) with optional
    status, severity, time-window, keyword filtering, bounded pagination, and
    optional explainable priority scoring/sorting.

    Preserves all response keys expected by existing dashboard callers.
    """
    try:
        result = await asyncio.to_thread(
            query_incidents_page,
            limit=limit,
            offset=offset,
            status=status,
            severity=severity,
            start_time=start_time,
            end_time=end_time,
            q=q,
            sort_by=sort_by,
            include_priority=include_priority,
        )
    except (InvalidIncidentStatusError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        **result,
    }


@app.get("/aiops/incidents/summary", tags=["AIOps"])
async def aiops_incident_summary(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    start_time: Optional[str] = Query(default=None, max_length=64),
    end_time: Optional[str] = Query(default=None, max_length=64),
    q: Optional[str] = Query(default=None, max_length=MAX_INCIDENT_SEARCH_LENGTH),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Read-only incident summary statistics aggregated by status, severity, and
    triage completion with SQL and `memory_fallback` parity.
    """
    try:
        return await asyncio.to_thread(
            get_incident_summary,
            status=status,
            severity=severity,
            start_time=start_time,
            end_time=end_time,
            q=q,
        )
    except (InvalidIncidentStatusError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/aiops/incidents/analytics", tags=["AIOps"])
async def aiops_incident_analytics(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    path: Optional[str] = Query(default=None, max_length=MAX_INCIDENT_PATH_LENGTH),
    start_time: Optional[str] = Query(default=None, max_length=64),
    end_time: Optional[str] = Query(default=None, max_length=64),
    q: Optional[str] = Query(default=None, max_length=MAX_INCIDENT_SEARCH_LENGTH),
    granularity: str = Query(default="auto"),
    endpoint_limit: int = Query(
        default=DEFAULT_ANALYTICS_ENDPOINT_LIMIT,
        ge=1,
        le=MAX_ANALYTICS_ENDPOINT_LIMIT,
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Read-only incident analytics covering overview KPIs, bounded UTC time trends,
    top affected endpoints (`path`), lifecycle-verified resolution metrics, and
    open/acknowledged incident aging.
    """
    try:
        return await asyncio.to_thread(
            get_incident_analytics,
            status=status,
            severity=severity,
            path=path,
            start_time=start_time,
            end_time=end_time,
            q=q,
            granularity=granularity,
            endpoint_limit=endpoint_limit,
        )
    except (InvalidIncidentStatusError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/aiops/incidents/patterns", tags=["AIOps"])
async def aiops_incident_patterns(
    window_days: int = Query(
        default=DEFAULT_PATTERN_WINDOW_DAYS,
        ge=1,
        le=MAX_PATTERN_WINDOW_DAYS,
    ),
    limit: int = Query(
        default=DEFAULT_PATTERN_LIMIT,
        ge=1,
        le=MAX_PATTERN_LIMIT,
    ),
    min_occurrences: int = Query(
        default=DEFAULT_MIN_PATTERN_OCCURRENCES,
        ge=1,
        le=MAX_MIN_PATTERN_OCCURRENCES,
    ),
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    path: Optional[str] = Query(default=None, max_length=MAX_INCIDENT_PATH_LENGTH),
    start_time: Optional[str] = Query(default=None, max_length=64),
    end_time: Optional[str] = Query(default=None, max_length=64),
    q: Optional[str] = Query(default=None, max_length=MAX_INCIDENT_SEARCH_LENGTH),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Read-only historical incident pattern intelligence covering deterministic
    signature clustering, recurrence intervals, feature drivers, historical
    period comparisons, and chunked service attribution.
    """
    try:
        return await asyncio.to_thread(
            get_incident_patterns,
            window_days=window_days,
            start_time=start_time,
            end_time=end_time,
            status=status,
            severity=severity,
            path=path,
            q=q,
            pattern_limit=limit,
            min_occurrences=min_occurrences,
        )
    except (InvalidIncidentStatusError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/aiops/incidents/{incident_id}", tags=["AIOps"])
async def aiops_incident_detail(
    incident_id: str,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Retrieve a single persistent incident and its audit event history.
    """
    try:
        incident = await asyncio.to_thread(get_incident_by_id, incident_id)
    except InvalidIncidentIdError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        "explanation_disclaimer": EXPLANATION_DISCLAIMER,
        "incident": incident,
    }


@app.patch("/aiops/incidents/{incident_id}/status", tags=["AIOps"])
async def aiops_update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("ANALYST", "ADMIN")
    ),
):
    """
    Transition an incident status along the lifecycle:
    Open -> Acknowledged -> Resolved.
    Records an immutable audit event in aiops_incident_events.
    """
    try:
        updated = await asyncio.to_thread(
            update_incident_status,
            incident_id=incident_id,
            new_status=payload.status,
            description=payload.description,
            actor_id=principal.actor_id if principal is not None else None,
            actor_role=principal.role if principal is not None else None,
        )
    except (InvalidIncidentIdError, InvalidIncidentStatusError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidStatusTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        "message": f"Incident {updated['incident_id']} updated to {updated['status']}",
        "incident": updated,
    }


@app.patch("/aiops/incidents/{incident_id}/triage", tags=["AIOps"])
async def aiops_update_incident_triage(
    incident_id: str,
    payload: IncidentTriageUpdate,
    principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("ANALYST", "ADMIN")
    ),
):
    """
    Update persistent `rca_summary` and/or `response_action` triage notes using
    omitted-vs-explicit-null partial update semantics without changing incident status.
    """
    triage_kwargs: dict[str, Any] = {
        "operator_note": payload.operator_note,
        "actor_id": principal.actor_id if principal is not None else None,
        "actor_role": principal.role if principal is not None else None,
    }
    if "rca_summary" in payload.model_fields_set:
        triage_kwargs["rca_summary"] = payload.rca_summary
    if "response_action" in payload.model_fields_set:
        triage_kwargs["response_action"] = payload.response_action

    try:
        updated = await asyncio.to_thread(
            update_incident_triage,
            incident_id,
            **triage_kwargs,
        )
    except (InvalidIncidentIdError, InvalidTriageUpdateError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        "message": f"Triage notes updated for incident {updated['incident_id']}",
        "explanation_disclaimer": EXPLANATION_DISCLAIMER,
        "incident": updated,
    }


@app.get("/aiops/incidents/{incident_id}/logs", tags=["AIOps"])
async def aiops_incident_logs(
    incident_id: str,
    correlation_type: Optional[str] = Query(default=None),
    refresh: bool = Query(default=False),
    window_seconds: int = Query(
        default=30,
        ge=1,
        le=MAX_CORRELATION_WINDOW_SECONDS,
    ),
    limit: int = Query(
        default=DEFAULT_LOG_QUERY_LIMIT,
        ge=1,
        le=MAX_LOG_QUERY_LIMIT,
    ),
    offset: int = Query(default=0, ge=0, le=MAX_LOG_QUERY_OFFSET),
    principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Retrieve correlated structured logs associated with a specific incident.

    Reuses persisted correlation records (`aiops_incident_log_links`) unless
    `refresh=True` or no links exist yet, and includes explicit non-causal
    correlation metadata and disclaimer.
    """
    if refresh and principal is not None and principal.role not in ("ANALYST", "ADMIN"):
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions to refresh incident log correlations.",
        )

    allow_lazy_persist = principal is None or principal.role in ("ANALYST", "ADMIN")

    try:
        result = await asyncio.to_thread(
            get_incident_logs,
            incident_id,
            correlation_type=correlation_type,
            refresh=refresh,
            allow_lazy_persist=allow_lazy_persist,
            window_seconds=window_seconds,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except LogDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        **result,
    }


@app.get("/aiops/incidents/{incident_id}/investigation", tags=["AIOps"])
async def aiops_incident_investigation(
    incident_id: str,
    window_minutes: int = Query(
        default=DEFAULT_INVESTIGATION_WINDOW_MINUTES,
        ge=1,
        le=MAX_INVESTIGATION_WINDOW_MINUTES,
    ),
    related_limit: int = Query(
        default=DEFAULT_INVESTIGATION_RELATED_LIMIT,
        ge=1,
        le=MAX_INVESTIGATION_RELATED_LIMIT,
    ),
    timeline_limit: int = Query(
        default=DEFAULT_INVESTIGATION_TIMELINE_LIMIT,
        ge=1,
        le=MAX_INVESTIGATION_TIMELINE_LIMIT,
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Read-only incident correlation and root-cause investigation workbench payload
    uniting related incidents, cross-service activity, chronological UTC timeline,
    and explainable non-causal guidance.
    """
    try:
        return await asyncio.to_thread(
            get_incident_investigation,
            incident_id,
            window_minutes=window_minutes,
            related_limit=related_limit,
            timeline_limit=timeline_limit,
        )
    except (InvalidIncidentIdError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except IncidentDatabaseError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


# ---------------------------------------------------------
# AIOps Structured Log Ingestion Endpoint (Stage 3)
# ---------------------------------------------------------

MAX_LOG_INGEST_BODY_BYTES: int = 512 * 1024  # 512 KB


class LogEntryInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    timestamp_utc: Optional[Union[str, int, float]] = None
    timestamp: Optional[Union[str, int, float]] = None
    source: Optional[str] = Field(default=None, max_length=32)
    service: Optional[str] = Field(default=None, max_length=64)
    severity: Optional[Union[str, int]] = None
    level: Optional[Union[str, int]] = None
    event: Optional[str] = Field(default=None, max_length=64)
    request_id: Optional[str] = Field(default=None, max_length=64)
    trace_id: Optional[str] = Field(default=None, max_length=64)
    method: Optional[str] = Field(default=None, max_length=16)
    path: Optional[str] = Field(default=None, max_length=255)
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    status: Optional[int] = Field(default=None, ge=100, le=599)
    response_time_ms: Optional[float] = Field(default=None, ge=0.0)
    latency_ms: Optional[float] = Field(default=None, ge=0.0)
    error_type: Optional[str] = Field(default=None, max_length=128)
    message: Optional[str] = Field(default=None, max_length=8192)
    msg: Optional[str] = Field(default=None, max_length=8192)
    detail: Optional[str] = Field(default=None, max_length=8192)
    context: Optional[dict[str, Any]] = None

    @model_validator(mode="after")
    def _ensure_non_empty_content(self) -> "LogEntryInput":
        has_msg = any(
            isinstance(v, str) and v.strip()
            for v in (self.message, self.msg, self.detail, self.event)
        )
        if not has_msg:
            raise ValueError("Log entry must include a non-empty message or event.")
        return self


class LogSingleWrapperInput(BaseModel):
    log: Union[LogEntryInput, str]

    @model_validator(mode="after")
    def _ensure_non_empty_string(self) -> "LogSingleWrapperInput":
        if isinstance(self.log, str) and not self.log.strip():
            raise ValueError("Log entry string must not be empty.")
        return self


class LogBatchInput(BaseModel):
    logs: list[Union[LogEntryInput, str]] = Field(
        ...,
        min_length=1,
        max_length=MAX_BATCH_INGEST_SIZE,
    )

    @model_validator(mode="after")
    def _ensure_non_empty_strings(self) -> "LogBatchInput":
        for item in self.logs:
            if isinstance(item, str) and not item.strip():
                raise ValueError("Log entry strings in batch must not be empty.")
        return self


async def _read_bounded_json_body(request: Request) -> Any:
    """
    Enforce MAX_LOG_INGEST_BODY_BYTES (512 KB) via Content-Length and
    streaming byte counting BEFORE JSON parsing.
    """
    content_length_hdr = request.headers.get("content-length")
    if content_length_hdr is not None:
        try:
            declared_length = int(content_length_hdr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.") from exc
        if declared_length < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")
        if declared_length > MAX_LOG_INGEST_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Request payload too large. Maximum size is 512 KB.",
            )

    chunks: list[bytes] = []
    total_bytes = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total_bytes += len(chunk)
        if total_bytes > MAX_LOG_INGEST_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Request payload too large. Maximum size is 512 KB.",
            )
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Request body must not be empty.")

    try:
        return json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed JSON payload.") from exc


@app.post(
    "/aiops/logs/ingest",
    tags=["AIOps"],
    dependencies=[Depends(require_ingestor_if_enabled)],
)
async def aiops_ingest_logs(request: Request):
    """
    Ingest one structured/raw log or a batch of up to 100 logs.

    Supports:
    * Direct single-log JSON object
    * {"log": {...} | "..."}
    * {"logs": [{...} | "...", ...]} (1..100 entries)
    """
    payload = await _read_bounded_json_body(request)

    if not isinstance(payload, dict):
        raise HTTPException(
            status_code=422,
            detail=[{
                "loc": ["body"],
                "msg": "Request body must be a JSON object.",
                "type": "dict_type",
            }],
        )

    try:
        if "logs" in payload:
            validated_batch = LogBatchInput.model_validate(payload)
            raw_entries = list(payload["logs"])
            _ = validated_batch
        elif "log" in payload:
            validated_single = LogSingleWrapperInput.model_validate(payload)
            raw_entries = [payload["log"]]
            _ = validated_single
        else:
            validated_direct = LogEntryInput.model_validate(payload)
            raw_entries = [payload]
            _ = validated_direct
    except ValidationError as exc:
        return JSONResponse(
            status_code=422,
            content={"detail": _sanitize_validation_errors(exc.errors())},
        )

    result = await asyncio.to_thread(ingest_log_batch, raw_entries)

    if result.get("persisted", 0) > 0:
        notify_pipeline_worker()

    return {
        "service": "ecommerce-aiops",
        "received": result["received"],
        "accepted": result["accepted"],
        "persisted": result["persisted"],
        "failed": result["failed"],
        "storage_backend": result["storage_backend"],
        "log_ids": result["log_ids"],
    }


# ---------------------------------------------------------
# AIOps Log Search & Filter Endpoint (Stage 5)
# ---------------------------------------------------------

@app.get("/aiops/logs", tags=["AIOps"])
async def aiops_search_logs(
    q: Optional[str] = Query(default=None, max_length=MAX_SEARCH_QUERY_LENGTH),
    severity: Optional[str] = Query(default=None),
    severities: Optional[list[str]] = Query(default=None),
    service: Optional[str] = Query(default=None, max_length=64),
    endpoint: Optional[str] = Query(default=None, max_length=255),
    request_id: Optional[str] = Query(default=None, max_length=64),
    status_code: Optional[int] = Query(default=None, ge=100, le=599),
    status_class: Optional[str] = Query(default=None, max_length=8),
    error_type: Optional[str] = Query(default=None, max_length=128),
    source: Optional[str] = Query(default=None, max_length=32),
    method: Optional[str] = Query(default=None, max_length=16),
    min_response_time_ms: Optional[float] = Query(default=None, ge=0.0),
    start_time: Optional[str] = Query(default=None, max_length=64),
    end_time: Optional[str] = Query(default=None, max_length=64),
    sort_by: str = Query(default="timestamp_utc"),
    sort_order: str = Query(default="desc"),
    limit: int = Query(
        default=DEFAULT_LOG_QUERY_LIMIT,
        ge=1,
        le=MAX_LOG_QUERY_LIMIT,
    ),
    offset: int = Query(default=0, ge=0, le=MAX_LOG_QUERY_OFFSET),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Search, filter, sort, and paginate structured logs from `aiops_logs`
    (with safe `memory_fallback` degradation when PostgreSQL is unavailable).

    Supports both single `severity` (e.g. `severity=ERROR`) and multi-value
    `severities` (`?severities=ERROR&severities=CRITICAL` or
    `?severities=ERROR,CRITICAL`).
    """
    try:
        result = await asyncio.to_thread(
            query_logs,
            q=q,
            severity=severity,
            severities=severities,
            service=service,
            endpoint=endpoint,
            request_id=request_id,
            status_code=status_code,
            status_class=status_class,
            error_type=error_type,
            source=source,
            method=method,
            min_response_time_ms=min_response_time_ms,
            start_time=start_time,
            end_time=end_time,
            sort_by=sort_by,
            sort_order=sort_order,
            limit=limit,
            offset=offset,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        **result,
    }


@app.get("/aiops/logs/summary", tags=["AIOps"])
async def aiops_log_summary(
    service: Optional[str] = Query(default=None, max_length=64),
    severity: Optional[str] = Query(default=None),
    severities: Optional[list[str]] = Query(default=None),
    start_time: Optional[str] = Query(default=None, max_length=64),
    end_time: Optional[str] = Query(default=None, max_length=64),
    service_limit: int = Query(
        default=DEFAULT_SUMMARY_SERVICES_LIMIT,
        ge=1,
        le=MAX_SUMMARY_SERVICES_LIMIT,
    ),
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("VIEWER", "ANALYST", "ADMIN")
    ),
):
    """
    Aggregate bounded log monitoring statistics (totals, severity breakdown,
    HTTP 4xx/5xx counts, and top active services) with `memory_fallback` parity.
    """
    try:
        result = await asyncio.to_thread(
            get_log_summary,
            service=service,
            severity=severity,
            severities=severities,
            start_time=start_time,
            end_time=end_time,
            service_limit=service_limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {
        "service": "ecommerce-aiops",
        **result,
    }


# ---------------------------------------------------------
# Development-Only Latency Test Endpoint
# ---------------------------------------------------------

@app.get(
    "/debug/test-latency",
    include_in_schema=False,
)
async def debug_test_latency(
    delay_ms: int = 1000,
    _principal: Optional[AuthenticatedPrincipal] = Depends(
        require_roles_if_enabled("ADMIN")
    ),
):

    # Require explicit normalized development configuration; fail closed otherwise.

    try:
        app_env = load_app_env()
    except AuthConfigurationError:
        app_env = ""

    if app_env != "development":

        raise HTTPException(
            status_code=404,
            detail="Not found",
        )

    # Accept delays from 0 to 5000 milliseconds.

    if not 0 <= delay_ms <= 5000:

        raise HTTPException(
            status_code=400,
            detail="delay_ms must be between 0 and 5000",
        )

    await asyncio.sleep(delay_ms / 1000)

    return {
        "message": "Controlled latency test completed",
        "simulated_delay_ms": delay_ms,
    }