"""
ecommerce-demo/app/incident_store.py
====================================
Persistent PostgreSQL incident repository and explainability store for the
Explainable AIOps e-commerce monitoring system.

Responsibilities
----------------
* Persist detected anomaly incidents in PostgreSQL (`aiops_incidents`) and
  record lifecycle audit events (`aiops_incident_events`).
* Extract and rank the top three contributing features based on
  per-feature reconstruction error (MSE).
* Explicitly label feature contributions as reconstruction-error
  contributions rather than proven causal root causes.
* Ensure NO request bodies, credentials, headers, PII, or database
  connection strings are stored.
* Return incidents in newest-first chronological order.
* Provide a thread-safe bounded in-memory fallback (`maxlen=100`) if
  PostgreSQL is temporarily unavailable, clearly marking fallback records
  with `persisted=False` and `storage_backend="memory_fallback"`.
"""

from __future__ import annotations

import hashlib
import math
import re
import statistics
import threading
import uuid
from collections import deque
import datetime as _dt_module
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import String, case, func, or_, select, type_coerce
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload, sessionmaker

from app.database import engine as default_engine
from app.incident_models import (
    AiopsAnomalyOperation,
    AiopsBase,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
)
from app.log_ingestion import (
    CORRELATION_METADATA,
    _escape_like_pattern,
    _reject_nul_bytes,
    parse_iso_utc_timestamp,
    sanitize_log_text,
)
from app.logging.logger import get_logger


logger = get_logger()

MAX_INCIDENTS: int = 100
MAX_INCIDENT_QUERY_OFFSET: int = 10000
MAX_INCIDENT_SEARCH_LENGTH: int = 256
MAX_INCIDENT_PATH_LENGTH: int = 255
MAX_PRIORITY_CANDIDATES: int = 500
RECURRENCE_WINDOW_HOURS: int = 24
VALID_INCIDENT_SORT_BY: tuple[str, ...] = ("timestamp_utc", "priority")
DEFAULT_ANALYTICS_ENDPOINT_LIMIT: int = 10
MAX_ANALYTICS_ENDPOINT_LIMIT: int = 50
VALID_ANALYTICS_GRANULARITIES: tuple[str, ...] = ("auto", "hour", "day")
MAX_HOURLY_ANALYTICS_DAYS: int = 31
MAX_TREND_BUCKETS: int = 750
MAX_TTR_MEASUREMENT_SAMPLES: int = 5000
MAX_TRIAGE_SUMMARY_LENGTH: int = 2000
MAX_RESPONSE_ACTION_LENGTH: int = 2000
MAX_OPERATOR_NOTE_LENGTH: int = 500
DEFAULT_ADVISORY_CORRELATED_LOGS_LIMIT: int = 25
MAX_ADVISORY_CORRELATED_LOGS_LIMIT: int = 50
DEFAULT_PATTERN_WINDOW_DAYS: int = 7
MAX_PATTERN_WINDOW_DAYS: int = 90
DEFAULT_PATTERN_LIMIT: int = 10
MAX_PATTERN_LIMIT: int = 50
DEFAULT_MIN_PATTERN_OCCURRENCES: int = 2
MAX_MIN_PATTERN_OCCURRENCES: int = 20
MAX_PATTERN_SAMPLE_INCIDENTS: int = 2000
MAX_PATTERN_SERVICE_CHUNK_SIZE: int = 500
MAX_SUPPORTING_INCIDENTS_PER_PATTERN: int = 5
MAX_PATTERN_BASELINE_SCAN: int = 5000
MIN_BASELINE_COMPARISON_VOLUME: int = 3
DEFAULT_INVESTIGATION_WINDOW_MINUTES: int = 30
MAX_INVESTIGATION_WINDOW_MINUTES: int = 1440
DEFAULT_INVESTIGATION_RELATED_LIMIT: int = 10
MAX_INVESTIGATION_RELATED_LIMIT: int = 20
DEFAULT_INVESTIGATION_TIMELINE_LIMIT: int = 50
MAX_INVESTIGATION_TIMELINE_LIMIT: int = 100
MAX_INVESTIGATION_CANDIDATES: int = 200
MAX_INVESTIGATION_SERVICE_CHUNK_SIZE: int = 500

_UNSET = object()

DEFAULT_SEVERITY: str = "Medium"
VALID_SEVERITIES: tuple[str, ...] = ("Low", "Medium", "High", "Critical")
VALID_STATUSES: tuple[str, ...] = ("Open", "Acknowledged", "Resolved")
ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "Open": {"Acknowledged", "Resolved"},
    "Acknowledged": {"Resolved"},
    "Resolved": set(),
}

ADVISORY_DISCLAIMER: str = (
    "Statistical signals and temporal correlations are investigation leads, "
    "not proven causal root causes."
)

_INCIDENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{4,64}$")


def _sanitize_optional_request_id(request_id: Optional[str]) -> Optional[str]:
    """Validate optional request_id against ^[A-Za-z0-9._-]{4,64}$."""
    if request_id is None:
        return None
    cleaned = str(request_id).strip()
    if _REQUEST_ID_PATTERN.match(cleaned):
        return cleaned
    return None

EXPLANATION_TEXT: str = (
    "Top contributing features ordered by per-feature reconstruction error. "
    "These indicate which observation dimensions deviated most from the "
    "learned normal baseline. They are statistical reconstruction-error "
    "contributions, not proven causal root causes."
)

EXPLANATION_DISCLAIMER: str = (
    "Feature contributions represent reconstruction-error "
    "contributions from the LSTM Autoencoder, "
    "not proven causal root causes."
)

# Thread-safe bounded fallback deque (used only when PostgreSQL is unavailable)
_fallback_history: deque[dict] = deque(maxlen=MAX_INCIDENTS)
_fallback_lock = threading.Lock()

# Database engine/session state (thread-safe)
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
# Typed Domain Exceptions
# ---------------------------------------------------------------------------

class InvalidIncidentIdError(ValueError):
    """Raised when an incident_id fails format validation."""


class IncidentNotFoundError(LookupError):
    """Raised when an incident_id does not exist in PostgreSQL."""


class InvalidIncidentStatusError(ValueError):
    """Raised when a requested status is not one of Open/Acknowledged/Resolved."""


class InvalidStatusTransitionError(ValueError):
    """Raised when a requested status transition violates the lifecycle."""


class InvalidTriageUpdateError(ValueError):
    """Raised when a triage update payload fails validation."""


class IncidentDatabaseError(RuntimeError):
    """Raised when PostgreSQL cannot complete an explicit incident query/update."""


# ---------------------------------------------------------------------------
# Engine Configuration & Idempotent Schema Initialization
# ---------------------------------------------------------------------------

def configure_incident_store(custom_engine: Optional[Engine] = None) -> None:
    """
    Bind the incident repository to a specific SQLAlchemy Engine.

    Primarily used in tests to run against an isolated in-memory or
    temporary database without touching ecommerce_db.
    """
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


def init_incident_store() -> bool:
    """
    Idempotently create ONLY the AIOps tables (`aiops_incidents`,
    `aiops_incident_events`). Never drops or modifies e-commerce tables.

    Returns True if initialization succeeded, False if PostgreSQL failed.
    """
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
                "AIOps: Failed to initialize persistent incident tables",
                extra={
                    "event": "incident_db_init_error",
                    "context": {
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )
            return False


def _ensure_tables_ready() -> bool:
    """Ensure AIOps tables exist before a DB operation."""
    if _tables_initialized:
        return True
    return init_incident_store()


# ---------------------------------------------------------------------------
# Helpers & Sanitizers
# ---------------------------------------------------------------------------

def _generate_incident_id() -> str:
    return f"INC-{uuid.uuid4().hex[:12].upper()}"


def _generate_event_id() -> str:
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


def _format_dt(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.isoformat()


def validate_incident_id(incident_id: str) -> str:
    """Validate incident_id format to prevent malformed lookups."""
    if not isinstance(incident_id, str):
        raise InvalidIncidentIdError(
            "Invalid incident_id format. Expected 3-64 alphanumeric, '-' or '_' characters."
        )
    _reject_nul_bytes(incident_id, "incident_id")
    cleaned = incident_id.strip()
    if not _INCIDENT_ID_PATTERN.match(cleaned):
        raise InvalidIncidentIdError(
            "Invalid incident_id format. Expected 3-64 alphanumeric, '-' or '_' characters."
        )
    return cleaned


def validate_status(status: str) -> str:
    """Validate and normalize a lifecycle status string."""
    if not isinstance(status, str):
        raise InvalidIncidentStatusError(
            f"Invalid status. Allowed values: {', '.join(VALID_STATUSES)}."
        )
    _reject_nul_bytes(status, "status")
    cleaned = status.strip()
    if cleaned not in VALID_STATUSES:
        raise InvalidIncidentStatusError(
            f"Invalid status '{cleaned}'. Allowed values: {', '.join(VALID_STATUSES)}."
        )
    return cleaned


def compute_severity(
    reconstruction_error: float,
    threshold: float,
    status_code: int,
    response_time_ms: float,
) -> str:
    """Derive incident severity from error ratio, HTTP status, and latency."""
    ratio = (reconstruction_error / threshold) if threshold > 0 else 1.0
    if status_code == 0 or status_code >= 500 or ratio >= 5.0:
        return "Critical"
    if ratio >= 2.5 or response_time_ms >= 2000.0:
        return "High"
    if ratio >= 1.5 or status_code >= 400 or response_time_ms >= 1000.0:
        return "Medium"
    return "Low"


def format_top_contributing_features(
    per_feature_errors: Optional[list[dict]],
    top_n: int = 3,
) -> list[dict]:
    """
    Extract and format the top N contributing features from per-feature errors.
    """
    if not per_feature_errors:
        return []

    sorted_features = sorted(
        per_feature_errors,
        key=lambda item: float(item.get("mse", item.get("reconstruction_error", 0.0))),
        reverse=True,
    )

    top_features = []
    for rank, item in enumerate(sorted_features[:top_n], start=1):
        feature_name = str(item.get("feature", "unknown"))
        error_val = float(item.get("mse", item.get("reconstruction_error", 0.0)))

        top_features.append({
            "rank": rank,
            "feature": feature_name,
            "reconstruction_error": round(error_val, 6),
            "metric_type": "reconstruction_error_contribution",
            "note": (
                f"Feature '{feature_name}' had reconstruction error {round(error_val, 6)}. "
                "This indicates feature-level reconstruction error contribution, "
                "not a proven causal root cause."
            ),
        })

    return top_features


def _serialize_event(event: AiopsIncidentEvent) -> dict:
    return {
        "event_id": event.event_id,
        "incident_id": event.incident_id,
        "event_type": event.event_type,
        "previous_status": event.previous_status,
        "new_status": event.new_status,
        "event_timestamp": _format_dt(event.event_timestamp),
        "description": event.description,
        "actor_id": event.actor_id,
        "actor_role": event.actor_role,
    }


def _load_incident_request_ids(
    session: Any,
    incident_ids: Sequence[str],
) -> dict[str, str]:
    """Batch-load optional request_id mappings for serialized incidents."""
    clean_ids = [inc_id for inc_id in incident_ids if isinstance(inc_id, str) and inc_id]
    if not clean_ids:
        return {}
    rows = session.execute(
        select(
            AiopsIncidentRequest.incident_id,
            AiopsIncidentRequest.request_id,
        ).where(AiopsIncidentRequest.incident_id.in_(clean_ids))
    ).all()
    return {str(inc_id): str(req_id) for inc_id, req_id in rows if req_id is not None}


def _load_bounded_correlated_logs_for_guidance(
    session: Any,
    incident_id: str,
    *,
    limit: int = DEFAULT_ADVISORY_CORRELATED_LOGS_LIMIT,
) -> list[dict[str, Any]]:
    """
    Safely read a bounded summary of already-persisted correlated logs for an incident.
    Never triggers correlation writes and never loads unbounded logs.
    """
    safe_limit = max(1, min(int(limit), MAX_ADVISORY_CORRELATED_LOGS_LIMIT))
    try:
        rows = session.execute(
            select(AiopsIncidentLogLink, AiopsLog)
            .join(AiopsLog, AiopsIncidentLogLink.log_id == AiopsLog.log_id)
            .where(AiopsIncidentLogLink.incident_id == incident_id)
            .order_by(
                AiopsIncidentLogLink.correlation_score.desc(),
                AiopsLog.timestamp_utc.desc(),
                AiopsLog.id.desc(),
            )
            .limit(safe_limit)
        ).all()
    except SQLAlchemyError:
        return []

    items: list[dict[str, Any]] = []
    for link_row, log_row in rows:
        items.append(
            {
                "log_id": log_row.log_id,
                "service": log_row.service,
                "severity": log_row.severity,
                "path": log_row.path,
                "status_code": log_row.status_code,
                "response_time_ms": (
                    round(float(log_row.response_time_ms), 2)
                    if log_row.response_time_ms is not None
                    else None
                ),
                "error_type": log_row.error_type,
                "request_id": log_row.request_id,
                "correlation_type": link_row.correlation_type,
                "correlation_score": round(float(link_row.correlation_score), 4),
            }
        )
    return items


def _build_serialized_incident_payload(
    row: Any,
    *,
    timestamp_utc: Optional[str],
    updated_at: Optional[str],
    events: Optional[list[dict]] = None,
    request_id: Optional[str] = None,
) -> dict:
    payload = {
        "incident_id": row.incident_id,
        "timestamp_utc": timestamp_utc,
        "updated_at": updated_at,
        "severity": row.severity,
        "status": row.status,
        "path": row.path,
        "status_code": row.status_code,
        "response_time_ms": round(float(row.response_time_ms), 2),
        "reconstruction_error": round(float(row.reconstruction_error), 6),
        "threshold": round(float(row.threshold), 6),
        "top_contributing_features": row.top_contributing_features or [],
        "rca_summary": row.rca_summary,
        "response_action": row.response_action,
        "request_id": request_id,
        "explanation": EXPLANATION_TEXT,
        "persisted": True,
        "storage_backend": "postgresql",
    }
    if events is not None:
        payload["events"] = events
    return payload


def _select_safe_incident_columns(dialect_name: str) -> tuple[Any, ...]:
    """Select allow-listed `AiopsIncident` columns with SQLite-safe UTC string coercion."""
    return (
        AiopsIncident.id,
        AiopsIncident.incident_id,
        _select_safe_utc_timestamp(
            AiopsIncident.timestamp_utc, dialect_name, label="timestamp_utc"
        ),
        _select_safe_utc_timestamp(
            AiopsIncident.updated_at, dialect_name, label="updated_at"
        ),
        AiopsIncident.severity,
        AiopsIncident.status,
        AiopsIncident.path,
        AiopsIncident.status_code,
        AiopsIncident.response_time_ms,
        AiopsIncident.reconstruction_error,
        AiopsIncident.threshold,
        AiopsIncident.top_contributing_features,
        AiopsIncident.rca_summary,
        AiopsIncident.response_action,
    )


def _serialize_incident_projection(
    row: Any,
    *,
    events: Optional[list[dict]] = None,
    request_id: Optional[str] = None,
) -> dict:
    ts_dt = _parse_optional_strict_utc_dt(row.timestamp_utc)
    upd_dt = _parse_optional_strict_utc_dt(row.updated_at)
    return _build_serialized_incident_payload(
        row,
        timestamp_utc=ts_dt.isoformat() if ts_dt is not None else None,
        updated_at=upd_dt.isoformat() if upd_dt is not None else None,
        events=events,
        request_id=request_id,
    )


def _serialize_incident(
    incident: AiopsIncident,
    include_events: bool = False,
    request_id: Optional[str] = None,
) -> dict:
    events = (
        [_serialize_event(e) for e in (incident.events or [])]
        if include_events
        else None
    )
    return _build_serialized_incident_payload(
        incident,
        timestamp_utc=_format_dt(incident.timestamp_utc),
        updated_at=_format_dt(incident.updated_at),
        events=events,
        request_id=request_id,
    )


def create_incident_record(
    path: str,
    status_code: Optional[int],
    response_time_ms: float,
    reconstruction_error: float,
    threshold: float,
    per_feature_errors: Optional[list[dict]] = None,
    severity: Optional[str] = None,
    request_id: Optional[str] = None,
) -> dict:
    """
    Build a sanitized, explainable incident record dictionary.
    Excludes request bodies, headers, credentials, and internal paths.
    """
    clean_path = str(path).split("?")[0].strip() or "/"
    sc = int(status_code) if status_code is not None else 0
    resp_ms = round(max(0.0, float(response_time_ms)), 2)
    recon_err = round(float(reconstruction_error), 6)
    thresh = round(float(threshold), 6)
    now_utc = datetime.now(timezone.utc)
    clean_req_id = _sanitize_optional_request_id(request_id)

    computed_severity = (
        severity
        if severity in VALID_SEVERITIES
        else compute_severity(recon_err, thresh, sc, resp_ms)
    )

    top_three = format_top_contributing_features(per_feature_errors, top_n=3)

    return {
        "incident_id": _generate_incident_id(),
        "timestamp_utc": now_utc.isoformat(),
        "updated_at": now_utc.isoformat(),
        "severity": computed_severity,
        "status": "Open",
        "path": clean_path,
        "status_code": sc,
        "response_time_ms": resp_ms,
        "reconstruction_error": recon_err,
        "threshold": thresh,
        "top_contributing_features": top_three,
        "rca_summary": None,
        "response_action": None,
        "request_id": clean_req_id,
        "explanation": EXPLANATION_TEXT,
        "persisted": False,
        "storage_backend": "memory_fallback",
    }


# ---------------------------------------------------------------------------
# Write Operations
# ---------------------------------------------------------------------------

def record_incident(
    path: str,
    status_code: Optional[int],
    response_time_ms: float,
    reconstruction_error: float,
    threshold: float,
    per_feature_errors: Optional[list[dict]] = None,
    severity: Optional[str] = None,
    request_id: Optional[str] = None,
) -> dict:
    """
    Create and persist an anomaly incident in PostgreSQL (`aiops_incidents`)
    along with an initial `incident_created` audit event and optional
    `aiops_incident_requests` mapping.

    If PostgreSQL is unavailable, logs the failure and stores the record in
    the bounded in-memory fallback deque (`persisted=False`,
    `storage_backend="memory_fallback"`) without raising into the HTTP layer.
    """
    record = create_incident_record(
        path=path,
        status_code=status_code,
        response_time_ms=response_time_ms,
        reconstruction_error=reconstruction_error,
        threshold=threshold,
        per_feature_errors=per_feature_errors,
        severity=severity,
        request_id=request_id,
    )

    if _ensure_tables_ready():
        try:
            now_dt = datetime.fromisoformat(record["timestamp_utc"])
            incident_row = AiopsIncident(
                incident_id=record["incident_id"],
                timestamp_utc=now_dt,
                updated_at=now_dt,
                severity=record["severity"],
                path=record["path"],
                status_code=record["status_code"],
                response_time_ms=record["response_time_ms"],
                reconstruction_error=record["reconstruction_error"],
                threshold=record["threshold"],
                top_contributing_features=record["top_contributing_features"],
                status="Open",
                rca_summary=None,
                response_action=None,
            )
            event_row = AiopsIncidentEvent(
                event_id=_generate_event_id(),
                incident_id=record["incident_id"],
                event_type="incident_created",
                previous_status=None,
                new_status="Open",
                event_timestamp=now_dt,
                description=(
                    f"Anomaly detected on {record['path']} "
                    f"(status={record['status_code']}, "
                    f"error={record['reconstruction_error']}, "
                    f"threshold={record['threshold']})."
                ),
            )

            with _SessionLocal() as session:
                session.add(incident_row)
                session.flush()
                session.add(event_row)
                if record["request_id"] is not None:
                    session.add(
                        AiopsIncidentRequest(
                            incident_id=record["incident_id"],
                            request_id=record["request_id"],
                            created_at=now_dt,
                        )
                    )
                session.commit()
                session.refresh(incident_row)

            return _serialize_incident(incident_row, request_id=record["request_id"])

        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to persist incident to PostgreSQL; using in-memory fallback",
                extra={
                    "event": "incident_db_write_error",
                    "path": record["path"],
                    "status_code": record["status_code"],
                    "response_time_ms": record["response_time_ms"],
                    "context": {
                        "incident_id": record["incident_id"],
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )
    else:
        logger.error(
            "AIOps: PostgreSQL tables unavailable; storing incident in in-memory fallback",
            extra={
                "event": "incident_db_unavailable_fallback",
                "path": record["path"],
                "status_code": record["status_code"],
                "response_time_ms": record["response_time_ms"],
                "context": {"incident_id": record["incident_id"]},
            },
        )

    with _fallback_lock:
        _fallback_history.append(record)

    return record


# ---------------------------------------------------------------------------
# Filtering, Pagination, Summary & Triage Validation Helpers
# ---------------------------------------------------------------------------

def _validate_severity_filter(severity: Optional[str]) -> Optional[str]:
    if severity is None:
        return None
    if not isinstance(severity, str):
        raise ValueError(
            f"Invalid severity. Allowed values: {', '.join(VALID_SEVERITIES)}."
        )
    _reject_nul_bytes(severity, "severity")
    cleaned = severity.strip()
    if not cleaned:
        return None
    if cleaned not in VALID_SEVERITIES:
        raise ValueError(
            f"Invalid severity '{cleaned}'. Allowed values: {', '.join(VALID_SEVERITIES)}."
        )
    return cleaned


def _validate_incident_search_keyword(q: Optional[str]) -> Optional[str]:
    if q is None:
        return None
    if not isinstance(q, str):
        raise ValueError("Search query 'q' must be a string.")
    _reject_nul_bytes(q, "q")
    cleaned = q.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_INCIDENT_SEARCH_LENGTH:
        raise ValueError(
            f"Search query 'q' must not exceed {MAX_INCIDENT_SEARCH_LENGTH} characters."
        )
    return cleaned


def _validate_incident_path_filter(path: Optional[str]) -> Optional[str]:
    if path is None:
        return None
    if not isinstance(path, str):
        raise ValueError("Endpoint filter 'path' must be a string.")
    _reject_nul_bytes(path, "path")
    cleaned = path.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_INCIDENT_PATH_LENGTH:
        raise ValueError(
            f"Endpoint filter 'path' must not exceed {MAX_INCIDENT_PATH_LENGTH} characters."
        )
    return cleaned


def _validate_analytics_granularity(granularity: Optional[str]) -> str:
    if granularity is None:
        return "auto"
    if not isinstance(granularity, str):
        raise ValueError(
            f"Invalid granularity. Allowed values: {', '.join(VALID_ANALYTICS_GRANULARITIES)}."
        )
    _reject_nul_bytes(granularity, "granularity")
    cleaned = granularity.strip().lower()
    if not cleaned:
        return "auto"
    if cleaned not in VALID_ANALYTICS_GRANULARITIES:
        raise ValueError(
            f"Invalid granularity '{cleaned}'. Allowed values: {', '.join(VALID_ANALYTICS_GRANULARITIES)}."
        )
    return cleaned


def _validate_analytics_endpoint_limit(endpoint_limit: int) -> int:
    if isinstance(endpoint_limit, bool) or not isinstance(endpoint_limit, int):
        raise ValueError("endpoint_limit must be an integer.")
    if not (1 <= endpoint_limit <= MAX_ANALYTICS_ENDPOINT_LIMIT):
        raise ValueError(
            f"endpoint_limit must be between 1 and {MAX_ANALYTICS_ENDPOINT_LIMIT}."
        )
    return endpoint_limit


def _normalize_incident_query_filters(
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    path: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    q: Optional[str] = None,
    include_path_filter: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate and normalize incident query/summary/analytics filter arguments."""
    norm_status: Optional[str] = None
    if status is not None:
        if not isinstance(status, str):
            raise InvalidIncidentStatusError(
                f"Invalid status. Allowed values: {', '.join(VALID_STATUSES)}."
            )
        _reject_nul_bytes(status, "status")
        if status.strip():
            norm_status = validate_status(status)

    norm_severity = _validate_severity_filter(severity)
    norm_path = _validate_incident_path_filter(path)
    norm_q = _validate_incident_search_keyword(q)
    start_dt = parse_iso_utc_timestamp(start_time, param_name="start_time")
    end_dt = parse_iso_utc_timestamp(end_time, param_name="end_time")

    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise ValueError("start_time must be earlier than or equal to end_time.")

    normalized = {
        "status": norm_status,
        "severity": norm_severity,
        "path": norm_path,
        "start_dt": start_dt,
        "end_dt": end_dt,
        "q": norm_q,
        "q_lower": norm_q.lower() if norm_q is not None else None,
    }
    applied_filters: dict[str, Any] = {
        "status": norm_status,
        "severity": norm_severity,
    }
    if include_path_filter:
        applied_filters["path"] = norm_path
    applied_filters.update(
        {
            "start_time": start_dt.isoformat() if start_dt is not None else None,
            "end_time": end_dt.isoformat() if end_dt is not None else None,
            "q": norm_q,
        }
    )
    return normalized, applied_filters


def validate_incident_pagination(
    limit: int,
    offset: int,
    *,
    strict_limit: bool = False,
) -> tuple[int, int]:
    """Validate bounded incident pagination parameters."""
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if strict_limit:
        if not (1 <= limit <= MAX_INCIDENTS):
            raise ValueError(f"limit must be between 1 and {MAX_INCIDENTS}.")
        resolved_limit = limit
    else:
        resolved_limit = max(1, min(limit, MAX_INCIDENTS))

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise ValueError("offset must be an integer.")
    if not (0 <= offset <= MAX_INCIDENT_QUERY_OFFSET):
        raise ValueError(
            f"offset must be between 0 and {MAX_INCIDENT_QUERY_OFFSET}."
        )
    return resolved_limit, offset


def _build_sql_incident_conditions(filters: dict[str, Any]) -> list[Any]:
    """Build parameterized SQLAlchemy filter predicates for AiopsIncident."""
    conditions: list[Any] = []
    if filters["status"] is not None:
        conditions.append(AiopsIncident.status == filters["status"])
    if filters["severity"] is not None:
        conditions.append(AiopsIncident.severity == filters["severity"])
    if filters.get("path") is not None:
        conditions.append(AiopsIncident.path == filters["path"])
    if filters["start_dt"] is not None:
        conditions.append(AiopsIncident.timestamp_utc >= filters["start_dt"])
    if filters["end_dt"] is not None:
        conditions.append(AiopsIncident.timestamp_utc <= filters["end_dt"])
    if filters["q"] is not None:
        escaped = _escape_like_pattern(filters["q"])
        like_pattern = f"%{escaped}%"
        req_match_subq = select(AiopsIncidentRequest.incident_id).where(
            AiopsIncidentRequest.request_id.ilike(like_pattern, escape="\\")
        )
        conditions.append(
            or_(
                AiopsIncident.incident_id.ilike(like_pattern, escape="\\"),
                AiopsIncident.path.ilike(like_pattern, escape="\\"),
                AiopsIncident.rca_summary.ilike(like_pattern, escape="\\"),
                AiopsIncident.response_action.ilike(like_pattern, escape="\\"),
                AiopsIncident.incident_id.in_(req_match_subq),
            )
        )
    return conditions


def _parse_fallback_incident_dt(value: Any) -> datetime:
    if isinstance(value, _dt_module.datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    parsed = parse_iso_utc_timestamp(str(value or ""), param_name="fallback_timestamp")
    return parsed if parsed is not None else datetime.min.replace(tzinfo=timezone.utc)


def _matches_fallback_incident(rec: dict[str, Any], filters: dict[str, Any]) -> bool:
    """Evaluate normalized incident filters against an in-memory fallback record."""
    if filters["status"] is not None and rec.get("status") != filters["status"]:
        return False
    if filters["severity"] is not None and rec.get("severity") != filters["severity"]:
        return False
    if filters.get("path") is not None and rec.get("path") != filters["path"]:
        return False
    if filters["start_dt"] is not None or filters["end_dt"] is not None:
        rec_ts = _parse_fallback_incident_dt(rec.get("timestamp_utc"))
        if filters["start_dt"] is not None and rec_ts < filters["start_dt"]:
            return False
        if filters["end_dt"] is not None and rec_ts > filters["end_dt"]:
            return False
    q_lower = filters["q_lower"]
    if q_lower is not None:
        haystacks = (
            rec.get("incident_id"),
            rec.get("path"),
            rec.get("rca_summary"),
            rec.get("response_action"),
            rec.get("request_id"),
        )
        if not any(q_lower in str(val or "").lower() for val in haystacks):
            return False
    return True


def _normalize_optional_triage_field(
    value: Any,
    *,
    field_name: str,
    max_length: int,
) -> Optional[str]:
    """
    Validate and sanitize a supplied triage field (`rca_summary` or `response_action`).
    Returns None when cleared explicitly (`None` or whitespace-only string).
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise InvalidTriageUpdateError(f"{field_name} must be a string or null.")
    _reject_nul_bytes(value, field_name)
    cleaned = value.strip()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        raise InvalidTriageUpdateError(
            f"{field_name} must not exceed {max_length} characters."
        )
    return sanitize_log_text(cleaned)


def _normalize_operator_note(operator_note: Optional[str]) -> Optional[str]:
    if operator_note is None:
        return None
    if not isinstance(operator_note, str):
        raise InvalidTriageUpdateError("operator_note must be a string or null.")
    _reject_nul_bytes(operator_note, "operator_note")
    cleaned = operator_note.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_OPERATOR_NOTE_LENGTH:
        raise InvalidTriageUpdateError(
            f"operator_note must not exceed {MAX_OPERATOR_NOTE_LENGTH} characters."
        )
    return sanitize_log_text(cleaned)


# ---------------------------------------------------------------------------
# Deterministic Advisory Investigation Guidance (Pure, Read-Only)
# ---------------------------------------------------------------------------

def build_advisory_triage_guidance(
    incident: dict[str, Any],
    *,
    correlated_logs: Optional[Sequence[dict[str, Any]]] = None,
    max_correlated_logs: int = DEFAULT_ADVISORY_CORRELATED_LOGS_LIMIT,
) -> dict[str, Any]:
    """
    Build deterministic, strictly advisory investigation guidance from existing
    incident telemetry, LSTM reconstruction-error features, and bounded
    already-persisted correlated logs.

    Pure helper: performs zero database writes, zero ML inference, zero model/
    threshold changes, and never writes to `rca_summary` or `response_action`.
    """
    if isinstance(max_correlated_logs, bool) or not isinstance(max_correlated_logs, int):
        raise ValueError("max_correlated_logs must be an integer.")
    bounded_log_limit = max(1, min(max_correlated_logs, MAX_ADVISORY_CORRELATED_LOGS_LIMIT))

    path = str(incident.get("path") or "/")
    raw_sc = incident.get("status_code")
    status_code = (
        int(raw_sc)
        if not isinstance(raw_sc, bool) and isinstance(raw_sc, (int, float))
        else None
    )
    raw_rt = incident.get("response_time_ms")
    response_time_ms = (
        round(float(raw_rt), 2)
        if not isinstance(raw_rt, bool) and isinstance(raw_rt, (int, float))
        else None
    )
    raw_err = incident.get("reconstruction_error")
    recon_error = (
        round(float(raw_err), 6)
        if not isinstance(raw_err, bool) and isinstance(raw_err, (int, float))
        else None
    )
    raw_thresh = incident.get("threshold")
    threshold = (
        round(float(raw_thresh), 6)
        if not isinstance(raw_thresh, bool) and isinstance(raw_thresh, (int, float))
        else None
    )
    request_id = _sanitize_optional_request_id(incident.get("request_id"))

    raw_features = incident.get("top_contributing_features")
    top_features: list[str] = []
    if isinstance(raw_features, Sequence) and not isinstance(raw_features, (str, bytes)):
        for item in raw_features:
            if isinstance(item, dict):
                fname = str(item.get("feature") or "").strip()
                if fname and fname not in top_features:
                    top_features.append(fname)

    bounded_logs = [
        item for item in list(correlated_logs or [])[:bounded_log_limit]
        if isinstance(item, dict)
    ]

    correlated_services = sorted(
        {
            str(item["service"]).strip()
            for item in bounded_logs
            if isinstance(item.get("service"), str) and item["service"].strip()
        }
    )
    correlation_types = sorted(
        {
            str(item["correlation_type"]).strip()
            for item in bounded_logs
            if isinstance(item.get("correlation_type"), str)
            and item["correlation_type"].strip()
        }
    )
    observed_error_types = sorted(
        {
            str(item["error_type"]).strip()
            for item in bounded_logs
            if isinstance(item.get("error_type"), str) and item["error_type"].strip()
        }
    )
    exact_match_count = sum(
        1 for item in bounded_logs if item.get("correlation_type") == "exact_request_id"
    )

    recommended_checks: list[str] = []

    def _add_check(text: str) -> None:
        if text not in recommended_checks:
            recommended_checks.append(text)

    feature_set = set(top_features)

    if request_id is not None:
        if correlated_services:
            _add_check(
                f"Inspect trace logs matching request_id '{request_id}' across "
                f"{', '.join(correlated_services)}."
            )
        else:
            _add_check(
                f"Search structured logs for request_id '{request_id}' to verify "
                f"upstream and downstream behavior around {path}."
            )

    if "is_connection_error" in feature_set or status_code == 0:
        _add_check(
            f"Investigate downstream connectivity, socket timeouts, or connection resets impacting {path}."
        )

    if (
        (status_code is not None and status_code >= 400)
        or bool(feature_set & {"is_http_error", "status_400", "status_404", "status_other"})
    ):
        status_label = f"HTTP {status_code}" if status_code is not None else "HTTP error statuses"
        _add_check(
            f"Review server and handler failure logs for {status_label} responses on {path}."
        )

    if (
        (response_time_ms is not None and response_time_ms >= 1000.0)
        or bool(feature_set & {"response_time_ms", "log_response_time"})
    ):
        rt_label = f"{response_time_ms:.2f} ms" if response_time_ms is not None else "elevated latency"
        _add_check(
            f"Check response latency ({rt_label}) and slow upstream or database dependencies for {path}."
        )

    if bool(feature_set & {"endpoint_health", "endpoint_products", "endpoint_latency", "endpoint_other"}):
        _add_check(
            f"Review recent endpoint traffic mix and transition patterns on {path}; "
            "repetitive single-endpoint requests can raise LSTM sequence deviation."
        )

    if bounded_logs and correlated_services:
        _add_check(
            f"Inspect correlated logs across {', '.join(correlated_services)} "
            f"({len(bounded_logs)} linked record(s), {exact_match_count} exact request_id match(es)) "
            "for downstream error propagation."
        )

    if observed_error_types:
        _add_check(
            f"Check observed exception/error categories in correlated logs: {', '.join(observed_error_types)}."
        )

    if not recommended_checks:
        _add_check(
            f"Review structured logs in a +/- 30s window around {path} to validate whether the statistical deviation reflects an operational fault."
        )

    summary_parts = [f"Statistical deviation observed on {path}"]
    metric_details: list[str] = []
    if status_code is not None:
        metric_details.append(f"HTTP {status_code}")
    if response_time_ms is not None:
        metric_details.append(f"latency {response_time_ms:.2f} ms")
    if recon_error is not None and threshold is not None:
        metric_details.append(f"reconstruction error {recon_error:.6f} vs threshold {threshold:.6f}")
    if metric_details:
        summary_parts.append(f"({', '.join(metric_details)}).")
    else:
        summary_parts[-1] += "."

    if top_features:
        summary_parts.append(
            f"Highest reconstruction-error features: {', '.join(top_features)}."
        )

    if bounded_logs:
        corr_svc_text = (
            f" across {', '.join(correlated_services)}" if correlated_services else ""
        )
        summary_parts.append(
            f"Correlated evidence includes {len(bounded_logs)} linked log(s){corr_svc_text}."
        )
    else:
        summary_parts.append("No persisted correlated logs were available for this incident.")

    return {
        "advisory_only": True,
        "deterministic": True,
        "is_causal_proof": False,
        "disclaimer": ADVISORY_DISCLAIMER,
        "suggested_summary": " ".join(summary_parts),
        "recommended_checks": recommended_checks,
        "evidence_used": {
            "path": path,
            "status_code": status_code,
            "response_time_ms": response_time_ms,
            "reconstruction_error": recon_error,
            "threshold": threshold,
            "request_id": request_id,
            "top_features": top_features,
            "correlated_log_count": len(bounded_logs),
            "exact_request_match_count": exact_match_count,
            "correlated_services": correlated_services,
            "correlation_types": correlation_types,
            "observed_error_types": observed_error_types,
        },
    }


# ---------------------------------------------------------------------------
# Explainable Priority Scoring & Bounded Enrichment (Stage 3.3.4.1B)
# ---------------------------------------------------------------------------

_PRIORITY_SEVERITY_WEIGHTS: dict[str, int] = {
    "Critical": 30,
    "High": 22,
    "Medium": 14,
    "Low": 6,
}

_PRIORITY_STATUS_WEIGHTS: dict[str, int] = {
    "Open": 24,
    "Acknowledged": 12,
    "Resolved": 0,
}


def validate_incident_sort_by(sort_by: Optional[str]) -> str:
    """Validate optional incident sort_by parameter against explicit allowlist."""
    if sort_by is None:
        return "timestamp_utc"
    if not isinstance(sort_by, str):
        raise ValueError(
            f"Invalid sort_by. Allowed values: {', '.join(VALID_INCIDENT_SORT_BY)}."
        )
    _reject_nul_bytes(sort_by, "sort_by")
    cleaned = sort_by.strip().lower()
    if not cleaned:
        return "timestamp_utc"
    if cleaned not in VALID_INCIDENT_SORT_BY:
        raise ValueError(
            f"Invalid sort_by '{cleaned}'. Allowed values: {', '.join(VALID_INCIDENT_SORT_BY)}."
        )
    return cleaned


def _parse_optional_strict_utc_dt(value: Any) -> Optional[datetime]:
    """
    Strictly parse a datetime or ISO-8601 timestamp string into UTC.
    Returns None when missing or malformed (never falls back to now() or updated_at).
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, _dt_module.datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        return parse_iso_utc_timestamp(cleaned, param_name="timestamp_utc")
    except ValueError:
        return None


def _select_safe_utc_timestamp(
    column: Any,
    dialect_name: str,
    *,
    label: str = "timestamp_utc",
) -> Any:
    """
    Project a DateTime column as raw String on SQLite so malformed persisted
    strings reach `_parse_optional_strict_utc_dt()` without ORM hydration crashes.
    """
    expr = type_coerce(column, String) if dialect_name == "sqlite" else column
    return expr.label(label)


def _priority_tier_for_score(score: int) -> str:
    if score >= 80:
        return "P1"
    if score >= 55:
        return "P2"
    if score >= 30:
        return "P3"
    return "P4"


def compute_incident_priority(
    incident: dict[str, Any],
    *,
    endpoint_24h_count: Optional[int] = None,
    correlated_service_count: Optional[int] = None,
    now_utc: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Compute a deterministic, strictly advisory 0-100 operational attention score
    and tier (P1-P4) for an incident without mutating severity or status.

    Missing or invalid evidence is tracked explicitly in `evidence_missing`
    rather than substituting arbitrary defaults or treating unknown scope as zero risk.
    """
    if not isinstance(incident, dict):
        raise ValueError("incident must be a dictionary.")

    ref_now = (
        _normalize_utc_dt(now_utc)
        if now_utc is not None
        else datetime.now(timezone.utc)
    )

    priority_factors: list[dict[str, Any]] = []
    priority_reasons: list[str] = []
    evidence_available: list[str] = []
    evidence_missing: list[str] = []
    raw_score = 0

    def _record_factor(
        *,
        factor: str,
        points: int,
        max_points: int,
        status: str,
        raw_value: Any,
        detail: str,
        evidence_key: Optional[str] = None,
    ) -> None:
        priority_factors.append(
            {
                "factor": factor,
                "points": points,
                "max_points": max_points,
                "status": status,
                "raw_value": raw_value,
                "detail": detail,
            }
        )
        priority_reasons.append(detail)
        if evidence_key:
            if status == "missing":
                evidence_missing.append(evidence_key)
            else:
                evidence_available.append(evidence_key)

    # 1. Incident severity (0-30)
    raw_sev = incident.get("severity")
    cleaned_sev = raw_sev.strip() if isinstance(raw_sev, str) else ""
    if cleaned_sev in _PRIORITY_SEVERITY_WEIGHTS:
        sev_pts = _PRIORITY_SEVERITY_WEIGHTS[cleaned_sev]
        raw_score += sev_pts
        _record_factor(
            factor="severity",
            points=sev_pts,
            max_points=30,
            status="measured",
            raw_value=cleaned_sev,
            detail=f"{cleaned_sev} incident severity (+{sev_pts})",
            evidence_key="severity",
        )
    else:
        _record_factor(
            factor="severity",
            points=0,
            max_points=30,
            status="missing",
            raw_value=None,
            detail="Severity unavailable or invalid; severity risk unmeasured (+0)",
            evidence_key="severity",
        )

    # 2. Lifecycle status (0-24)
    raw_status = incident.get("status")
    cleaned_status = raw_status.strip() if isinstance(raw_status, str) else ""
    is_resolved = cleaned_status == "Resolved"
    is_unresolved = cleaned_status in ("Open", "Acknowledged")
    if cleaned_status in _PRIORITY_STATUS_WEIGHTS:
        st_pts = _PRIORITY_STATUS_WEIGHTS[cleaned_status]
        raw_score += st_pts
        if cleaned_status == "Open":
            st_detail = "Open lifecycle status requiring triage (+24)"
        elif cleaned_status == "Acknowledged":
            st_detail = "Acknowledged lifecycle status under investigation (+12)"
        else:
            st_detail = "Resolved lifecycle status (+0)"
        _record_factor(
            factor="lifecycle_status",
            points=st_pts,
            max_points=24,
            status="measured",
            raw_value=cleaned_status,
            detail=st_detail,
            evidence_key="lifecycle_status",
        )
    else:
        _record_factor(
            factor="lifecycle_status",
            points=0,
            max_points=24,
            status="missing",
            raw_value=None,
            detail="Lifecycle status unavailable or invalid (+0)",
            evidence_key="lifecycle_status",
        )

    # 3. Reconstruction error relative to threshold (0-14)
    raw_err = incident.get("reconstruction_error")
    raw_thresh = incident.get("threshold")
    err_valid = (
        not isinstance(raw_err, bool)
        and isinstance(raw_err, (int, float))
        and math.isfinite(float(raw_err))
        and float(raw_err) >= 0.0
    )
    thresh_valid = (
        not isinstance(raw_thresh, bool)
        and isinstance(raw_thresh, (int, float))
        and math.isfinite(float(raw_thresh))
        and float(raw_thresh) > 0.0
    )
    if err_valid and thresh_valid:
        ratio = float(raw_err) / float(raw_thresh)
        if ratio < 1.0:
            ratio_pts = 0
            ratio_detail = f"Reconstruction error {ratio:.2f}x below threshold (+0)"
        else:
            ratio_pts = min(14, max(0, int(round(4.5 * math.log2(ratio)))))
            ratio_detail = f"Reconstruction error {ratio:.2f}x threshold (+{ratio_pts})"
        raw_score += ratio_pts
        _record_factor(
            factor="anomaly_ratio",
            points=ratio_pts,
            max_points=14,
            status="measured",
            raw_value=round(ratio, 4),
            detail=ratio_detail,
            evidence_key="anomaly_ratio",
        )
    else:
        _record_factor(
            factor="anomaly_ratio",
            points=0,
            max_points=14,
            status="missing",
            raw_value=None,
            detail="Model reconstruction error or positive threshold unavailable (+0)",
            evidence_key="anomaly_ratio",
        )

    # 4. Triage documentation gap (0-10; distinguishes empty vs missing/invalid keys, never exposes text)
    has_rca_key = "rca_summary" in incident
    has_action_key = "response_action" in incident
    rca_val = incident.get("rca_summary")
    action_val = incident.get("response_action")
    triage_fields_valid = (
        has_rca_key
        and has_action_key
        and (rca_val is None or isinstance(rca_val, str))
        and (action_val is None or isinstance(action_val, str))
    )

    if is_resolved:
        _record_factor(
            factor="triage_gap",
            points=0,
            max_points=10,
            status="not_applicable" if triage_fields_valid else "missing",
            raw_value="not_applicable" if triage_fields_valid else None,
            detail=(
                "Triage documentation gap not applicable to Resolved incident (+0)"
                if triage_fields_valid
                else "Triage documentation fields unavailable or invalid (+0)"
            ),
            evidence_key="triage_gap",
        )
    elif not triage_fields_valid or not is_unresolved:
        _record_factor(
            factor="triage_gap",
            points=0,
            max_points=10,
            status="missing",
            raw_value=None,
            detail="Triage documentation state unavailable or invalid (+0)",
            evidence_key="triage_gap",
        )
    else:
        has_rca = isinstance(rca_val, str) and bool(rca_val.strip())
        has_action = isinstance(action_val, str) and bool(action_val.strip())
        if not has_rca and not has_action:
            triage_pts = 10
            triage_state = "none"
            triage_detail = "Untriaged incident: neither RCA summary nor response action documented (+10)"
        elif has_rca and has_action:
            triage_pts = 0
            triage_state = "complete"
            triage_detail = "RCA summary and response action documented (+0)"
        else:
            triage_pts = 5
            triage_state = "partial"
            triage_detail = "Partially triaged incident: one of RCA summary or response action documented (+5)"
        raw_score += triage_pts
        _record_factor(
            factor="triage_gap",
            points=triage_pts,
            max_points=10,
            status="measured",
            raw_value=triage_state,
            detail=triage_detail,
            evidence_key="triage_gap",
        )

    # 5. Repeated endpoint involvement in trailing 24h (0-8)
    recurrence_valid = (
        endpoint_24h_count is not None
        and not isinstance(endpoint_24h_count, bool)
        and isinstance(endpoint_24h_count, int)
        and endpoint_24h_count >= 0
    )
    if recurrence_valid:
        cnt = int(endpoint_24h_count)
        if cnt >= 10:
            rec_pts = 8
        elif cnt >= 4:
            rec_pts = 6
        elif cnt >= 2:
            rec_pts = 3
        else:
            rec_pts = 0
        raw_score += rec_pts
        _record_factor(
            factor="endpoint_recurrence",
            points=rec_pts,
            max_points=8,
            status="measured",
            raw_value=cnt,
            detail=f"Repeated endpoint involvement: {cnt} incident(s) on same path in trailing 24h (+{rec_pts})",
            evidence_key="endpoint_recurrence",
        )
    else:
        _record_factor(
            factor="endpoint_recurrence",
            points=0,
            max_points=8,
            status="missing",
            raw_value=None,
            detail="Trailing 24h endpoint recurrence evidence unavailable (+0)",
            evidence_key="endpoint_recurrence",
        )

    # 6. Cross-service impact (0-8; never infer single-service from missing links)
    service_valid = (
        correlated_service_count is not None
        and not isinstance(correlated_service_count, bool)
        and isinstance(correlated_service_count, int)
        and correlated_service_count >= 1
    )
    if service_valid:
        svc_cnt = int(correlated_service_count)
        if svc_cnt >= 3:
            svc_pts = 8
        elif svc_cnt == 2:
            svc_pts = 5
        else:
            svc_pts = 2
        raw_score += svc_pts
        _record_factor(
            factor="cross_service_impact",
            points=svc_pts,
            max_points=8,
            status="measured",
            raw_value=svc_cnt,
            detail=f"Linked cross-service telemetry spans {svc_cnt} distinct service(s) (+{svc_pts})",
            evidence_key="cross_service_impact",
        )
    else:
        _record_factor(
            factor="cross_service_impact",
            points=0,
            max_points=8,
            status="missing",
            raw_value=None,
            detail="Cross-service link evidence unavailable; blast radius unmeasured (+0)",
            evidence_key="cross_service_impact",
        )

    # 7. Unresolved age using immutable timestamp_utc (0-6; never updated_at)
    if is_resolved:
        _record_factor(
            factor="unresolved_age",
            points=0,
            max_points=6,
            status="not_applicable",
            raw_value="not_applicable",
            detail="Unresolved age not applicable to Resolved incident (+0)",
            evidence_key="unresolved_age",
        )
    elif not is_unresolved:
        _record_factor(
            factor="unresolved_age",
            points=0,
            max_points=6,
            status="missing",
            raw_value=None,
            detail="Lifecycle status unavailable; unresolved age unmeasured (+0)",
            evidence_key="unresolved_age",
        )
    else:
        ts_dt = _parse_optional_strict_utc_dt(incident.get("timestamp_utc"))
        if ts_dt is None:
            _record_factor(
                factor="unresolved_age",
                points=0,
                max_points=6,
                status="missing",
                raw_value=None,
                detail="Incident timestamp unavailable or invalid; unresolved age unmeasured (+0)",
                evidence_key="unresolved_age",
            )
        else:
            age_seconds = (ref_now - ts_dt).total_seconds()
            if age_seconds < 0.0:
                _record_factor(
                    factor="unresolved_age",
                    points=0,
                    max_points=6,
                    status="missing",
                    raw_value=None,
                    detail="Incident timestamp is in the future relative to reference time; age unmeasured (+0)",
                    evidence_key="unresolved_age",
                )
            else:
                if age_seconds > 7 * 86400.0:
                    age_pts = 6
                    age_label = "over 7 days"
                elif age_seconds >= 86400.0:
                    age_pts = 4
                    age_label = "1-7 days"
                elif age_seconds >= 3600.0:
                    age_pts = 3
                    age_label = "1-24 hours"
                else:
                    age_pts = 1
                    age_label = "under 1 hour"
                raw_score += age_pts
                _record_factor(
                    factor="unresolved_age",
                    points=age_pts,
                    max_points=6,
                    status="measured",
                    raw_value=round(age_seconds, 2),
                    detail=f"Unresolved incident age ({age_label}) (+{age_pts})",
                    evidence_key="unresolved_age",
                )

    bounded_raw = max(0, min(100, int(raw_score)))
    if is_resolved:
        final_score = max(0, min(18, int(round(bounded_raw * 0.20))))
        delta = final_score - bounded_raw
        _record_factor(
            factor="resolved_dampening",
            points=delta,
            max_points=0,
            status="applied",
            raw_value=bounded_raw,
            detail=(
                f"Resolved lifecycle dampening applied "
                f"(min(18, round({bounded_raw} * 0.20)) = {final_score})"
            ),
            evidence_key=None,
        )
    else:
        final_score = bounded_raw

    return {
        "advisory_only": True,
        "priority_score": final_score,
        "priority_tier": _priority_tier_for_score(final_score),
        "priority_factors": priority_factors,
        "priority_reasons": priority_reasons,
        "evidence_available": evidence_available,
        "evidence_missing": evidence_missing,
    }


def _load_priority_enrichment_sql(
    session: Any,
    incidents: Sequence[dict[str, Any]],
    *,
    now_utc: datetime,
) -> tuple[dict[str, int], dict[str, Optional[int]]]:
    """
    Bulk-load trailing 24h endpoint recurrence counts and distinct linked service
    counts for a bounded candidate slice without N+1 queries.
    """
    if not incidents:
        return {}, {}

    distinct_paths = sorted(
        {
            str(inc["path"])
            for inc in incidents
            if isinstance(inc.get("path"), str) and inc["path"]
        }
    )
    incident_ids = [
        str(inc["incident_id"])
        for inc in incidents
        if isinstance(inc.get("incident_id"), str) and inc["incident_id"]
    ]

    path_counts_24h: dict[str, int] = {p: 0 for p in distinct_paths}
    ref_now = _normalize_utc_dt(now_utc)
    if distinct_paths:
        cutoff_24h = ref_now - timedelta(hours=RECURRENCE_WINDOW_HOURS)
        path_rows = session.execute(
            select(AiopsIncident.path, func.count().label("cnt"))
            .where(
                AiopsIncident.path.in_(distinct_paths),
                AiopsIncident.timestamp_utc >= cutoff_24h,
                AiopsIncident.timestamp_utc <= ref_now,
            )
            .group_by(AiopsIncident.path)
        ).all()
        for ep_path, cnt in path_rows:
            path_counts_24h[str(ep_path)] = int(cnt or 0)

    services_by_incident: dict[str, set[str]] = {iid: set() for iid in incident_ids}
    if incident_ids:
        link_rows = session.execute(
            select(AiopsIncidentLogLink.incident_id, AiopsLog.service)
            .join(AiopsLog, AiopsIncidentLogLink.log_id == AiopsLog.log_id)
            .where(AiopsIncidentLogLink.incident_id.in_(incident_ids))
            .distinct()
        ).all()
        for iid, svc in link_rows:
            if isinstance(svc, str) and svc.strip():
                services_by_incident.setdefault(str(iid), set()).add(svc.strip())

        req_rows = session.execute(
            select(AiopsIncidentRequest.incident_id, AiopsLog.service)
            .join(AiopsLog, AiopsIncidentRequest.request_id == AiopsLog.request_id)
            .where(AiopsIncidentRequest.incident_id.in_(incident_ids))
            .distinct()
        ).all()
        for iid, svc in req_rows:
            if isinstance(svc, str) and svc.strip():
                services_by_incident.setdefault(str(iid), set()).add(svc.strip())

    service_counts: dict[str, Optional[int]] = {
        iid: (len(svcs) if len(svcs) > 0 else None)
        for iid, svcs in services_by_incident.items()
    }
    return path_counts_24h, service_counts


def _load_priority_enrichment_fallback(
    snapshot: Sequence[dict[str, Any]],
    candidates: Sequence[dict[str, Any]],
    *,
    now_utc: datetime,
) -> tuple[dict[str, int], dict[str, Optional[int]]]:
    """
    Compute trailing 24h path recurrence from the retained fallback buffer without
    fabricating cross-service counts unavailable in memory_fallback.
    """
    ref_now = _normalize_utc_dt(now_utc)
    cutoff_24h = ref_now - timedelta(hours=RECURRENCE_WINDOW_HOURS)
    path_counts_24h: dict[str, int] = {}
    for rec in snapshot:
        ep_path = rec.get("path")
        if not isinstance(ep_path, str) or not ep_path:
            continue
        rec_dt = _parse_optional_strict_utc_dt(rec.get("timestamp_utc"))
        if rec_dt is not None and cutoff_24h <= rec_dt <= ref_now:
            path_counts_24h[ep_path] = path_counts_24h.get(ep_path, 0) + 1

    service_counts: dict[str, Optional[int]] = {}
    for cand in candidates:
        iid = cand.get("incident_id")
        if isinstance(iid, str) and iid:
            service_counts[iid] = None
    return path_counts_24h, service_counts


def _attach_priority_scores(
    incidents: Sequence[dict[str, Any]],
    *,
    path_counts_24h: dict[str, int],
    service_counts: dict[str, Optional[int]],
    now_utc: datetime,
) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for inc in incidents:
        item = dict(inc)
        ep_path = item.get("path")
        iid = item.get("incident_id")
        ep_count = path_counts_24h.get(ep_path, 0) if isinstance(ep_path, str) and ep_path else None
        svc_count = service_counts.get(iid) if isinstance(iid, str) and iid else None
        item["priority"] = compute_incident_priority(
            item,
            endpoint_24h_count=ep_count,
            correlated_service_count=svc_count,
            now_utc=now_utc,
        )
        enriched.append(item)
    return enriched


def _priority_sort_key(entry: tuple[dict[str, Any], float, int, str]) -> tuple[int, float, int, str]:
    inc_dict, ts_epoch, row_id, inc_id = entry
    score = int(inc_dict["priority"]["priority_score"])
    return (score, ts_epoch, row_id, inc_id)


# ---------------------------------------------------------------------------
# Read, Summary & Lifecycle / Triage Update Operations
# ---------------------------------------------------------------------------

def _execute_incident_query(
    *,
    clamped_limit: int,
    safe_offset: int,
    filters: dict[str, Any],
) -> tuple[list[dict], int, str]:
    if _tables_initialized:
        try:
            with _db_lock:
                dialect_name = str(_active_engine.dialect.name)
            conditions = _build_sql_incident_conditions(filters)
            with _SessionLocal() as session:
                stmt = select(*_select_safe_incident_columns(dialect_name)).select_from(
                    AiopsIncident
                )
                count_stmt = select(func.count()).select_from(AiopsIncident)
                if conditions:
                    stmt = stmt.where(*conditions)
                    count_stmt = count_stmt.where(*conditions)

                total_count = int(session.execute(count_stmt).scalar_one())
                rows = session.execute(
                    stmt.order_by(
                        AiopsIncident.timestamp_utc.desc(),
                        AiopsIncident.id.desc(),
                    )
                    .offset(safe_offset)
                    .limit(clamped_limit)
                ).all()
                req_map = _load_incident_request_ids(
                    session, [r.incident_id for r in rows]
                )
                serialized = [
                    _serialize_incident_projection(
                        r, request_id=req_map.get(r.incident_id)
                    )
                    for r in rows
                ]
                return (serialized, total_count, "postgresql")
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to query incidents from PostgreSQL; using in-memory fallback",
                extra={
                    "event": "incident_db_read_error",
                    "context": {
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )

    with _fallback_lock:
        snapshot = list(reversed(_fallback_history))

    matched = [r for r in snapshot if _matches_fallback_incident(r, filters)]
    total_fallback = len(matched)
    return (
        matched[safe_offset : safe_offset + clamped_limit],
        total_fallback,
        "memory_fallback",
    )


def _build_priority_coverage(
    *,
    requested: bool,
    evaluated: bool,
    is_complete: bool,
    evaluated_count: int,
    total_matching_count: int,
    scope: str,
    note: str,
) -> dict[str, Any]:
    return {
        "requested": requested,
        "evaluated": evaluated,
        "is_complete": is_complete,
        "partial_coverage": not is_complete,
        "evaluated_count": evaluated_count,
        "total_matching_count": total_matching_count,
        "max_candidates": MAX_PRIORITY_CANDIDATES,
        "scope": scope,
        "note": note,
    }


def _execute_priority_incident_query(
    *,
    clamped_limit: int,
    safe_offset: int,
    filters: dict[str, Any],
    sort_by: str,
) -> tuple[list[dict[str, Any]], int, bool, str, dict[str, Any]]:
    """
    Execute priority-enriched or bounded priority-sorted incident querying across
    SQL and `memory_fallback`. Returns `(incidents, total_count, has_more,
    storage_mode, priority_coverage)`.
    """
    now_utc = datetime.now(timezone.utc)
    is_priority_sort = sort_by == "priority"

    if _tables_initialized:
        try:
            with _db_lock:
                dialect_name = str(_active_engine.dialect.name)
            conditions = _build_sql_incident_conditions(filters)
            with _SessionLocal() as session:
                stmt = select(*_select_safe_incident_columns(dialect_name)).select_from(
                    AiopsIncident
                )
                count_stmt = select(func.count()).select_from(AiopsIncident)
                if conditions:
                    stmt = stmt.where(*conditions)
                    count_stmt = count_stmt.where(*conditions)

                total_count = int(session.execute(count_stmt).scalar_one())
                ordered_stmt = stmt.order_by(
                    AiopsIncident.timestamp_utc.desc(),
                    AiopsIncident.id.desc(),
                )
                if is_priority_sort:
                    rows = session.execute(
                        ordered_stmt.limit(MAX_PRIORITY_CANDIDATES)
                    ).all()
                else:
                    rows = session.execute(
                        ordered_stmt.offset(safe_offset).limit(clamped_limit)
                    ).all()

                req_map = _load_incident_request_ids(
                    session, [r.incident_id for r in rows]
                )
                serialized = [
                    _serialize_incident_projection(
                        r, request_id=req_map.get(r.incident_id)
                    )
                    for r in rows
                ]
                path_counts_24h, service_counts = _load_priority_enrichment_sql(
                    session, serialized, now_utc=now_utc
                )
                enriched = _attach_priority_scores(
                    serialized,
                    path_counts_24h=path_counts_24h,
                    service_counts=service_counts,
                    now_utc=now_utc,
                )

                if is_priority_sort:
                    sortable: list[tuple[dict[str, Any], float, int, str]] = []
                    for row_obj, inc_dict in zip(rows, enriched):
                        ts_dt = _parse_optional_strict_utc_dt(row_obj.timestamp_utc)
                        ts_epoch = ts_dt.timestamp() if ts_dt is not None else float("-inf")
                        sortable.append(
                            (inc_dict, ts_epoch, int(row_obj.id), str(row_obj.incident_id))
                        )
                    sortable.sort(key=_priority_sort_key, reverse=True)
                    sorted_all = [entry[0] for entry in sortable]
                    evaluated_count = len(sorted_all)
                    page_items = sorted_all[safe_offset : safe_offset + clamped_limit]
                    has_more = (safe_offset + len(page_items)) < evaluated_count
                    truncated = total_count > MAX_PRIORITY_CANDIDATES
                    is_complete = not truncated
                    if truncated:
                        note = (
                            f"Priority ranking evaluated the {MAX_PRIORITY_CANDIDATES} newest "
                            f"matching incidents out of {total_count}; narrow filters for complete global ranking."
                        )
                    else:
                        note = f"Priority ranking evaluated all {evaluated_count} matching incidents."
                    coverage = _build_priority_coverage(
                        requested=True,
                        evaluated=True,
                        is_complete=is_complete,
                        evaluated_count=evaluated_count,
                        total_matching_count=total_count,
                        scope="bounded_candidates",
                        note=note,
                    )
                    return (page_items, total_count, has_more, "postgresql", coverage)

                evaluated_count = len(enriched)
                has_more = (safe_offset + evaluated_count) < total_count
                is_complete = evaluated_count == total_count
                note = (
                    f"Priority calculated for all {evaluated_count} matching incidents."
                    if is_complete
                    else (
                        f"Priority calculated only for the {evaluated_count} displayed incident(s) "
                        f"on this page (chronological sort active across {total_count} matching incidents)."
                    )
                )
                coverage = _build_priority_coverage(
                    requested=True,
                    evaluated=True,
                    is_complete=is_complete,
                    evaluated_count=evaluated_count,
                    total_matching_count=total_count,
                    scope="page_only",
                    note=note,
                )
                return (enriched, total_count, has_more, "postgresql", coverage)
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to query priority incidents from PostgreSQL; using in-memory fallback",
                extra={
                    "event": "incident_db_priority_read_error",
                    "context": {
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )

    with _fallback_lock:
        snapshot = list(reversed(_fallback_history))

    matched = [r for r in snapshot if _matches_fallback_incident(r, filters)]
    total_fallback = len(matched)

    if is_priority_sort:
        candidates = matched[:MAX_PRIORITY_CANDIDATES]
        path_counts_24h, service_counts = _load_priority_enrichment_fallback(
            snapshot, candidates, now_utc=now_utc
        )
        enriched = _attach_priority_scores(
            candidates,
            path_counts_24h=path_counts_24h,
            service_counts=service_counts,
            now_utc=now_utc,
        )
        sortable_fb: list[tuple[dict[str, Any], float, int, str]] = []
        total_candidates = len(enriched)
        for idx, inc_dict in enumerate(enriched):
            ts_dt = _parse_optional_strict_utc_dt(inc_dict.get("timestamp_utc"))
            ts_epoch = ts_dt.timestamp() if ts_dt is not None else float("-inf")
            sortable_fb.append(
                (
                    inc_dict,
                    ts_epoch,
                    total_candidates - idx,
                    str(inc_dict.get("incident_id") or ""),
                )
            )
        sortable_fb.sort(key=_priority_sort_key, reverse=True)
        sorted_fb = [entry[0] for entry in sortable_fb]
        evaluated_count = len(sorted_fb)
        page_items = sorted_fb[safe_offset : safe_offset + clamped_limit]
        has_more = (safe_offset + len(page_items)) < evaluated_count
        coverage = _build_priority_coverage(
            requested=True,
            evaluated=True,
            is_complete=False,
            evaluated_count=evaluated_count,
            total_matching_count=total_fallback,
            scope="bounded_candidates",
            note=(
                f"Memory fallback active: priority ranked across retained in-memory history "
                f"(up to {MAX_INCIDENTS} incidents) without persisted cross-service log links."
            ),
        )
        return (page_items, total_fallback, has_more, "memory_fallback", coverage)

    page_raw = matched[safe_offset : safe_offset + clamped_limit]
    path_counts_24h, service_counts = _load_priority_enrichment_fallback(
        snapshot, page_raw, now_utc=now_utc
    )
    enriched_page = _attach_priority_scores(
        page_raw,
        path_counts_24h=path_counts_24h,
        service_counts=service_counts,
        now_utc=now_utc,
    )
    evaluated_count = len(enriched_page)
    has_more = (safe_offset + evaluated_count) < total_fallback
    coverage = _build_priority_coverage(
        requested=True,
        evaluated=True,
        is_complete=False,
        evaluated_count=evaluated_count,
        total_matching_count=total_fallback,
        scope="page_only",
        note=(
            f"Memory fallback active: priority calculated for the {evaluated_count} displayed "
            f"incident(s) without persisted cross-service log links."
        ),
    )
    return (enriched_page, total_fallback, has_more, "memory_fallback", coverage)


def query_incidents(
    limit: int = MAX_INCIDENTS,
    offset: int = 0,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    q: Optional[str] = None,
) -> tuple[list[dict], int, str]:
    """
    Retrieve incidents newest-first from PostgreSQL with optional filters
    and bounded pagination.

    Returns (incidents, total_matching_count, storage_mode).
    Falls back to in-memory records if PostgreSQL is unreachable.
    """
    clamped_limit, safe_offset = validate_incident_pagination(
        limit, offset, strict_limit=False
    )
    filters, _ = _normalize_incident_query_filters(
        status=status,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
        q=q,
    )
    return _execute_incident_query(
        clamped_limit=clamped_limit,
        safe_offset=safe_offset,
        filters=filters,
    )


def query_incidents_page(
    limit: int = MAX_INCIDENTS,
    offset: int = 0,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    q: Optional[str] = None,
    sort_by: str = "timestamp_utc",
    include_priority: bool = False,
) -> dict[str, Any]:
    """
    Return a paginated incident query envelope including `has_more`, `max_offset`,
    normalized applied filters, and optional explainable priority sorting/scoring
    while preserving backward-compatible defaults.
    """
    safe_limit, safe_offset = validate_incident_pagination(
        limit, offset, strict_limit=True
    )
    safe_sort_by = validate_incident_sort_by(sort_by)
    if not isinstance(include_priority, bool):
        raise ValueError("include_priority must be a boolean.")

    filters, applied_filters = _normalize_incident_query_filters(
        status=status,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
        q=q,
    )

    if safe_sort_by == "timestamp_utc" and not include_priority:
        incidents, total_count, storage_mode = _execute_incident_query(
            clamped_limit=safe_limit,
            safe_offset=safe_offset,
            filters=filters,
        )
        has_more = (safe_offset + len(incidents)) < total_count
        priority_coverage = _build_priority_coverage(
            requested=False,
            evaluated=False,
            is_complete=True,
            evaluated_count=0,
            total_matching_count=total_count,
            scope="none",
            note="Priority evaluation not requested.",
        )
    else:
        incidents, total_count, has_more, storage_mode, priority_coverage = (
            _execute_priority_incident_query(
                clamped_limit=safe_limit,
                safe_offset=safe_offset,
                filters=filters,
                sort_by=safe_sort_by,
            )
        )

    return {
        "incident_count": len(incidents),
        "total_count": total_count,
        "limit": safe_limit,
        "offset": safe_offset,
        "has_more": has_more,
        "max_limit": MAX_INCIDENTS,
        "max_offset": MAX_INCIDENT_QUERY_OFFSET,
        "max_capacity": MAX_INCIDENTS,
        "storage_mode": storage_mode,
        "sort_by": safe_sort_by,
        "priority_coverage": priority_coverage,
        "filters": applied_filters,
        "explanation_disclaimer": EXPLANATION_DISCLAIMER,
        "incidents": incidents,
    }


def get_incident_summary(
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    q: Optional[str] = None,
) -> dict[str, Any]:
    """
    Strictly read-only incident summary aggregation across SQL and `memory_fallback`.
    Never creates/updates incidents, modifies events, or initializes/migrates tables.
    """
    filters, applied_filters = _normalize_incident_query_filters(
        status=status,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
        q=q,
    )

    status_counts: dict[str, int] = {st: 0 for st in VALID_STATUSES}
    severity_counts: dict[str, int] = {sev: 0 for sev in VALID_SEVERITIES}

    if _tables_initialized:
        try:
            conditions = _build_sql_incident_conditions(filters)
            with _SessionLocal() as session:
                triaged_expr = func.coalesce(
                    func.sum(
                        case(
                            (
                                (
                                    func.coalesce(
                                        func.length(func.trim(AiopsIncident.rca_summary)),
                                        0,
                                    )
                                    > 0
                                )
                                | (
                                    func.coalesce(
                                        func.length(func.trim(AiopsIncident.response_action)),
                                        0,
                                    )
                                    > 0
                                ),
                                1,
                            ),
                            else_=0,
                        )
                    ),
                    0,
                ).label("triaged_count")

                agg_stmt = select(
                    func.count().label("total_incidents"),
                    triaged_expr,
                ).select_from(AiopsIncident)
                if conditions:
                    agg_stmt = agg_stmt.where(*conditions)
                agg_row = session.execute(agg_stmt).one()

                st_stmt = select(
                    AiopsIncident.status,
                    func.count().label("cnt"),
                ).select_from(AiopsIncident)
                if conditions:
                    st_stmt = st_stmt.where(*conditions)
                for st_name, st_cnt in session.execute(st_stmt.group_by(AiopsIncident.status)).all():
                    if st_name in status_counts:
                        status_counts[st_name] = int(st_cnt)

                sev_stmt = select(
                    AiopsIncident.severity,
                    func.count().label("cnt"),
                ).select_from(AiopsIncident)
                if conditions:
                    sev_stmt = sev_stmt.where(*conditions)
                for sev_name, sev_cnt in session.execute(sev_stmt.group_by(AiopsIncident.severity)).all():
                    if sev_name in severity_counts:
                        severity_counts[sev_name] = int(sev_cnt)

                return {
                    "service": "ecommerce-aiops",
                    "total_incidents": int(agg_row.total_incidents or 0),
                    "status_counts": status_counts,
                    "severity_counts": severity_counts,
                    "triaged_count": int(agg_row.triaged_count or 0),
                    "filters": applied_filters,
                    "storage_mode": "postgresql",
                }
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to aggregate incident summary in database; using in-memory fallback",
                extra={
                    "event": "incident_summary_db_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )

    with _fallback_lock:
        snapshot = list(_fallback_history)

    matched = [r for r in snapshot if _matches_fallback_incident(r, filters)]
    triaged_count = 0
    for rec in matched:
        st_val = rec.get("status")
        if st_val in status_counts:
            status_counts[st_val] += 1
        sev_val = rec.get("severity")
        if sev_val in severity_counts:
            severity_counts[sev_val] += 1
        has_rca = isinstance(rec.get("rca_summary"), str) and bool(rec["rca_summary"].strip())
        has_act = isinstance(rec.get("response_action"), str) and bool(rec["response_action"].strip())
        if has_rca or has_act:
            triaged_count += 1

    return {
        "service": "ecommerce-aiops",
        "total_incidents": len(matched),
        "status_counts": status_counts,
        "severity_counts": severity_counts,
        "triaged_count": triaged_count,
        "filters": applied_filters,
        "storage_mode": "memory_fallback",
    }


def _normalize_utc_dt(value: Any) -> datetime:
    if isinstance(value, _dt_module.datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
    parsed = parse_iso_utc_timestamp(str(value or ""), param_name="timestamp_utc")
    if parsed is None:
        raise ValueError("Missing or invalid UTC timestamp.")
    return parsed


def _resolve_analytics_granularity(
    requested_granularity: str,
    *,
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
    observed_min_dt: Optional[datetime],
    observed_max_dt: Optional[datetime],
) -> str:
    effective_start = start_dt or observed_min_dt
    effective_end = end_dt or observed_max_dt

    if requested_granularity in ("hour", "day"):
        if requested_granularity == "hour" and start_dt is not None and end_dt is not None:
            if (end_dt - start_dt) > timedelta(days=MAX_HOURLY_ANALYTICS_DAYS):
                raise ValueError(
                    f"Hourly analytics range must not exceed {MAX_HOURLY_ANALYTICS_DAYS} days."
                )
        return requested_granularity

    if effective_start is not None and effective_end is not None:
        span = effective_end - effective_start
        return "hour" if span <= timedelta(hours=72) else "day"
    return "day"


def _compute_trend_floor_dt(
    granularity: str,
    *,
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
    observed_max_dt: Optional[datetime],
) -> Optional[datetime]:
    anchor_end = end_dt or observed_max_dt
    if anchor_end is None:
        return start_dt

    step = timedelta(hours=1) if granularity == "hour" else timedelta(days=1)
    max_floor = anchor_end - (step * (MAX_TREND_BUCKETS - 1))
    if granularity == "hour":
        aligned_floor = max_floor.replace(minute=0, second=0, microsecond=0)
    else:
        aligned_floor = max_floor.replace(hour=0, minute=0, second=0, microsecond=0)

    if start_dt is not None:
        return max(start_dt, aligned_floor)
    return aligned_floor


def _truncate_bucket_utc(dt: datetime, granularity: str) -> str:
    utc_dt = _normalize_utc_dt(dt)
    if granularity == "hour":
        return utc_dt.replace(minute=0, second=0, microsecond=0).isoformat()
    return utc_dt.replace(hour=0, minute=0, second=0, microsecond=0).isoformat()


def _normalize_sql_bucket_utc(raw_bucket: Any, granularity: str) -> Optional[str]:
    parsed = _parse_optional_strict_utc_dt(raw_bucket)
    if parsed is None:
        return None
    return _truncate_bucket_utc(parsed, granularity)


def _build_sql_trend_bucket_expr(dialect_name: str, granularity: str) -> Any:
    if dialect_name == "postgresql":
        unit = "hour" if granularity == "hour" else "day"
        return func.date_trunc(unit, func.timezone("UTC", AiopsIncident.timestamp_utc))
    fmt = "%Y-%m-%dT%H:00:00+00:00" if granularity == "hour" else "%Y-%m-%dT00:00:00+00:00"
    return func.strftime(fmt, AiopsIncident.timestamp_utc)


def _new_empty_trend_bucket(bucket_utc: str) -> dict[str, Any]:
    return {
        "bucket_utc": bucket_utc,
        "total": 0,
        "severity_counts": {sev: 0 for sev in VALID_SEVERITIES},
        "status_counts": {st: 0 for st in VALID_STATUSES},
    }


def _empty_aging_dict() -> dict[str, Any]:
    return {
        "unresolved_total": 0,
        "oldest_open_age_seconds": None,
        "under_1h": 0,
        "h1_to_24h": 0,
        "d1_to_7d": 0,
        "over_7d": 0,
    }


def _find_oldest_valid_unresolved_dt_sqlite(
    session: Any,
    *,
    conditions: Sequence[Any],
    dialect_name: str,
) -> Optional[datetime]:
    """
    Scan all matching unresolved incidents in bounded chunks on SQLite to find
    the earliest strictly valid UTC timestamp when aggregate MIN() is malformed.
    """
    chunk_size = 500
    last_id: Optional[int] = None
    oldest_dt: Optional[datetime] = None
    while True:
        stmt = (
            select(
                AiopsIncident.id.label("id"),
                _select_safe_utc_timestamp(
                    AiopsIncident.timestamp_utc, dialect_name, label="ts"
                ),
            )
            .select_from(AiopsIncident)
            .where(AiopsIncident.status.in_(("Open", "Acknowledged")), *conditions)
        )
        if last_id is not None:
            stmt = stmt.where(AiopsIncident.id > last_id)
        rows = session.execute(stmt.order_by(AiopsIncident.id.asc()).limit(chunk_size)).all()
        if not rows:
            break
        for inc_pk, raw_ts in rows:
            last_id = int(inc_pk)
            parsed_dt = _parse_optional_strict_utc_dt(raw_ts)
            if parsed_dt is not None and (oldest_dt is None or parsed_dt < oldest_dt):
                oldest_dt = parsed_dt
        if len(rows) < chunk_size:
            break
    return oldest_dt


def _build_analytics_payload(
    *,
    storage_mode: str,
    partial_coverage: bool,
    fallback_capacity: Optional[int],
    granularity: str,
    endpoint_limit: int,
    applied_filters: dict[str, Any],
    total_incidents: int,
    status_counts: dict[str, int],
    severity_counts: dict[str, int],
    triaged_count: int,
    trends: list[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    resolution: dict[str, Any],
    aging: dict[str, Any],
) -> dict[str, Any]:
    return {
        "service": "ecommerce-aiops",
        "storage_mode": storage_mode,
        "partial_coverage": partial_coverage,
        "fallback_capacity": fallback_capacity,
        "granularity": granularity,
        "endpoint_limit": endpoint_limit,
        "filters": applied_filters,
        "overview": {
            "total_incidents": total_incidents,
            "open_incidents": status_counts["Open"],
            "acknowledged_incidents": status_counts["Acknowledged"],
            "resolved_incidents": status_counts["Resolved"],
            "critical_high_incidents": severity_counts["Critical"] + severity_counts["High"],
            "triaged_incidents": triaged_count,
            "status_counts": status_counts,
            "severity_counts": severity_counts,
        },
        "trends": trends,
        "endpoints": endpoints,
        "resolution": resolution,
        "aging": aging,
    }


def get_incident_analytics(
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    path: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    q: Optional[str] = None,
    granularity: str = "auto",
    endpoint_limit: int = DEFAULT_ANALYTICS_ENDPOINT_LIMIT,
) -> dict[str, Any]:
    """
    Strictly read-only incident analytics aggregation across SQL and `memory_fallback`.

    Computes overview KPIs, bounded UTC time-series trends, affected endpoints (`path`),
    lifecycle-verified time-to-resolution (from `aiops_incident_events` transitions to
    `Resolved` only, never `updated_at`), and open/acknowledged aging buckets.
    """
    filters, applied_filters = _normalize_incident_query_filters(
        status=status,
        severity=severity,
        path=path,
        start_time=start_time,
        end_time=end_time,
        q=q,
        include_path_filter=True,
    )
    requested_granularity = _validate_analytics_granularity(granularity)
    safe_endpoint_limit = _validate_analytics_endpoint_limit(endpoint_limit)

    if (
        requested_granularity == "hour"
        and filters["start_dt"] is not None
        and filters["end_dt"] is not None
        and (filters["end_dt"] - filters["start_dt"]) > timedelta(days=MAX_HOURLY_ANALYTICS_DAYS)
    ):
        raise ValueError(
            f"Hourly analytics range must not exceed {MAX_HOURLY_ANALYTICS_DAYS} days."
        )

    now_utc = datetime.now(timezone.utc)

    if _tables_initialized:
        try:
            conditions = _build_sql_incident_conditions(filters)
            with _db_lock:
                dialect_name = str(_active_engine.dialect.name)

            with _SessionLocal() as session:
                triaged_expr = func.coalesce(
                    func.sum(
                        case(
                            (
                                (
                                    func.coalesce(
                                        func.length(func.trim(AiopsIncident.rca_summary)),
                                        0,
                                    )
                                    > 0
                                )
                                | (
                                    func.coalesce(
                                        func.length(func.trim(AiopsIncident.response_action)),
                                        0,
                                    )
                                    > 0
                                ),
                                1,
                            ),
                            else_=0,
                        )
                    ),
                    0,
                ).label("triaged_count")

                agg_stmt = select(
                    func.count().label("total_incidents"),
                    triaged_expr,
                    _select_safe_utc_timestamp(
                        func.min(AiopsIncident.timestamp_utc),
                        dialect_name,
                        label="min_ts",
                    ),
                    _select_safe_utc_timestamp(
                        func.max(AiopsIncident.timestamp_utc),
                        dialect_name,
                        label="max_ts",
                    ),
                ).select_from(AiopsIncident)
                if conditions:
                    agg_stmt = agg_stmt.where(*conditions)
                agg_row = session.execute(agg_stmt).one()

                total_incidents = int(agg_row.total_incidents or 0)
                triaged_count = int(agg_row.triaged_count or 0)
                observed_min_dt = _parse_optional_strict_utc_dt(agg_row.min_ts)
                observed_max_dt = _parse_optional_strict_utc_dt(agg_row.max_ts)

                resolved_granularity = _resolve_analytics_granularity(
                    requested_granularity,
                    start_dt=filters["start_dt"],
                    end_dt=filters["end_dt"],
                    observed_min_dt=observed_min_dt,
                    observed_max_dt=observed_max_dt,
                )

                status_counts: dict[str, int] = {st: 0 for st in VALID_STATUSES}
                severity_counts: dict[str, int] = {sev: 0 for sev in VALID_SEVERITIES}

                if total_incidents == 0:
                    return _build_analytics_payload(
                        storage_mode="postgresql",
                        partial_coverage=False,
                        fallback_capacity=None,
                        granularity=resolved_granularity,
                        endpoint_limit=safe_endpoint_limit,
                        applied_filters=applied_filters,
                        total_incidents=0,
                        status_counts=status_counts,
                        severity_counts=severity_counts,
                        triaged_count=0,
                        trends=[],
                        endpoints=[],
                        resolution={
                            "available": True,
                            "resolved_total": 0,
                            "measured_resolved_count": 0,
                            "unmeasured_resolved_count": 0,
                            "avg_resolution_seconds": None,
                            "median_resolution_seconds": None,
                        },
                        aging=_empty_aging_dict(),
                    )

                st_stmt = select(AiopsIncident.status, func.count().label("cnt")).select_from(AiopsIncident)
                if conditions:
                    st_stmt = st_stmt.where(*conditions)
                for st_name, st_cnt in session.execute(st_stmt.group_by(AiopsIncident.status)).all():
                    if st_name in status_counts:
                        status_counts[st_name] = int(st_cnt)

                sev_stmt = select(AiopsIncident.severity, func.count().label("cnt")).select_from(AiopsIncident)
                if conditions:
                    sev_stmt = sev_stmt.where(*conditions)
                for sev_name, sev_cnt in session.execute(sev_stmt.group_by(AiopsIncident.severity)).all():
                    if sev_name in severity_counts:
                        severity_counts[sev_name] = int(sev_cnt)

                # Trends (bounded UTC SQL GROUP BY without join multiplication)
                trend_floor_dt = _compute_trend_floor_dt(
                    resolved_granularity,
                    start_dt=filters["start_dt"],
                    end_dt=filters["end_dt"],
                    observed_max_dt=observed_max_dt,
                )
                trend_conditions = list(conditions)
                trend_window_bounded = False
                if trend_floor_dt is not None and (
                    filters["start_dt"] is None or trend_floor_dt > filters["start_dt"]
                ):
                    trend_conditions.append(AiopsIncident.timestamp_utc >= trend_floor_dt)
                    if observed_min_dt is not None and trend_floor_dt > observed_min_dt:
                        trend_window_bounded = True

                bucket_expr = _build_sql_trend_bucket_expr(dialect_name, resolved_granularity)
                trend_stmt = (
                    select(
                        bucket_expr.label("bucket_utc"),
                        AiopsIncident.severity,
                        AiopsIncident.status,
                        func.count().label("cnt"),
                    )
                    .select_from(AiopsIncident)
                )
                if trend_conditions:
                    trend_stmt = trend_stmt.where(*trend_conditions)
                trend_rows = session.execute(
                    trend_stmt.group_by(bucket_expr, AiopsIncident.severity, AiopsIncident.status)
                    .order_by(bucket_expr.asc())
                ).all()

                trend_map: dict[str, dict[str, Any]] = {}
                for raw_bucket, sev_name, st_name, raw_cnt in trend_rows:
                    bucket_key = _normalize_sql_bucket_utc(raw_bucket, resolved_granularity)
                    if bucket_key is None:
                        continue
                    bucket_entry = trend_map.get(bucket_key)
                    if bucket_entry is None:
                        bucket_entry = _new_empty_trend_bucket(bucket_key)
                        trend_map[bucket_key] = bucket_entry
                    cnt_val = int(raw_cnt or 0)
                    bucket_entry["total"] += cnt_val
                    if sev_name in bucket_entry["severity_counts"]:
                        bucket_entry["severity_counts"][sev_name] += cnt_val
                    if st_name in bucket_entry["status_counts"]:
                        bucket_entry["status_counts"][st_name] += cnt_val

                sorted_bucket_keys = sorted(trend_map.keys())
                trend_truncated = False
                if len(sorted_bucket_keys) > MAX_TREND_BUCKETS:
                    sorted_bucket_keys = sorted_bucket_keys[-MAX_TREND_BUCKETS:]
                    trend_truncated = True
                trends = [trend_map[k] for k in sorted_bucket_keys]

                # Top affected endpoints grouped by AiopsIncident.path
                ep_total_expr = func.count().label("total")
                ep_open_expr = func.coalesce(
                    func.sum(case((AiopsIncident.status == "Open", 1), else_=0)), 0
                ).label("open_count")
                ep_crit_expr = func.coalesce(
                    func.sum(case((AiopsIncident.severity == "Critical", 1), else_=0)), 0
                ).label("critical_count")
                ep_high_expr = func.coalesce(
                    func.sum(case((AiopsIncident.severity == "High", 1), else_=0)), 0
                ).label("high_count")
                ep_med_expr = func.coalesce(
                    func.sum(case((AiopsIncident.severity == "Medium", 1), else_=0)), 0
                ).label("medium_count")
                ep_low_expr = func.coalesce(
                    func.sum(case((AiopsIncident.severity == "Low", 1), else_=0)), 0
                ).label("low_count")

                ep_stmt = select(
                    AiopsIncident.path,
                    ep_total_expr,
                    ep_open_expr,
                    ep_crit_expr,
                    ep_high_expr,
                    ep_med_expr,
                    ep_low_expr,
                ).select_from(AiopsIncident)
                if conditions:
                    ep_stmt = ep_stmt.where(*conditions)
                ep_rows = session.execute(
                    ep_stmt.group_by(AiopsIncident.path)
                    .order_by(ep_total_expr.desc(), ep_open_expr.desc(), AiopsIncident.path.asc())
                    .limit(safe_endpoint_limit)
                ).all()

                endpoints = [
                    {
                        "path": str(ep_path),
                        "total": int(ep_total or 0),
                        "open_count": int(ep_open or 0),
                        "severity_counts": {
                            "Low": int(low_c or 0),
                            "Medium": int(med_c or 0),
                            "High": int(high_c or 0),
                            "Critical": int(crit_c or 0),
                        },
                    }
                    for ep_path, ep_total, ep_open, crit_c, high_c, med_c, low_c in ep_rows
                ]

                # Lifecycle-verified Time-to-Resolution using AiopsIncidentEvent only
                resolved_total = status_counts["Resolved"]
                measured_resolved_count = 0
                avg_resolution_seconds: Optional[float] = None
                median_resolution_seconds: Optional[float] = None
                ttr_sampled = False

                if resolved_total > 0:
                    resolved_evt_subq = (
                        select(
                            AiopsIncidentEvent.incident_id.label("incident_id"),
                            func.min(AiopsIncidentEvent.event_timestamp).label("resolved_at"),
                        )
                        .where(
                            AiopsIncidentEvent.event_type == "status_changed",
                            AiopsIncidentEvent.new_status == "Resolved",
                        )
                        .group_by(AiopsIncidentEvent.incident_id)
                        .subquery()
                    )
                    ttr_stmt = (
                        select(
                            _select_safe_utc_timestamp(
                                AiopsIncident.timestamp_utc,
                                dialect_name,
                                label="created_ts",
                            ),
                            _select_safe_utc_timestamp(
                                resolved_evt_subq.c.resolved_at,
                                dialect_name,
                                label="resolved_ts",
                            ),
                        )
                        .select_from(AiopsIncident)
                        .join(
                            resolved_evt_subq,
                            AiopsIncident.incident_id == resolved_evt_subq.c.incident_id,
                        )
                        .where(AiopsIncident.status == "Resolved", *conditions)
                        .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
                        .limit(MAX_TTR_MEASUREMENT_SAMPLES + 1)
                    )
                    ttr_rows = session.execute(ttr_stmt).all()
                    if len(ttr_rows) > MAX_TTR_MEASUREMENT_SAMPLES:
                        ttr_sampled = True
                        ttr_rows = ttr_rows[:MAX_TTR_MEASUREMENT_SAMPLES]

                    durations: list[float] = []
                    for created_ts, resolved_ts in ttr_rows:
                        created_dt = _parse_optional_strict_utc_dt(created_ts)
                        resolved_dt = _parse_optional_strict_utc_dt(resolved_ts)
                        if created_dt is None or resolved_dt is None:
                            continue
                        delta_sec = (resolved_dt - created_dt).total_seconds()
                        if delta_sec >= 0.0:
                            durations.append(delta_sec)

                    measured_resolved_count = len(durations)
                    if durations:
                        avg_resolution_seconds = round(sum(durations) / len(durations), 2)
                        median_resolution_seconds = round(statistics.median(durations), 2)

                unmeasured_resolved_count = max(0, resolved_total - measured_resolved_count)

                # Open & Acknowledged incident aging
                cut_1h = now_utc - timedelta(hours=1)
                cut_24h = now_utc - timedelta(hours=24)
                cut_7d = now_utc - timedelta(days=7)

                aging_stmt = (
                    select(
                        func.count().label("unresolved_total"),
                        _select_safe_utc_timestamp(
                            func.min(AiopsIncident.timestamp_utc),
                            dialect_name,
                            label="oldest_ts",
                        ),
                        func.coalesce(
                            func.sum(case((AiopsIncident.timestamp_utc > cut_1h, 1), else_=0)),
                            0,
                        ).label("under_1h"),
                        func.coalesce(
                            func.sum(
                                case(
                                    (
                                        (AiopsIncident.timestamp_utc <= cut_1h)
                                        & (AiopsIncident.timestamp_utc > cut_24h),
                                        1,
                                    ),
                                    else_=0,
                                )
                            ),
                            0,
                        ).label("h1_to_24h"),
                        func.coalesce(
                            func.sum(
                                case(
                                    (
                                        (AiopsIncident.timestamp_utc <= cut_24h)
                                        & (AiopsIncident.timestamp_utc > cut_7d),
                                        1,
                                    ),
                                    else_=0,
                                )
                            ),
                            0,
                        ).label("d1_to_7d"),
                        func.coalesce(
                            func.sum(case((AiopsIncident.timestamp_utc <= cut_7d, 1), else_=0)),
                            0,
                        ).label("over_7d"),
                    )
                    .select_from(AiopsIncident)
                    .where(AiopsIncident.status.in_(("Open", "Acknowledged")), *conditions)
                )
                aging_row = session.execute(aging_stmt).one()
                unresolved_total = int(aging_row.unresolved_total or 0)
                oldest_open_age_seconds: Optional[float] = None
                if unresolved_total > 0:
                    oldest_dt = (
                        _parse_optional_strict_utc_dt(aging_row.oldest_ts)
                        if aging_row.oldest_ts is not None
                        else None
                    )
                    if oldest_dt is None and dialect_name == "sqlite":
                        oldest_dt = _find_oldest_valid_unresolved_dt_sqlite(
                            session,
                            conditions=conditions,
                            dialect_name=dialect_name,
                        )
                    if oldest_dt is not None:
                        oldest_open_age_seconds = round(
                            max(0.0, (now_utc - oldest_dt).total_seconds()), 2
                        )

                aging_dict = {
                    "unresolved_total": unresolved_total,
                    "oldest_open_age_seconds": oldest_open_age_seconds,
                    "under_1h": int(aging_row.under_1h or 0),
                    "h1_to_24h": int(aging_row.h1_to_24h or 0),
                    "d1_to_7d": int(aging_row.d1_to_7d or 0),
                    "over_7d": int(aging_row.over_7d or 0),
                }

                return _build_analytics_payload(
                    storage_mode="postgresql",
                    partial_coverage=bool(trend_truncated or trend_window_bounded or ttr_sampled),
                    fallback_capacity=None,
                    granularity=resolved_granularity,
                    endpoint_limit=safe_endpoint_limit,
                    applied_filters=applied_filters,
                    total_incidents=total_incidents,
                    status_counts=status_counts,
                    severity_counts=severity_counts,
                    triaged_count=triaged_count,
                    trends=trends,
                    endpoints=endpoints,
                    resolution={
                        "available": True,
                        "resolved_total": resolved_total,
                        "measured_resolved_count": measured_resolved_count,
                        "unmeasured_resolved_count": unmeasured_resolved_count,
                        "avg_resolution_seconds": avg_resolution_seconds,
                        "median_resolution_seconds": median_resolution_seconds,
                    },
                    aging=aging_dict,
                )
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to aggregate incident analytics in database; using in-memory fallback",
                extra={
                    "event": "incident_analytics_db_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )

    with _fallback_lock:
        snapshot = list(_fallback_history)

    matched = [r for r in snapshot if _matches_fallback_incident(r, filters)]
    status_counts = {st: 0 for st in VALID_STATUSES}
    severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
    triaged_count = 0

    matched_dts: list[tuple[dict[str, Any], datetime]] = []
    for rec in matched:
        rec_dt = _parse_fallback_incident_dt(rec.get("timestamp_utc"))
        matched_dts.append((rec, rec_dt))

        st_val = rec.get("status")
        if st_val in status_counts:
            status_counts[st_val] += 1
        sev_val = rec.get("severity")
        if sev_val in severity_counts:
            severity_counts[sev_val] += 1
        has_rca = isinstance(rec.get("rca_summary"), str) and bool(rec["rca_summary"].strip())
        has_act = isinstance(rec.get("response_action"), str) and bool(rec["response_action"].strip())
        if has_rca or has_act:
            triaged_count += 1

    observed_min_dt = min((dt for _, dt in matched_dts), default=None)
    observed_max_dt = max((dt for _, dt in matched_dts), default=None)
    resolved_granularity = _resolve_analytics_granularity(
        requested_granularity,
        start_dt=filters["start_dt"],
        end_dt=filters["end_dt"],
        observed_min_dt=observed_min_dt,
        observed_max_dt=observed_max_dt,
    )

    fb_trend_map: dict[str, dict[str, Any]] = {}
    fb_endpoint_map: dict[str, dict[str, Any]] = {}
    aging_dict = _empty_aging_dict()
    oldest_unresolved_dt: Optional[datetime] = None

    for rec, rec_dt in matched_dts:
        bucket_key = _truncate_bucket_utc(rec_dt, resolved_granularity)
        b_entry = fb_trend_map.get(bucket_key)
        if b_entry is None:
            b_entry = _new_empty_trend_bucket(bucket_key)
            fb_trend_map[bucket_key] = b_entry
        b_entry["total"] += 1
        sev_val = rec.get("severity")
        st_val = rec.get("status")
        if sev_val in b_entry["severity_counts"]:
            b_entry["severity_counts"][sev_val] += 1
        if st_val in b_entry["status_counts"]:
            b_entry["status_counts"][st_val] += 1

        ep_path = str(rec.get("path") or "/")
        ep_entry = fb_endpoint_map.get(ep_path)
        if ep_entry is None:
            ep_entry = {
                "path": ep_path,
                "total": 0,
                "open_count": 0,
                "severity_counts": {sev: 0 for sev in VALID_SEVERITIES},
            }
            fb_endpoint_map[ep_path] = ep_entry
        ep_entry["total"] += 1
        if st_val == "Open":
            ep_entry["open_count"] += 1
        if sev_val in ep_entry["severity_counts"]:
            ep_entry["severity_counts"][sev_val] += 1

        if st_val in ("Open", "Acknowledged"):
            aging_dict["unresolved_total"] += 1
            if oldest_unresolved_dt is None or rec_dt < oldest_unresolved_dt:
                oldest_unresolved_dt = rec_dt
            age_sec = max(0.0, (now_utc - rec_dt).total_seconds())
            if age_sec < 3600.0:
                aging_dict["under_1h"] += 1
            elif age_sec < 86400.0:
                aging_dict["h1_to_24h"] += 1
            elif age_sec < 604800.0:
                aging_dict["d1_to_7d"] += 1
            else:
                aging_dict["over_7d"] += 1

    if oldest_unresolved_dt is not None:
        aging_dict["oldest_open_age_seconds"] = round(
            max(0.0, (now_utc - oldest_unresolved_dt).total_seconds()), 2
        )

    sorted_fb_buckets = sorted(fb_trend_map.keys())
    if len(sorted_fb_buckets) > MAX_TREND_BUCKETS:
        sorted_fb_buckets = sorted_fb_buckets[-MAX_TREND_BUCKETS:]
    fb_trends = [fb_trend_map[k] for k in sorted_fb_buckets]

    fb_endpoints = sorted(
        fb_endpoint_map.values(),
        key=lambda item: (-item["total"], -item["open_count"], item["path"]),
    )[:safe_endpoint_limit]

    resolved_total_fb = status_counts["Resolved"]
    return _build_analytics_payload(
        storage_mode="memory_fallback",
        partial_coverage=True,
        fallback_capacity=MAX_INCIDENTS,
        granularity=resolved_granularity,
        endpoint_limit=safe_endpoint_limit,
        applied_filters=applied_filters,
        total_incidents=len(matched),
        status_counts=status_counts,
        severity_counts=severity_counts,
        triaged_count=triaged_count,
        trends=fb_trends,
        endpoints=fb_endpoints,
        resolution={
            "available": False,
            "resolved_total": resolved_total_fb,
            "measured_resolved_count": 0,
            "unmeasured_resolved_count": resolved_total_fb,
            "avg_resolution_seconds": None,
            "median_resolution_seconds": None,
        },
        aging=aging_dict,
    )


def _validate_pattern_parameters(
    *,
    window_days: int,
    pattern_limit: int,
    min_occurrences: int,
) -> tuple[int, int, int]:
    """Validate bounded window and clustering controls for `get_incident_patterns`."""
    if isinstance(window_days, bool) or not isinstance(window_days, int):
        raise ValueError("window_days must be an integer.")
    if not (1 <= window_days <= MAX_PATTERN_WINDOW_DAYS):
        raise ValueError(
            f"window_days must be between 1 and {MAX_PATTERN_WINDOW_DAYS}."
        )

    if isinstance(pattern_limit, bool) or not isinstance(pattern_limit, int):
        raise ValueError("pattern_limit must be an integer.")
    if not (1 <= pattern_limit <= MAX_PATTERN_LIMIT):
        raise ValueError(
            f"pattern_limit must be between 1 and {MAX_PATTERN_LIMIT}."
        )

    if isinstance(min_occurrences, bool) or not isinstance(min_occurrences, int):
        raise ValueError("min_occurrences must be an integer.")
    if not (1 <= min_occurrences <= MAX_MIN_PATTERN_OCCURRENCES):
        raise ValueError(
            f"min_occurrences must be between 1 and {MAX_MIN_PATTERN_OCCURRENCES}."
        )

    return window_days, pattern_limit, min_occurrences


def _resolve_pattern_windows(
    *,
    window_days: int,
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
    now_utc: datetime,
) -> dict[str, Any]:
    """
    Resolve non-overlapping UTC `[current_start, current_end]` and preceding
    `[previous_start, previous_end)` analysis windows capped at `MAX_PATTERN_WINDOW_DAYS`
    and bounded at or before `now_utc`.
    """
    ref_now = _normalize_utc_dt(now_utc)
    max_span = timedelta(days=MAX_PATTERN_WINDOW_DAYS)

    if start_dt is not None and end_dt is not None:
        if start_dt > ref_now:
            raise ValueError("start_time cannot be in the future.")
        if (end_dt - start_dt) > max_span:
            raise ValueError(
                f"Pattern analysis range must not exceed {MAX_PATTERN_WINDOW_DAYS} days."
            )
        cur_start = start_dt
        cur_end = min(end_dt, ref_now)
        span = cur_end - cur_start
        prev_end = cur_start
        prev_start = cur_start - span
    elif start_dt is not None:
        if start_dt > ref_now:
            raise ValueError("start_time cannot be in the future.")
        if (ref_now - start_dt) > max_span:
            raise ValueError(
                f"Pattern analysis range must not exceed {MAX_PATTERN_WINDOW_DAYS} days."
            )
        cur_start = start_dt
        cur_end = ref_now
        span = cur_end - cur_start
        prev_end = cur_start
        prev_start = cur_start - span
    elif end_dt is not None:
        requested_span = timedelta(days=window_days)
        requested_start = end_dt - requested_span
        if requested_start > ref_now:
            raise ValueError("Requested pattern analysis window is in the future.")
        cur_start = requested_start
        cur_end = min(end_dt, ref_now)
        span = cur_end - cur_start
        prev_end = cur_start
        prev_start = cur_start - span
    else:
        requested_span = timedelta(days=window_days)
        cur_end = ref_now
        cur_start = ref_now - requested_span
        prev_end = cur_start
        prev_start = cur_start - requested_span

    return {
        "window_days": window_days,
        "cur_start": cur_start,
        "cur_end": cur_end,
        "prev_start": prev_start,
        "prev_end": prev_end,
        "ref_now": ref_now,
    }


def _classify_incident_status_group(status_code: Any) -> str:
    """Map an incident status code into a deterministic status-group bucket."""
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return "unknown"
    if status_code == 0:
        return "connection_error"
    if 500 <= status_code <= 599:
        return "5xx"
    if 400 <= status_code <= 499:
        return "4xx"
    if 300 <= status_code <= 399:
        return "3xx"
    if 200 <= status_code <= 299:
        return "2xx"
    if 100 <= status_code <= 199:
        return "1xx"
    return "unknown"


def _extract_incident_features(top_contributing_features: Any) -> tuple[str, list[str]]:
    """
    Extract `(primary_feature, top3_features)` deterministically from persisted
    `top_contributing_features` payloads.
    """
    if not isinstance(top_contributing_features, list):
        return "unknown", []

    ranked_items: list[tuple[int, int, str]] = []
    for idx, entry in enumerate(top_contributing_features):
        if not isinstance(entry, dict):
            continue
        raw_feat = entry.get("feature")
        if not isinstance(raw_feat, str):
            continue
        clean_feat = sanitize_log_text(raw_feat.strip())
        if not clean_feat:
            continue
        raw_rank = entry.get("rank")
        rank_val = (
            int(raw_rank)
            if (not isinstance(raw_rank, bool) and isinstance(raw_rank, int))
            else (idx + 1)
        )
        ranked_items.append((rank_val, idx, clean_feat))

    ranked_items.sort(key=lambda item: (item[0], item[1]))
    seen: set[str] = set()
    ordered_features: list[str] = []
    for _, _, feat_name in ranked_items:
        if feat_name not in seen:
            seen.add(feat_name)
            ordered_features.append(feat_name)
        if len(ordered_features) >= 3:
            break

    primary_feature = ordered_features[0] if ordered_features else "unknown"
    return primary_feature, ordered_features


def _build_pattern_signature(
    path: Any,
    status_code: Any,
    top_contributing_features: Any,
) -> tuple[tuple[str, str, str], str, list[str], Optional[int]]:
    """
    Build deterministic `(path, status_group, primary_feature)` signature and
    corresponding stable `pattern_id`.
    """
    clean_path = (
        sanitize_log_text(path.strip())
        if isinstance(path, str) and path.strip()
        else "unknown"
    )
    status_group = _classify_incident_status_group(status_code)
    primary_feature, top3_features = _extract_incident_features(
        top_contributing_features
    )
    sig_key = (clean_path, status_group, primary_feature)
    digest_input = f"{clean_path}\n{status_group}\n{primary_feature}".encode("utf-8")
    pattern_id = f"PAT-{hashlib.sha256(digest_input).hexdigest()[:12].upper()}"
    valid_sc = (
        int(status_code)
        if (not isinstance(status_code, bool) and isinstance(status_code, int) and status_code >= 0)
        else None
    )
    return sig_key, pattern_id, top3_features, valid_sc


def _compute_valid_anomaly_ratio(
    reconstruction_error: Any,
    threshold: Any,
) -> Optional[float]:
    """Compute finite `reconstruction_error / threshold` using priority validation rules."""
    err_valid = (
        not isinstance(reconstruction_error, bool)
        and isinstance(reconstruction_error, (int, float))
        and math.isfinite(float(reconstruction_error))
        and float(reconstruction_error) >= 0.0
    )
    thresh_valid = (
        not isinstance(threshold, bool)
        and isinstance(threshold, (int, float))
        and math.isfinite(float(threshold))
        and float(threshold) > 0.0
    )
    if not (err_valid and thresh_valid):
        return None
    return float(reconstruction_error) / float(threshold)


def _sanitize_supporting_incident_evidence(rec: dict[str, Any]) -> dict[str, Any]:
    """Return strictly allow-listed sanitized supporting incident evidence."""
    return {
        "incident_id": str(rec["incident_id"]),
        "timestamp_utc": rec["timestamp_dt"].isoformat(),
        "severity": str(rec["severity"]),
        "status": str(rec["status"]),
    }


def _load_pattern_services_sql(
    session: Any,
    incident_ids: Sequence[str],
) -> dict[str, list[tuple[str, str]]]:
    """
    Bulk-load deduplicated `(service, attribution_kind)` mappings across chunked
    `<= MAX_PATTERN_SERVICE_CHUNK_SIZE` SQL queries.

    Deterministic attribution (`AiopsIncidentRequest`, `exact_request_id` log links,
    `AiopsAnomalyOperation`) takes precedence over heuristic log links for the same
    `(incident_id, service)` pair so no pair is ever counted twice.
    """
    unique_ids = sorted(
        {
            iid.strip()
            for iid in incident_ids
            if isinstance(iid, str) and iid.strip()
        }
    )
    if not unique_ids:
        return {}

    kind_by_pair: dict[tuple[str, str], str] = {}

    def _record_pair(raw_iid: Any, raw_service: Any, kind: str) -> None:
        if not isinstance(raw_iid, str) or not isinstance(raw_service, str):
            return
        iid_clean = raw_iid.strip()
        svc_clean = sanitize_log_text(raw_service.strip())
        if not iid_clean or not svc_clean:
            return
        pair = (iid_clean, svc_clean)
        existing = kind_by_pair.get(pair)
        if existing is None:
            kind_by_pair[pair] = kind
        elif kind == "deterministic" and existing != "deterministic":
            kind_by_pair[pair] = "deterministic"

    for start_idx in range(0, len(unique_ids), MAX_PATTERN_SERVICE_CHUNK_SIZE):
        chunk = unique_ids[start_idx : start_idx + MAX_PATTERN_SERVICE_CHUNK_SIZE]

        link_rows = session.execute(
            select(
                AiopsIncidentLogLink.incident_id,
                AiopsLog.service,
                AiopsIncidentLogLink.correlation_type,
            )
            .join(AiopsLog, AiopsIncidentLogLink.log_id == AiopsLog.log_id)
            .where(AiopsIncidentLogLink.incident_id.in_(chunk))
            .distinct()
        ).all()
        for iid_val, svc_val, corr_type_val in link_rows:
            is_heuristic, _ = CORRELATION_METADATA.get(
                str(corr_type_val or "").strip(), (True, "")
            )
            kind = "heuristic" if is_heuristic else "deterministic"
            _record_pair(iid_val, svc_val, kind)

        req_rows = session.execute(
            select(AiopsIncidentRequest.incident_id, AiopsLog.service)
            .join(AiopsLog, AiopsIncidentRequest.request_id == AiopsLog.request_id)
            .where(AiopsIncidentRequest.incident_id.in_(chunk))
            .distinct()
        ).all()
        for iid_val, svc_val in req_rows:
            _record_pair(iid_val, svc_val, "deterministic")

        op_rows = session.execute(
            select(AiopsAnomalyOperation.incident_id, AiopsAnomalyOperation.service)
            .where(
                AiopsAnomalyOperation.incident_id.isnot(None),
                AiopsAnomalyOperation.incident_id.in_(chunk),
            )
            .distinct()
        ).all()
        for iid_val, svc_val in op_rows:
            _record_pair(iid_val, svc_val, "deterministic")

    grouped: dict[str, list[tuple[str, str]]] = {}
    for (iid_clean, svc_clean), kind in sorted(
        kind_by_pair.items(),
        key=lambda item: (item[0][0], item[0][1]),
    ):
        grouped.setdefault(iid_clean, []).append((svc_clean, kind))
    return grouped


def _build_period_comparison(
    current_count: int,
    previous_count: int,
    *,
    storage_mode: str,
    current_partial: bool = False,
    baseline_partial: bool = False,
) -> dict[str, Any]:
    """
    Build historical period comparison with insufficient-baseline protection so
    zero-baseline or volatile `memory_fallback` periods never emit misleading 100% spikes.
    """
    if storage_mode == "memory_fallback":
        return {
            "current_count": int(current_count),
            "previous_count": int(previous_count),
            "delta_count": int(current_count) - int(previous_count),
            "delta_pct": None,
            "direction": "insufficient_history",
            "comparison_available": False,
            "insufficient_history": True,
            "low_baseline_volume": True,
            "explanation": (
                "Historical period comparison is unreliable in memory_fallback mode "
                f"(volatile {MAX_INCIDENTS}-incident retention limit)."
            ),
        }

    if previous_count <= 0:
        return {
            "current_count": int(current_count),
            "previous_count": 0,
            "delta_count": int(current_count),
            "delta_pct": None,
            "direction": "new_or_unmeasured" if current_count > 0 else "flat",
            "comparison_available": False,
            "insufficient_history": True,
            "low_baseline_volume": True,
            "explanation": (
                "Preceding historical window recorded 0 matching incidents; "
                "relative percentage change is omitted to prevent misleading spike alerts."
            ),
        }

    delta_count = int(current_count) - int(previous_count)
    delta_pct = round((delta_count / float(previous_count)) * 100.0, 1)
    low_baseline_volume = int(previous_count) < MIN_BASELINE_COMPARISON_VOLUME
    insufficient_history = bool(current_partial or baseline_partial)
    comparison_available = not insufficient_history

    if delta_count > 0:
        direction = "increasing"
    elif delta_count < 0:
        direction = "decreasing"
    else:
        direction = "flat"

    notes: list[str] = []
    if insufficient_history:
        notes.append(
            "Comparison is marked partial because candidate or baseline scan caps were reached."
        )
    if low_baseline_volume:
        notes.append(
            f"Low baseline volume ({previous_count} incident(s) in preceding window); interpret percentage delta cautiously."
        )
    if not notes:
        notes.append(
            f"Compared {current_count} current-window incident(s) against {previous_count} in the preceding window."
        )

    return {
        "current_count": int(current_count),
        "previous_count": int(previous_count),
        "delta_count": delta_count,
        "delta_pct": delta_pct,
        "direction": direction,
        "comparison_available": comparison_available,
        "insufficient_history": insufficient_history,
        "low_baseline_volume": low_baseline_volume,
        "explanation": " ".join(notes),
    }


def _extract_valid_pattern_record(
    *,
    incident_id: Any,
    timestamp_value: Any,
    severity: Any,
    status: Any,
    path: Any,
    status_code: Any,
    reconstruction_error: Any,
    threshold: Any,
    top_contributing_features: Any,
    ref_now: datetime,
    cur_start: Optional[datetime] = None,
    cur_end: Optional[datetime] = None,
) -> Optional[dict[str, Any]]:
    """
    Validate and normalize a single incident projection for pattern aggregation.
    Excludes records with missing, invalid, or future timestamps (`> ref_now`).
    """
    if not isinstance(incident_id, str) or not incident_id.strip():
        return None
    ts_dt = _parse_optional_strict_utc_dt(timestamp_value)
    if ts_dt is None or ts_dt > ref_now:
        return None
    if cur_start is not None and ts_dt < cur_start:
        return None
    if cur_end is not None and ts_dt > cur_end:
        return None

    clean_sev = severity.strip() if isinstance(severity, str) else ""
    if clean_sev not in VALID_SEVERITIES:
        clean_sev = DEFAULT_SEVERITY

    clean_status = status.strip() if isinstance(status, str) else ""
    if clean_status not in VALID_STATUSES:
        clean_status = "Open"

    sig_key, pattern_id, top3_features, valid_sc = _build_pattern_signature(
        path,
        status_code,
        top_contributing_features,
    )
    error_ratio = _compute_valid_anomaly_ratio(reconstruction_error, threshold)

    return {
        "incident_id": incident_id.strip(),
        "timestamp_dt": ts_dt,
        "timestamp_epoch": ts_dt.timestamp(),
        "severity": clean_sev,
        "status": clean_status,
        "path": sig_key[0],
        "status_group": sig_key[1],
        "primary_feature": sig_key[2],
        "signature": sig_key,
        "pattern_id": pattern_id,
        "top3_features": top3_features,
        "status_code": valid_sc,
        "error_ratio": error_ratio,
    }


def _aggregate_incident_patterns(
    *,
    current_records: list[dict[str, Any]],
    service_map: dict[str, list[tuple[str, str]]],
    service_attribution_available: bool,
    storage_mode: str,
    total_matching_current: int,
    previous_total_count: int,
    previous_signature_counts_fn: Any,
    window_info: dict[str, Any],
    applied_filters: dict[str, Any],
    pattern_limit: int,
    min_occurrences: int,
) -> dict[str, Any]:
    """
    Shared deterministic aggregation for SQL and `memory_fallback` pattern analysis.
    """
    sampled_count = len(current_records)
    current_partial = (
        storage_mode == "memory_fallback"
        or total_matching_current > sampled_count
    )

    sig_buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    service_buckets: dict[str, dict[str, Any]] = {}
    feature_buckets: dict[str, dict[str, Any]] = {}

    unattributed_service_incidents = 0
    deterministic_attributed_incidents = 0
    heuristic_only_attributed_incidents = 0

    for rec in current_records:
        sig_key = rec["signature"]
        ts_dt = rec["timestamp_dt"]
        sev = rec["severity"]
        st = rec["status"]
        ratio = rec["error_ratio"]
        iid = rec["incident_id"]
        svc_entries = service_map.get(iid, []) if service_attribution_available else []

        bucket = sig_buckets.get(sig_key)
        if bucket is None:
            bucket = {
                "pattern_id": rec["pattern_id"],
                "signature": {
                    "path": sig_key[0],
                    "status_group": sig_key[1],
                    "primary_feature": sig_key[2],
                },
                "sig_key": sig_key,
                "occurrence_count": 0,
                "first_seen_dt": ts_dt,
                "last_seen_dt": ts_dt,
                "status_counts": {name: 0 for name in VALID_STATUSES},
                "severity_counts": {name: 0 for name in VALID_SEVERITIES},
                "status_codes": set(),
                "error_ratios": [],
                "records": [],
                "service_counts": {},
                "unattributed_count": 0,
            }
            sig_buckets[sig_key] = bucket

        bucket["occurrence_count"] += 1
        if ts_dt < bucket["first_seen_dt"]:
            bucket["first_seen_dt"] = ts_dt
        if ts_dt > bucket["last_seen_dt"]:
            bucket["last_seen_dt"] = ts_dt
        bucket["status_counts"][st] += 1
        bucket["severity_counts"][sev] += 1
        if rec["status_code"] is not None:
            bucket["status_codes"].add(rec["status_code"])
        if ratio is not None:
            bucket["error_ratios"].append(ratio)
        bucket["records"].append(rec)

        # Track feature drivers across top 3 contributing features without double-counting
        top3 = rec["top3_features"]
        if top3:
            for feat_pos, feat_name in enumerate(top3):
                f_entry = feature_buckets.get(feat_name)
                if f_entry is None:
                    f_entry = {
                        "feature": feat_name,
                        "primary_count": 0,
                        "top3_count": 0,
                        "open_count": 0,
                        "critical_high_count": 0,
                    }
                    feature_buckets[feat_name] = f_entry
                f_entry["top3_count"] += 1
                if feat_pos == 0:
                    f_entry["primary_count"] += 1
                if st == "Open":
                    f_entry["open_count"] += 1
                if sev in ("Critical", "High"):
                    f_entry["critical_high_count"] += 1

        # Service attribution breakdown without double-counting (incident_id, service)
        if not svc_entries:
            unattributed_service_incidents += 1
            bucket["unattributed_count"] += 1
        else:
            has_det = any(kind == "deterministic" for _, kind in svc_entries)
            if has_det:
                deterministic_attributed_incidents += 1
            else:
                heuristic_only_attributed_incidents += 1

            for svc_name, kind in svc_entries:
                pat_svc = bucket["service_counts"].get(svc_name)
                if pat_svc is None:
                    pat_svc = {
                        "service": svc_name,
                        "incident_count": 0,
                        "deterministic_count": 0,
                        "heuristic_count": 0,
                    }
                    bucket["service_counts"][svc_name] = pat_svc
                pat_svc["incident_count"] += 1
                if kind == "deterministic":
                    pat_svc["deterministic_count"] += 1
                else:
                    pat_svc["heuristic_count"] += 1

                s_entry = service_buckets.get(svc_name)
                if s_entry is None:
                    s_entry = {
                        "service": svc_name,
                        "incident_count": 0,
                        "deterministic_count": 0,
                        "heuristic_count": 0,
                        "status_counts": {name: 0 for name in VALID_STATUSES},
                        "severity_counts": {name: 0 for name in VALID_SEVERITIES},
                        "paths": set(),
                        "first_seen_dt": ts_dt,
                        "last_seen_dt": ts_dt,
                        "records": [],
                    }
                    service_buckets[svc_name] = s_entry

                s_entry["incident_count"] += 1
                if kind == "deterministic":
                    s_entry["deterministic_count"] += 1
                else:
                    s_entry["heuristic_count"] += 1
                s_entry["status_counts"][st] += 1
                s_entry["severity_counts"][sev] += 1
                s_entry["paths"].add(sig_key[0])
                if ts_dt < s_entry["first_seen_dt"]:
                    s_entry["first_seen_dt"] = ts_dt
                if ts_dt > s_entry["last_seen_dt"]:
                    s_entry["last_seen_dt"] = ts_dt
                s_entry["records"].append(rec)

    recurring_buckets = [
        b for b in sig_buckets.values() if b["occurrence_count"] >= min_occurrences
    ]
    recurring_buckets.sort(
        key=lambda b: (
            -b["occurrence_count"],
            -b["status_counts"]["Open"],
            -b["last_seen_dt"].timestamp(),
            b["pattern_id"],
        )
    )
    total_recurring_patterns = len(recurring_buckets)
    selected_buckets = recurring_buckets[:pattern_limit]

    selected_signatures = [b["sig_key"] for b in selected_buckets]
    prev_sig_counts, baseline_partial = previous_signature_counts_fn(
        selected_signatures
    )

    patterns_out: list[dict[str, Any]] = []
    for b in selected_buckets:
        occ = b["occurrence_count"]
        first_dt = b["first_seen_dt"]
        last_dt = b["last_seen_dt"]
        span_seconds = max(0.0, (last_dt - first_dt).total_seconds())
        avg_recurrence_seconds = (
            round(span_seconds / float(occ - 1), 2) if occ >= 2 else None
        )
        ratios = b["error_ratios"]
        avg_error_ratio = round(sum(ratios) / len(ratios), 4) if ratios else None

        sorted_records = sorted(
            b["records"],
            key=lambda r: (-r["timestamp_epoch"], r["incident_id"]),
        )[:MAX_SUPPORTING_INCIDENTS_PER_PATTERN]
        supporting = [_sanitize_supporting_incident_evidence(r) for r in sorted_records]

        prev_sig_count = int(prev_sig_counts.get(b["sig_key"], 0))
        pat_comparison = _build_period_comparison(
            occ,
            prev_sig_count,
            storage_mode=storage_mode,
            current_partial=current_partial,
            baseline_partial=baseline_partial,
        )

        svc_breakdown = sorted(
            b["service_counts"].values(),
            key=lambda item: (-item["incident_count"], item["service"]),
        )
        patterns_out.append(
            {
                "pattern_id": b["pattern_id"],
                "signature": b["signature"],
                "occurrence_count": occ,
                "first_seen_utc": first_dt.isoformat(),
                "last_seen_utc": last_dt.isoformat(),
                "span_seconds": round(span_seconds, 2),
                "avg_recurrence_seconds": avg_recurrence_seconds,
                "open_count": b["status_counts"]["Open"],
                "acknowledged_count": b["status_counts"]["Acknowledged"],
                "resolved_count": b["status_counts"]["Resolved"],
                "status_counts": b["status_counts"],
                "severity_counts": b["severity_counts"],
                "status_codes": sorted(b["status_codes"]),
                "avg_error_ratio": avg_error_ratio,
                "period_comparison": pat_comparison,
                "service_attribution": {
                    "attributed_services": svc_breakdown,
                    "unattributed_incidents": b["unattributed_count"],
                },
                "supporting_incidents": supporting,
            }
        )

    service_patterns_out: list[dict[str, Any]] = []
    if service_attribution_available:
        sorted_services = sorted(
            service_buckets.values(),
            key=lambda s: (
                -s["incident_count"],
                -s["status_counts"]["Open"],
                s["service"],
            ),
        )[:pattern_limit]
        for s_entry in sorted_services:
            sorted_svc_recs = sorted(
                s_entry["records"],
                key=lambda r: (-r["timestamp_epoch"], r["incident_id"]),
            )[:MAX_SUPPORTING_INCIDENTS_PER_PATTERN]
            service_patterns_out.append(
                {
                    "service": s_entry["service"],
                    "incident_count": s_entry["incident_count"],
                    "deterministic_count": s_entry["deterministic_count"],
                    "heuristic_count": s_entry["heuristic_count"],
                    "open_count": s_entry["status_counts"]["Open"],
                    "acknowledged_count": s_entry["status_counts"]["Acknowledged"],
                    "resolved_count": s_entry["status_counts"]["Resolved"],
                    "severity_counts": s_entry["severity_counts"],
                    "affected_paths": sorted(s_entry["paths"]),
                    "first_seen_utc": s_entry["first_seen_dt"].isoformat(),
                    "last_seen_utc": s_entry["last_seen_dt"].isoformat(),
                    "supporting_incidents": [
                        _sanitize_supporting_incident_evidence(r)
                        for r in sorted_svc_recs
                    ],
                }
            )

    sorted_features = sorted(
        feature_buckets.values(),
        key=lambda f: (-f["primary_count"], -f["top3_count"], f["feature"]),
    )[:pattern_limit]
    feature_drivers_out = [
        {
            "feature": f_entry["feature"],
            "primary_count": f_entry["primary_count"],
            "top3_count": f_entry["top3_count"],
            "primary_share_pct": (
                round((f_entry["primary_count"] / float(sampled_count)) * 100.0, 1)
                if sampled_count > 0
                else 0.0
            ),
            "top3_share_pct": (
                round((f_entry["top3_count"] / float(sampled_count)) * 100.0, 1)
                if sampled_count > 0
                else 0.0
            ),
            "open_count": f_entry["open_count"],
            "critical_high_count": f_entry["critical_high_count"],
        }
        for f_entry in sorted_features
    ]

    global_comparison = _build_period_comparison(
        total_matching_current,
        previous_total_count,
        storage_mode=storage_mode,
        current_partial=current_partial,
        baseline_partial=False,
    )

    return {
        "service": "ecommerce-aiops",
        "storage_mode": storage_mode,
        "partial_coverage": bool(current_partial or baseline_partial),
        "fallback_capacity": MAX_INCIDENTS if storage_mode == "memory_fallback" else None,
        "service_attribution_available": service_attribution_available,
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
        "window": {
            "window_days": window_info["window_days"],
            "current_start_utc": window_info["cur_start"].isoformat(),
            "current_end_utc": window_info["cur_end"].isoformat(),
            "previous_start_utc": window_info["prev_start"].isoformat(),
            "previous_end_utc": window_info["prev_end"].isoformat(),
        },
        "filters": applied_filters,
        "parameters": {
            "pattern_limit": pattern_limit,
            "min_occurrences": min_occurrences,
            "sample_limit": MAX_PATTERN_SAMPLE_INCIDENTS,
            "service_chunk_size": MAX_PATTERN_SERVICE_CHUNK_SIZE,
            "baseline_scan_limit": MAX_PATTERN_BASELINE_SCAN,
        },
        "summary": {
            "total_matching_incidents": int(total_matching_current),
            "sampled_incidents": sampled_count,
            "total_signatures": len(sig_buckets),
            "total_recurring_patterns": total_recurring_patterns,
            "returned_patterns": len(patterns_out),
            "unattributed_service_incidents": unattributed_service_incidents,
            "deterministic_attributed_incidents": deterministic_attributed_incidents,
            "heuristic_only_attributed_incidents": heuristic_only_attributed_incidents,
        },
        "period_comparison": global_comparison,
        "patterns": patterns_out,
        "service_patterns": service_patterns_out,
        "feature_drivers": feature_drivers_out,
    }


def get_incident_patterns(
    *,
    window_days: int = DEFAULT_PATTERN_WINDOW_DAYS,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    path: Optional[str] = None,
    q: Optional[str] = None,
    pattern_limit: int = DEFAULT_PATTERN_LIMIT,
    min_occurrences: int = DEFAULT_MIN_PATTERN_OCCURRENCES,
    now_utc: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Strictly read-only historical incident pattern analysis engine supporting SQL
    and `memory_fallback` parity.

    Clusters bounded incident samples by deterministic `(path, status_group,
    primary_feature)` signature, compares occurrence counts against an aligned
    preceding historical window with insufficient-baseline protection, aggregates
    feature drivers, and attributes linked services using chunked SQL lookups
    without duplicating `(incident_id, service)` pairs or fabricating attribution.
    """
    valid_days, valid_limit, valid_min_occ = _validate_pattern_parameters(
        window_days=window_days,
        pattern_limit=pattern_limit,
        min_occurrences=min_occurrences,
    )
    filters, applied_filters = _normalize_incident_query_filters(
        status=status,
        severity=severity,
        path=path,
        start_time=start_time,
        end_time=end_time,
        q=q,
        include_path_filter=True,
    )

    ref_now = (
        _normalize_utc_dt(now_utc)
        if now_utc is not None
        else datetime.now(timezone.utc)
    )
    window_info = _resolve_pattern_windows(
        window_days=valid_days,
        start_dt=filters["start_dt"],
        end_dt=filters["end_dt"],
        now_utc=ref_now,
    )
    cur_start = window_info["cur_start"]
    cur_end = window_info["cur_end"]
    prev_start = window_info["prev_start"]
    prev_end = window_info["prev_end"]

    non_time_filters = dict(filters)
    non_time_filters["start_dt"] = None
    non_time_filters["end_dt"] = None

    if _tables_initialized:
        try:
            with _db_lock:
                dialect_name = str(_active_engine.dialect.name)

            base_conditions = _build_sql_incident_conditions(non_time_filters)
            cur_conditions = [
                *base_conditions,
                AiopsIncident.timestamp_utc.isnot(None),
                AiopsIncident.timestamp_utc >= cur_start,
                AiopsIncident.timestamp_utc <= cur_end,
            ]
            prev_conditions = [
                *base_conditions,
                AiopsIncident.timestamp_utc.isnot(None),
                AiopsIncident.timestamp_utc >= prev_start,
                AiopsIncident.timestamp_utc < prev_end,
            ]

            with _SessionLocal() as session:
                total_matching_current = int(
                    session.execute(
                        select(func.count())
                        .select_from(AiopsIncident)
                        .where(*cur_conditions)
                    ).scalar_one()
                    or 0
                )
                previous_total_count = int(
                    session.execute(
                        select(func.count())
                        .select_from(AiopsIncident)
                        .where(*prev_conditions)
                    ).scalar_one()
                    or 0
                )

                inc_ts_select = _select_safe_utc_timestamp(
                    AiopsIncident.timestamp_utc, dialect_name
                )
                sample_stmt = (
                    select(
                        AiopsIncident.incident_id,
                        inc_ts_select,
                        AiopsIncident.severity,
                        AiopsIncident.status,
                        AiopsIncident.path,
                        AiopsIncident.status_code,
                        AiopsIncident.reconstruction_error,
                        AiopsIncident.threshold,
                        AiopsIncident.top_contributing_features,
                    )
                    .select_from(AiopsIncident)
                    .where(*cur_conditions)
                    .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
                    .limit(MAX_PATTERN_SAMPLE_INCIDENTS)
                )
                sample_rows = session.execute(sample_stmt).all()

                current_records: list[dict[str, Any]] = []
                for row in sample_rows:
                    parsed_rec = _extract_valid_pattern_record(
                        incident_id=row.incident_id,
                        timestamp_value=row.timestamp_utc,
                        severity=row.severity,
                        status=row.status,
                        path=row.path,
                        status_code=row.status_code,
                        reconstruction_error=row.reconstruction_error,
                        threshold=row.threshold,
                        top_contributing_features=row.top_contributing_features,
                        ref_now=ref_now,
                        cur_start=cur_start,
                        cur_end=cur_end,
                    )
                    if parsed_rec is not None:
                        current_records.append(parsed_rec)

                service_map = _load_pattern_services_sql(
                    session,
                    [rec["incident_id"] for rec in current_records],
                )

                def _load_sql_previous_sig_counts(
                    selected_sigs: list[tuple[str, str, str]],
                ) -> tuple[dict[tuple[str, str, str], int], bool]:
                    if not selected_sigs or previous_total_count <= 0:
                        return {}, False
                    target_sig_set = set(selected_sigs)
                    target_paths = sorted({sig[0] for sig in target_sig_set})
                    prev_proj_rows = session.execute(
                        select(
                            AiopsIncident.path,
                            AiopsIncident.status_code,
                            AiopsIncident.top_contributing_features,
                        )
                        .select_from(AiopsIncident)
                        .where(
                            *prev_conditions,
                            AiopsIncident.path.in_(target_paths),
                        )
                        .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
                        .limit(MAX_PATTERN_BASELINE_SCAN + 1)
                    ).all()

                    baseline_partial = len(prev_proj_rows) > MAX_PATTERN_BASELINE_SCAN
                    if baseline_partial:
                        prev_proj_rows = prev_proj_rows[:MAX_PATTERN_BASELINE_SCAN]

                    counts: dict[tuple[str, str, str], int] = {}
                    for p_path, p_sc, p_feats in prev_proj_rows:
                        sig_key, _, _, _ = _build_pattern_signature(
                            p_path,
                            p_sc,
                            p_feats,
                        )
                        if sig_key in target_sig_set:
                            counts[sig_key] = counts.get(sig_key, 0) + 1
                    return counts, baseline_partial

                return _aggregate_incident_patterns(
                    current_records=current_records,
                    service_map=service_map,
                    service_attribution_available=True,
                    storage_mode=dialect_name,
                    total_matching_current=total_matching_current,
                    previous_total_count=previous_total_count,
                    previous_signature_counts_fn=_load_sql_previous_sig_counts,
                    window_info=window_info,
                    applied_filters=applied_filters,
                    pattern_limit=valid_limit,
                    min_occurrences=valid_min_occ,
                )
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Pattern aggregation database failure; falling back to memory store",
                extra={
                    "event": "incident_pattern_db_error",
                    "context": {
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    },
                },
            )

    with _fallback_lock:
        snapshot = list(reversed(_fallback_history))

    fb_current_candidates: list[dict[str, Any]] = []
    fb_prev_sig_counts: dict[tuple[str, str, str], int] = {}
    fb_prev_total = 0

    for rec in snapshot:
        if not _matches_fallback_incident(rec, non_time_filters):
            continue
        ts_dt = _parse_optional_strict_utc_dt(rec.get("timestamp_utc"))
        if ts_dt is None or ts_dt > ref_now:
            continue

        if cur_start <= ts_dt <= cur_end:
            parsed_rec = _extract_valid_pattern_record(
                incident_id=rec.get("incident_id"),
                timestamp_value=ts_dt,
                severity=rec.get("severity"),
                status=rec.get("status"),
                path=rec.get("path"),
                status_code=rec.get("status_code"),
                reconstruction_error=rec.get("reconstruction_error"),
                threshold=rec.get("threshold"),
                top_contributing_features=rec.get("top_contributing_features"),
                ref_now=ref_now,
                cur_start=cur_start,
                cur_end=cur_end,
            )
            if parsed_rec is not None:
                fb_current_candidates.append(parsed_rec)
        elif prev_start <= ts_dt < prev_end:
            fb_prev_total += 1
            sig_key, _, _, _ = _build_pattern_signature(
                rec.get("path"),
                rec.get("status_code"),
                rec.get("top_contributing_features"),
            )
            fb_prev_sig_counts[sig_key] = fb_prev_sig_counts.get(sig_key, 0) + 1

    fb_current_candidates.sort(
        key=lambda r: (-r["timestamp_epoch"], r["incident_id"]),
    )
    fb_total_matching = len(fb_current_candidates)
    fb_sampled = fb_current_candidates[:MAX_PATTERN_SAMPLE_INCIDENTS]

    return _aggregate_incident_patterns(
        current_records=fb_sampled,
        service_map={},
        service_attribution_available=False,
        storage_mode="memory_fallback",
        total_matching_current=fb_total_matching,
        previous_total_count=fb_prev_total,
        previous_signature_counts_fn=lambda selected_sigs: (
            {sig: fb_prev_sig_counts.get(sig, 0) for sig in selected_sigs},
            True,
        ),
        window_info=window_info,
        applied_filters=applied_filters,
        pattern_limit=valid_limit,
        min_occurrences=valid_min_occ,
    )


def get_incident_history(limit: int = MAX_INCIDENTS) -> list[dict]:
    """
    Backward-compatible helper returning newest-first incident list.
    """
    if limit <= 0:
        return []
    records, _, _ = query_incidents(limit=limit, offset=0)
    return records


def get_incident_by_id(incident_id: str) -> dict:
    """
    Fetch a single persistent incident by `incident_id` including its audit events,
    optional `request_id`, and deterministic read-only advisory guidance.
    """
    valid_id = validate_incident_id(incident_id)

    if not _tables_initialized:
        raise IncidentDatabaseError("Persistent incident store is unavailable.")

    try:
        with _db_lock:
            dialect_name = str(_active_engine.dialect.name)

        with _SessionLocal() as session:
            row = (
                session.execute(
                    select(*_select_safe_incident_columns(dialect_name))
                    .select_from(AiopsIncident)
                    .where(AiopsIncident.incident_id == valid_id)
                )
                .one_or_none()
            )
            if row is None:
                raise IncidentNotFoundError(f"Incident '{valid_id}' not found.")

            if _parse_optional_strict_utc_dt(row.timestamp_utc) is None:
                raise IncidentDatabaseError(
                    f"Incident '{valid_id}' has missing or invalid timestamp_utc."
                )

            evt_ts_select = _select_safe_utc_timestamp(
                AiopsIncidentEvent.event_timestamp,
                dialect_name,
                label="event_timestamp",
            )
            event_rows = session.execute(
                select(
                    AiopsIncidentEvent.event_id,
                    AiopsIncidentEvent.incident_id,
                    AiopsIncidentEvent.event_type,
                    AiopsIncidentEvent.previous_status,
                    AiopsIncidentEvent.new_status,
                    evt_ts_select,
                    AiopsIncidentEvent.description,
                    AiopsIncidentEvent.actor_id,
                    AiopsIncidentEvent.actor_role,
                )
                .where(AiopsIncidentEvent.incident_id == valid_id)
                .order_by(
                    AiopsIncidentEvent.event_timestamp.asc(),
                    AiopsIncidentEvent.id.asc(),
                )
            ).all()

            serialized_events: list[dict[str, Any]] = []
            for evt_row in event_rows:
                evt_ts_dt = _parse_optional_strict_utc_dt(evt_row.event_timestamp)
                if evt_ts_dt is None:
                    continue
                serialized_events.append(
                    {
                        "event_id": evt_row.event_id,
                        "incident_id": evt_row.incident_id,
                        "event_type": evt_row.event_type,
                        "previous_status": evt_row.previous_status,
                        "new_status": evt_row.new_status,
                        "event_timestamp": evt_ts_dt.isoformat(),
                        "description": evt_row.description,
                        "actor_id": evt_row.actor_id,
                        "actor_role": evt_row.actor_role,
                    }
                )

            req_map = _load_incident_request_ids(session, [row.incident_id])
            payload = _serialize_incident_projection(
                row,
                events=serialized_events,
                request_id=req_map.get(row.incident_id),
            )
            corr_logs = _load_bounded_correlated_logs_for_guidance(
                session,
                row.incident_id,
                limit=DEFAULT_ADVISORY_CORRELATED_LOGS_LIMIT,
            )
            payload["advisory_guidance"] = build_advisory_triage_guidance(
                payload,
                correlated_logs=corr_logs,
            )
            return payload
    except (IncidentNotFoundError, InvalidIncidentIdError, IncidentDatabaseError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error retrieving incident",
            extra={
                "event": "incident_db_lookup_error",
                "context": {
                    "incident_id": valid_id,
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                },
            },
        )
        raise IncidentDatabaseError(f"Database error retrieving incident: {type(exc).__name__}") from exc


def update_incident_status(
    incident_id: str,
    new_status: str,
    description: Optional[str] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Transition an incident's lifecycle status (`Open -> Acknowledged -> Resolved`)
    and record an immutable `status_changed` event in `aiops_incident_events`.
    """
    valid_id = validate_incident_id(incident_id)
    target_status = validate_status(new_status)

    if not _ensure_tables_ready():
        raise IncidentDatabaseError("Persistent incident store is unavailable.")

    try:
        with _SessionLocal() as session:
            row = (
                session.execute(
                    select(AiopsIncident)
                    .options(selectinload(AiopsIncident.events))
                    .where(AiopsIncident.incident_id == valid_id)
                )
                .scalar_one_or_none()
            )
            if row is None:
                raise IncidentNotFoundError(f"Incident '{valid_id}' not found.")

            current_status = row.status
            allowed_next = ALLOWED_STATUS_TRANSITIONS.get(current_status, set())
            if target_status not in allowed_next:
                raise InvalidStatusTransitionError(
                    f"Cannot transition incident '{valid_id}' from '{current_status}' to '{target_status}'."
                )

            now_dt = datetime.now(timezone.utc)
            row.status = target_status
            row.updated_at = now_dt

            clean_desc = description.strip() if isinstance(description, str) and description.strip() else None
            clean_actor_id = actor_id.strip()[:64] if isinstance(actor_id, str) and actor_id.strip() else None
            clean_actor_role = actor_role.strip()[:24] if isinstance(actor_role, str) and actor_role.strip() else None
            event_row = AiopsIncidentEvent(
                event_id=_generate_event_id(),
                incident_id=row.incident_id,
                event_type="status_changed",
                previous_status=current_status,
                new_status=target_status,
                event_timestamp=now_dt,
                description=clean_desc or f"Status transitioned from {current_status} to {target_status}.",
                actor_id=clean_actor_id,
                actor_role=clean_actor_role,
            )
            session.add(event_row)
            session.commit()

            # Refresh the incident and its audit-event relationship
            # after committing the new status transition.
            updated = (
                session.execute(
                    select(AiopsIncident)
                    .options(selectinload(AiopsIncident.events))
                    .where(AiopsIncident.incident_id == valid_id)
                    .execution_options(populate_existing=True)
                )
                .scalar_one()
            )
            req_map = _load_incident_request_ids(session, [updated.incident_id])
            return _serialize_incident(
                updated,
                include_events=True,
                request_id=req_map.get(updated.incident_id),
            )

    except (
        InvalidIncidentIdError,
        InvalidIncidentStatusError,
        InvalidStatusTransitionError,
        IncidentNotFoundError,
    ):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error updating incident status",
            extra={
                "event": "incident_db_update_error",
                "context": {
                    "incident_id": valid_id,
                    "new_status": target_status,
                    "error_type": type(exc).__name__,
                    "error_message": str(exc),
                },
            },
        )
        raise IncidentDatabaseError(f"Database error updating incident: {type(exc).__name__}") from exc


def update_incident_triage(
    incident_id: str,
    *,
    rca_summary: Any = _UNSET,
    response_action: Any = _UNSET,
    operator_note: Optional[str] = None,
    actor_id: Optional[str] = None,
    actor_role: Optional[str] = None,
) -> dict:
    """
    Persistently update an incident's `rca_summary` and/or `response_action`
    using partial-update semantics (`_UNSET` preserves existing value, `None`
    or empty string clears the field) and record a `triage_updated` event
    without altering `status`. Fails closed when PostgreSQL is unavailable.
    """
    valid_id = validate_incident_id(incident_id)

    has_rca = rca_summary is not _UNSET
    has_action = response_action is not _UNSET
    if not has_rca and not has_action:
        raise InvalidTriageUpdateError(
            "At least one of 'rca_summary' or 'response_action' must be provided."
        )

    norm_rca = (
        _normalize_optional_triage_field(
            rca_summary,
            field_name="rca_summary",
            max_length=MAX_TRIAGE_SUMMARY_LENGTH,
        )
        if has_rca
        else _UNSET
    )
    norm_action = (
        _normalize_optional_triage_field(
            response_action,
            field_name="response_action",
            max_length=MAX_RESPONSE_ACTION_LENGTH,
        )
        if has_action
        else _UNSET
    )
    clean_note = _normalize_operator_note(operator_note)

    if actor_id is not None and not isinstance(actor_id, str):
        raise InvalidTriageUpdateError("actor_id must be a string or null.")
    if actor_role is not None and not isinstance(actor_role, str):
        raise InvalidTriageUpdateError("actor_role must be a string or null.")
    if isinstance(actor_id, str):
        _reject_nul_bytes(actor_id, "actor_id")
    if isinstance(actor_role, str):
        _reject_nul_bytes(actor_role, "actor_role")

    clean_actor_id = actor_id.strip()[:64] if isinstance(actor_id, str) and actor_id.strip() else None
    clean_actor_role = actor_role.strip()[:24] if isinstance(actor_role, str) and actor_role.strip() else None

    if not _ensure_tables_ready():
        raise IncidentDatabaseError("Persistent incident store is unavailable.")

    try:
        with _SessionLocal() as session:
            row = (
                session.execute(
                    select(AiopsIncident)
                    .where(AiopsIncident.incident_id == valid_id)
                    .with_for_update()
                )
                .scalar_one_or_none()
            )
            if row is None:
                raise IncidentNotFoundError(f"Incident '{valid_id}' not found.")

            current_status = row.status
            changed_parts: list[str] = []
            if has_rca:
                row.rca_summary = norm_rca
                changed_parts.append(
                    "rca_summary cleared" if norm_rca is None else "rca_summary updated"
                )
            if has_action:
                row.response_action = norm_action
                changed_parts.append(
                    "response_action cleared"
                    if norm_action is None
                    else "response_action updated"
                )

            now_dt = datetime.now(timezone.utc)
            row.updated_at = now_dt

            summary_desc = f"Triage notes updated ({'; '.join(changed_parts)})."
            event_desc = (
                f"{summary_desc} Note: {clean_note}"
                if clean_note
                else summary_desc
            )

            event_row = AiopsIncidentEvent(
                event_id=_generate_event_id(),
                incident_id=row.incident_id,
                event_type="triage_updated",
                previous_status=current_status,
                new_status=current_status,
                event_timestamp=now_dt,
                description=event_desc,
                actor_id=clean_actor_id,
                actor_role=clean_actor_role,
            )
            session.add(event_row)
            session.commit()

            updated = (
                session.execute(
                    select(AiopsIncident)
                    .options(selectinload(AiopsIncident.events))
                    .where(AiopsIncident.incident_id == valid_id)
                    .execution_options(populate_existing=True)
                )
                .scalar_one()
            )
            req_map = _load_incident_request_ids(session, [updated.incident_id])
            payload = _serialize_incident(
                updated,
                include_events=True,
                request_id=req_map.get(updated.incident_id),
            )
            corr_logs = _load_bounded_correlated_logs_for_guidance(
                session,
                updated.incident_id,
                limit=DEFAULT_ADVISORY_CORRELATED_LOGS_LIMIT,
            )
            payload["advisory_guidance"] = build_advisory_triage_guidance(
                payload,
                correlated_logs=corr_logs,
            )
            return payload

    except (
        InvalidIncidentIdError,
        InvalidTriageUpdateError,
        IncidentNotFoundError,
        ValueError,
    ):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error updating incident triage notes",
            extra={
                "event": "incident_db_triage_update_error",
                "context": {
                    "incident_id": valid_id,
                    "error_type": type(exc).__name__,
                },
            },
        )
        raise IncidentDatabaseError(
            f"Database error updating incident triage: {type(exc).__name__}"
        ) from exc


_INVESTIGATION_REQ_KV_RE = re.compile(
    r"\b(?:request_id|trace_id)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{4,64}['\"]?",
    re.IGNORECASE,
)

_TIMELINE_SOURCE_PRIORITY: dict[str, int] = {
    "incident_created": 0,
    "trace_log": 1,
    "correlated_log": 2,
    "related_incident": 3,
    "target_lifecycle": 4,
}


def _validate_investigation_params(
    *,
    window_minutes: int,
    related_limit: int,
    timeline_limit: int,
) -> tuple[int, int, int]:
    """Validate strict integer bounds for `get_incident_investigation`."""
    if isinstance(window_minutes, bool) or not isinstance(window_minutes, int):
        raise ValueError("window_minutes must be an integer.")
    if not (1 <= window_minutes <= MAX_INVESTIGATION_WINDOW_MINUTES):
        raise ValueError(
            f"window_minutes must be between 1 and {MAX_INVESTIGATION_WINDOW_MINUTES}."
        )

    if isinstance(related_limit, bool) or not isinstance(related_limit, int):
        raise ValueError("related_limit must be an integer.")
    if not (1 <= related_limit <= MAX_INVESTIGATION_RELATED_LIMIT):
        raise ValueError(
            f"related_limit must be between 1 and {MAX_INVESTIGATION_RELATED_LIMIT}."
        )

    if isinstance(timeline_limit, bool) or not isinstance(timeline_limit, int):
        raise ValueError("timeline_limit must be an integer.")
    if not (1 <= timeline_limit <= MAX_INVESTIGATION_TIMELINE_LIMIT):
        raise ValueError(
            f"timeline_limit must be between 1 and {MAX_INVESTIGATION_TIMELINE_LIMIT}."
        )

    return window_minutes, related_limit, timeline_limit


def _sanitize_investigation_summary_text(
    text: Any,
    *,
    scrub_request_ids: Sequence[str] = (),
    max_len: int = 220,
) -> str:
    """
    Sanitize timeline and investigation text so credentials, tokens, PII, and
    raw request_id values are never leaked.
    """
    if text is None:
        return ""
    raw = re.sub(r"[\r\n\t]+", " ", str(text)).strip()
    if not raw:
        return ""
    cleaned = sanitize_log_text(raw)
    cleaned = _INVESTIGATION_REQ_KV_RE.sub("request_id=[REDACTED]", cleaned)
    for req_token in scrub_request_ids:
        tok = str(req_token or "").strip()
        if len(tok) >= 4 and tok in cleaned:
            cleaned = cleaned.replace(tok, "[REDACTED_REQUEST_ID]")
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 3)].rstrip() + "..."
    return cleaned


def _classify_log_correlation_type(corr_type: Any) -> tuple[bool, str]:
    """Resolve `(is_heuristic, confidence_label)` using `CORRELATION_METADATA`."""
    cleaned = str(corr_type or "").strip()
    meta = CORRELATION_METADATA.get(cleaned)
    if meta is not None:
        return bool(meta[0]), str(meta[1])
    return True, "Heuristic Correlation"


def _normalize_investigation_incident_fields(
    *,
    incident_id: Any,
    timestamp_value: Any,
    severity: Any,
    status: Any,
    path: Any,
    status_code: Any,
    response_time_ms: Any,
    reconstruction_error: Any,
    threshold: Any,
    top_contributing_features: Any,
    ref_now: datetime,
) -> Optional[dict[str, Any]]:
    """
    Normalize a target or sibling incident into an allow-listed dictionary,
    excluding missing, invalid, or future timestamps (`> ref_now`).
    """
    if not isinstance(incident_id, str) or not incident_id.strip():
        return None
    ts_dt = _parse_optional_strict_utc_dt(timestamp_value)
    if ts_dt is None or ts_dt > ref_now:
        return None

    clean_sev = severity.strip() if isinstance(severity, str) else ""
    if clean_sev not in VALID_SEVERITIES:
        clean_sev = DEFAULT_SEVERITY

    clean_status = status.strip() if isinstance(status, str) else ""
    if clean_status not in VALID_STATUSES:
        clean_status = "Open"

    clean_path = (
        sanitize_log_text(path.strip())
        if isinstance(path, str) and path.strip()
        else "/"
    )
    sc = (
        int(status_code)
        if not isinstance(status_code, bool) and isinstance(status_code, (int, float))
        else 0
    )
    rt_ms = (
        round(max(0.0, float(response_time_ms)), 2)
        if (
            not isinstance(response_time_ms, bool)
            and isinstance(response_time_ms, (int, float))
            and math.isfinite(float(response_time_ms))
        )
        else None
    )
    recon_err = (
        round(float(reconstruction_error), 6)
        if (
            not isinstance(reconstruction_error, bool)
            and isinstance(reconstruction_error, (int, float))
            and math.isfinite(float(reconstruction_error))
            and float(reconstruction_error) >= 0.0
        )
        else None
    )
    thresh_val = (
        round(float(threshold), 6)
        if (
            not isinstance(threshold, bool)
            and isinstance(threshold, (int, float))
            and math.isfinite(float(threshold))
            and float(threshold) > 0.0
        )
        else None
    )
    error_ratio = _compute_valid_anomaly_ratio(recon_err, thresh_val)
    primary_feature, top3_features = _extract_incident_features(
        top_contributing_features
    )

    return {
        "incident_id": incident_id.strip(),
        "timestamp_dt": ts_dt,
        "timestamp_utc": ts_dt.isoformat(),
        "timestamp_epoch": ts_dt.timestamp(),
        "severity": clean_sev,
        "status": clean_status,
        "path": clean_path,
        "status_code": sc,
        "response_time_ms": rt_ms,
        "reconstruction_error": recon_err,
        "threshold": thresh_val,
        "error_ratio": round(error_ratio, 4) if error_ratio is not None else None,
        "primary_feature": primary_feature,
        "top_features": top3_features,
    }


def _score_related_candidates(
    *,
    target: dict[str, Any],
    candidates: Sequence[dict[str, Any]],
    window_start: Optional[datetime],
    window_end: Optional[datetime],
    window_minutes: int,
    exact_req_sibling_ids: set[str],
    shared_det_logs_by_incident: dict[str, set[str]],
    shared_heur_logs_by_incident: dict[str, set[str]],
    target_services: set[str],
    service_map: dict[str, list[tuple[str, str]]],
    service_attribution_available: bool,
    related_limit: int,
) -> tuple[list[dict[str, Any]], int]:
    """
    Rank and deduplicate related sibling incidents using strict correlation
    precedence:
    1. `exact_request_id` (deterministic)
    2. Shared correlated log with deterministic evidence on both sides
    3. Shared attributed service or shared heuristic correlated log
    4. `endpoint_time_window` (heuristic)
    5. `error_proximity` (heuristic)
    """
    target_id = target["incident_id"]
    target_dt = target["timestamp_dt"]
    target_path = target["path"]
    window_total_sec = max(1.0, float(window_minutes) * 60.0)

    ranked_entries: list[tuple[tuple[float, float, float, str], dict[str, Any]]] = []
    seen_ids: set[str] = set()

    for cand in candidates:
        cid = cand["incident_id"]
        if cid == target_id or cid in seen_ids:
            continue
        seen_ids.add(cid)

        cand_dt = cand["timestamp_dt"]
        abs_delta_sec = abs((cand_dt - target_dt).total_seconds())
        in_window = (
            window_start is not None
            and window_end is not None
            and window_start <= cand_dt <= window_end
        )
        proximity_factor = max(0.0, 1.0 - (abs_delta_sec / window_total_sec))

        shared_signals: list[str] = []
        best_rank: Optional[int] = None
        best_rel_type = ""
        best_score = 0.0
        best_is_heuristic = True
        best_conf_label = ""

        def _consider_tier(
            rank: int,
            rel_type: str,
            score: float,
            is_heur: bool,
            conf_label: str,
        ) -> None:
            nonlocal best_rank, best_rel_type, best_score, best_is_heuristic, best_conf_label
            if best_rank is None or rank < best_rank or (rank == best_rank and score > best_score):
                best_rank = rank
                best_rel_type = rel_type
                best_score = score
                best_is_heuristic = is_heur
                best_conf_label = conf_label

        # Tier 1: exact_request_id (deterministic)
        if cid in exact_req_sibling_ids:
            shared_signals.append("shared_request_id")
            _consider_tier(
                1,
                "exact_request_id",
                1.0,
                False,
                "Exact Request Match",
            )

        # Tier 2: Shared correlated log with deterministic evidence on both sides
        det_logs = shared_det_logs_by_incident.get(cid)
        if det_logs:
            shared_signals.append(f"shared_deterministic_logs:{len(det_logs)}")
            _consider_tier(
                2,
                "shared_correlated_log",
                0.9,
                False,
                "Shared Deterministic Log Link",
            )

        # Tier 3a: Shared correlated log with heuristic evidence (scoped to investigation window)
        heur_logs = shared_heur_logs_by_incident.get(cid)
        if in_window and heur_logs:
            shared_signals.append(f"shared_heuristic_logs:{len(heur_logs)}")
            _consider_tier(
                3,
                "shared_correlated_log",
                0.72,
                True,
                "Shared Heuristic Log Link",
            )

        # Tier 3b: Shared attributed service within investigation window (heuristic)
        if service_attribution_available and in_window and target_services:
            cand_services = {svc for svc, _ in service_map.get(cid, [])}
            overlap_services = sorted(target_services & cand_services)
            if overlap_services:
                for svc_name in overlap_services[:3]:
                    shared_signals.append(f"shared_service:{svc_name}")
                _consider_tier(
                    3,
                    "shared_service",
                    0.65,
                    True,
                    "Heuristic Shared Service",
                )

        # Tier 4: endpoint_time_window (heuristic)
        if in_window and cand["path"] == target_path:
            shared_signals.append(f"same_endpoint:{target_path}")
            ep_score = round(0.50 + 0.14 * proximity_factor, 4)
            _consider_tier(
                4,
                "endpoint_time_window",
                ep_score,
                True,
                "Heuristic Endpoint & Time Match",
            )

        # Tier 5: error_proximity (heuristic)
        is_error_incident = (
            cand["severity"] in ("High", "Critical")
            or cand["status_code"] == 0
            or cand["status_code"] >= 400
        )
        if in_window and is_error_incident:
            shared_signals.append("temporal_error_proximity")
            err_score = round(0.25 + 0.24 * proximity_factor, 4)
            _consider_tier(
                5,
                "error_proximity",
                err_score,
                True,
                "Heuristic Error Proximity",
            )

        if best_rank is None:
            continue

        # Allow-listed sibling payload ONLY (never exposes rca_summary, response_action, or request_id)
        item = {
            "incident_id": cid,
            "timestamp_utc": cand["timestamp_utc"],
            "path": cand["path"],
            "status_code": cand["status_code"],
            "severity": cand["severity"],
            "status": cand["status"],
            "primary_feature": cand["primary_feature"],
            "relationship_type": best_rel_type,
            "correlation_score": round(best_score, 4),
            "is_heuristic": best_is_heuristic,
            "confidence_label": best_conf_label,
            "shared_signals": sorted(set(shared_signals)),
        }
        sort_key = (
            -float(item["correlation_score"]),
            float(abs_delta_sec),
            -float(cand["timestamp_epoch"]),
            cid,
        )
        ranked_entries.append((sort_key, item))

    ranked_entries.sort(key=lambda pair: pair[0])
    total_related = len(ranked_entries)
    bounded_related = [item for _, item in ranked_entries[:related_limit]]
    return bounded_related, total_related


def _build_investigation_cross_service_summary(
    *,
    target_id: str,
    target_path: str,
    related_incidents: Sequence[dict[str, Any]],
    correlated_logs: Sequence[dict[str, Any]],
    trace_logs: Sequence[dict[str, Any]],
    service_map: dict[str, list[tuple[str, str]]],
    service_attribution_available: bool,
) -> list[dict[str, Any]]:
    """
    Aggregate cross-service activity across target, related incidents, and logs
    without double-counting any `(incident_id, service)` relationship.
    """
    if not service_attribution_available:
        return []

    inc_svc_kind: dict[tuple[str, str], str] = {}
    service_meta: dict[str, dict[str, Any]] = {}

    def _ensure_svc(svc_name: str) -> dict[str, Any]:
        entry = service_meta.get(svc_name)
        if entry is None:
            entry = {
                "service": svc_name,
                "is_target_service": False,
                "correlated_log_ids": set(),
                "trace_log_ids": set(),
                "paths": set(),
                "has_deterministic_evidence": False,
            }
            service_meta[svc_name] = entry
        return entry

    def _record_inc_svc(iid: str, svc_name: str, kind: str, ep_path: Optional[str]) -> None:
        clean_svc = sanitize_log_text(str(svc_name or "").strip())
        if not iid or not clean_svc:
            return
        pair = (iid, clean_svc)
        prev_kind = inc_svc_kind.get(pair)
        if prev_kind is None:
            inc_svc_kind[pair] = kind
        elif kind == "deterministic" and prev_kind != "deterministic":
            inc_svc_kind[pair] = "deterministic"

        entry = _ensure_svc(clean_svc)
        if iid == target_id:
            entry["is_target_service"] = True
        if kind == "deterministic":
            entry["has_deterministic_evidence"] = True
        if isinstance(ep_path, str) and ep_path.strip():
            entry["paths"].add(sanitize_log_text(ep_path.strip()))

    for svc_name, kind in service_map.get(target_id, []):
        _record_inc_svc(target_id, svc_name, kind, target_path)

    for rel in related_incidents:
        rel_id = rel["incident_id"]
        rel_path = rel.get("path")
        for svc_name, kind in service_map.get(rel_id, []):
            _record_inc_svc(rel_id, svc_name, kind, rel_path)

    for log_item in correlated_logs:
        svc_name = sanitize_log_text(str(log_item.get("service") or "").strip())
        if not svc_name:
            continue
        entry = _ensure_svc(svc_name)
        lid = str(log_item.get("log_id") or "")
        if lid:
            entry["correlated_log_ids"].add(lid)
        if log_item.get("is_heuristic") is False:
            entry["has_deterministic_evidence"] = True
            entry["is_target_service"] = True
        if isinstance(log_item.get("path"), str) and log_item["path"].strip():
            entry["paths"].add(sanitize_log_text(log_item["path"].strip()))

    for trace_item in trace_logs:
        svc_name = sanitize_log_text(str(trace_item.get("service") or "").strip())
        if not svc_name:
            continue
        entry = _ensure_svc(svc_name)
        lid = str(trace_item.get("log_id") or "")
        if lid:
            entry["trace_log_ids"].add(lid)
        entry["has_deterministic_evidence"] = True
        entry["is_target_service"] = True
        if isinstance(trace_item.get("path"), str) and trace_item["path"].strip():
            entry["paths"].add(sanitize_log_text(trace_item["path"].strip()))

    det_counts: dict[str, int] = {}
    heur_counts: dict[str, int] = {}
    for (_iid, svc_name), kind in inc_svc_kind.items():
        if kind == "deterministic":
            det_counts[svc_name] = det_counts.get(svc_name, 0) + 1
        else:
            heur_counts[svc_name] = heur_counts.get(svc_name, 0) + 1

    output: list[dict[str, Any]] = []
    for svc_name, entry in service_meta.items():
        det_c = det_counts.get(svc_name, 0)
        heur_c = heur_counts.get(svc_name, 0)
        total_inc_c = det_c + heur_c
        corr_c = len(entry["correlated_log_ids"])
        trace_c = len(entry["trace_log_ids"])
        output.append(
            {
                "service": svc_name,
                "is_target_service": entry["is_target_service"],
                "incident_count": total_inc_c,
                "deterministic_incident_count": det_c,
                "heuristic_incident_count": heur_c,
                "correlated_log_count": corr_c,
                "trace_log_count": trace_c,
                "attribution_type": (
                    "deterministic" if entry["has_deterministic_evidence"] else "heuristic"
                ),
                "sample_paths": sorted(entry["paths"])[:10],
            }
        )

    output.sort(
        key=lambda item: (
            -int(item["is_target_service"]),
            -item["deterministic_incident_count"],
            -item["incident_count"],
            -(item["correlated_log_count"] + item["trace_log_count"]),
            item["service"],
        )
    )
    return output


def _build_investigation_timeline(
    *,
    target: dict[str, Any],
    lifecycle_events: Sequence[dict[str, Any]],
    correlated_logs: Sequence[dict[str, Any]],
    trace_logs: Sequence[dict[str, Any]],
    related_incidents: Sequence[dict[str, Any]],
    timeline_limit: int,
    ref_now: datetime,
    scrub_request_ids: Sequence[str],
) -> tuple[list[dict[str, Any]], int, bool]:
    """
    Build a chronologically sorted, privacy-safe timeline unifying incident
    creation, lifecycle transitions, correlated logs, cross-service trace logs,
    and related incidents.
    """
    raw_entries: list[tuple[tuple[float, int, str, str], dict[str, Any]]] = []
    seen_created = False

    def _add_entry(
        *,
        source_type: str,
        item_id: str,
        ts_dt: Optional[datetime],
        service: Optional[str],
        path: Optional[str],
        status_code: Optional[int],
        severity: Optional[str],
        correlation_type: Optional[str],
        is_heuristic: Optional[bool],
        summary_text: str,
    ) -> None:
        if ts_dt is None or ts_dt > ref_now:
            return
        safe_summary = _sanitize_investigation_summary_text(
            summary_text, scrub_request_ids=scrub_request_ids
        )
        priority = _TIMELINE_SOURCE_PRIORITY.get(source_type, 9)
        entry = {
            "source_type": source_type,
            "item_id": item_id,
            "timestamp_utc": ts_dt.isoformat(),
            "service": sanitize_log_text(service.strip()) if isinstance(service, str) and service.strip() else None,
            "path": sanitize_log_text(path.strip()) if isinstance(path, str) and path.strip() else None,
            "status_code": status_code,
            "severity": severity,
            "correlation_type": correlation_type,
            "is_heuristic": is_heuristic,
            "summary": safe_summary,
        }
        raw_entries.append(((ts_dt.timestamp(), priority, source_type, item_id), entry))

    # 1 & 2. Lifecycle events (incident_created + target_lifecycle)
    for idx, evt in enumerate(lifecycle_events):
        evt_ts = _parse_optional_strict_utc_dt(evt.get("event_timestamp"))
        evt_type = str(evt.get("event_type") or "")
        evt_id = str(evt.get("event_id") or f"EVT-{idx:03d}")
        if evt_type == "incident_created":
            seen_created = True
            src_type = "incident_created"
            desc = evt.get("description") or (
                f"Incident {target['incident_id']} detected on {target['path']} "
                f"(HTTP {target['status_code']}, severity {target['severity']})."
            )
        else:
            src_type = "target_lifecycle"
            prev_st = evt.get("previous_status")
            new_st = evt.get("new_status")
            fallback_desc = (
                f"Lifecycle event '{evt_type}': {prev_st} -> {new_st}."
                if prev_st and new_st
                else f"Lifecycle event '{evt_type}'."
            )
            desc = evt.get("description") or fallback_desc

        _add_entry(
            source_type=src_type,
            item_id=evt_id,
            ts_dt=evt_ts,
            service=None,
            path=target["path"],
            status_code=target["status_code"],
            severity=target["severity"],
            correlation_type=None,
            is_heuristic=False,
            summary_text=str(desc),
        )

    if not seen_created:
        _add_entry(
            source_type="incident_created",
            item_id=target["incident_id"],
            ts_dt=target["timestamp_dt"],
            service=None,
            path=target["path"],
            status_code=target["status_code"],
            severity=target["severity"],
            correlation_type=None,
            is_heuristic=False,
            summary_text=(
                f"Incident {target['incident_id']} detected on {target['path']} "
                f"(HTTP {target['status_code']}, severity {target['severity']})."
            ),
        )

    # 3. Correlated logs (preserve exact_request_id; defer heuristic logs shadowed by deterministic trace logs)
    trace_log_ids = {
        str(trace_item.get("log_id") or "")
        for trace_item in trace_logs
        if trace_item.get("log_id")
    }
    emitted_log_ids: set[str] = set()
    for log_item in correlated_logs:
        lid = str(log_item.get("log_id") or "")
        if lid and lid in trace_log_ids and log_item.get("is_heuristic") is not False:
            continue
        if lid:
            emitted_log_ids.add(lid)
        log_ts = _parse_optional_strict_utc_dt(log_item.get("timestamp_utc"))
        msg_preview = log_item.get("message") or log_item.get("error_type") or "Correlated structured log"
        svc_prefix = f"[{log_item['service']}] " if log_item.get("service") else ""
        _add_entry(
            source_type="correlated_log",
            item_id=lid or "correlated-log",
            ts_dt=log_ts,
            service=log_item.get("service"),
            path=log_item.get("path"),
            status_code=log_item.get("status_code"),
            severity=log_item.get("severity"),
            correlation_type=log_item.get("correlation_type"),
            is_heuristic=log_item.get("is_heuristic"),
            summary_text=f"{svc_prefix}{msg_preview}",
        )

    # 4. Cross-service trace logs matching target request_id (deduplicated against emitted correlated logs)
    for trace_item in trace_logs:
        lid = str(trace_item.get("log_id") or "")
        if lid and lid in emitted_log_ids:
            continue
        if lid:
            emitted_log_ids.add(lid)
        trace_ts = _parse_optional_strict_utc_dt(trace_item.get("timestamp_utc"))
        msg_preview = trace_item.get("message") or trace_item.get("event") or "Cross-service trace log"
        svc_prefix = f"[{trace_item['service']}] " if trace_item.get("service") else ""
        _add_entry(
            source_type="trace_log",
            item_id=lid or "trace-log",
            ts_dt=trace_ts,
            service=trace_item.get("service"),
            path=trace_item.get("path"),
            status_code=trace_item.get("status_code"),
            severity=trace_item.get("severity"),
            correlation_type="exact_request_id",
            is_heuristic=False,
            summary_text=f"{svc_prefix}{msg_preview}",
        )

    # 5. Related incidents
    for rel in related_incidents:
        rel_ts = _parse_optional_strict_utc_dt(rel.get("timestamp_utc"))
        _add_entry(
            source_type="related_incident",
            item_id=rel["incident_id"],
            ts_dt=rel_ts,
            service=None,
            path=rel.get("path"),
            status_code=rel.get("status_code"),
            severity=rel.get("severity"),
            correlation_type=rel.get("relationship_type"),
            is_heuristic=rel.get("is_heuristic"),
            summary_text=(
                f"Related incident {rel['incident_id']} on {rel.get('path')} "
                f"({rel.get('confidence_label')}, score {rel.get('correlation_score'):.2f})."
            ),
        )

    raw_entries.sort(key=lambda pair: pair[0])
    total_events = len(raw_entries)
    truncated = total_events > timeline_limit
    sliced = [item for _, item in raw_entries[:timeline_limit]]
    return sliced, total_events, truncated


def _build_structured_investigation_summary(
    *,
    target: dict[str, Any],
    storage_mode: str,
    service_attribution_available: bool,
    partial_coverage: bool,
    has_request_id: bool,
    lifecycle_events_count: int,
    correlated_logs: Sequence[dict[str, Any]],
    trace_logs: Sequence[dict[str, Any]],
    related_incidents: Sequence[dict[str, Any]],
    cross_service_activity: Sequence[dict[str, Any]],
    candidate_overflow: bool,
    timeline_truncated: bool,
    correlated_logs_truncated: bool = False,
    trace_logs_truncated: bool = False,
) -> dict[str, Any]:
    """
    Generate deterministic, non-causal investigation guidance cleanly separating
    observed facts, statistical signals, investigation hypotheses, and evidence gaps.
    """
    observed_facts: list[str] = []
    statistical_signals: list[str] = []
    investigation_hypotheses: list[str] = []
    evidence_gaps: list[str] = []
    recommended_checks: list[str] = []

    def _add_unique(bucket: list[str], item: str) -> None:
        if item and item not in bucket:
            bucket.append(item)

    # Observed facts (strictly verified telemetry & deterministic relational evidence)
    _add_unique(
        observed_facts,
        f"Target incident {target['incident_id']} occurred on {target['path']} at "
        f"{target['timestamp_utc']} with HTTP status {target['status_code']} and status '{target['status']}'.",
    )
    if target.get("response_time_ms") is not None:
        _add_unique(
            observed_facts,
            f"Recorded response latency was {target['response_time_ms']:.2f} ms.",
        )
    if lifecycle_events_count > 0:
        _add_unique(
            observed_facts,
            f"Audit history contains {lifecycle_events_count} recorded lifecycle event(s).",
        )
    if storage_mode != "memory_fallback" and has_request_id:
        _add_unique(
            observed_facts,
            f"Deterministic request mapping exists ({len(trace_logs)} trace log(s) observed across request scope).",
        )
    det_related = [r for r in related_incidents if r.get("is_heuristic") is False]
    heur_related = [r for r in related_incidents if r.get("is_heuristic") is True]
    if det_related:
        _add_unique(
            observed_facts,
            f"{len(det_related)} related incident(s) share deterministic request or deterministic log evidence.",
        )
    if correlated_logs:
        det_log_cnt = sum(1 for item in correlated_logs if item.get("is_heuristic") is False)
        _add_unique(
            observed_facts,
            f"{len(correlated_logs)} persisted correlated log link(s) found ({det_log_cnt} deterministic exact_request_id match(es)).",
        )
    det_services = [
        svc["service"] for svc in cross_service_activity if svc.get("attribution_type") == "deterministic"
    ]
    if det_services:
        _add_unique(
            observed_facts,
            f"Deterministic service attribution links activity to: {', '.join(det_services)}.",
        )

    # Statistical signals (ML deviation scores & feature rankings; non-causal)
    if target.get("error_ratio") is not None and target.get("reconstruction_error") is not None and target.get("threshold") is not None:
        _add_unique(
            statistical_signals,
            f"LSTM reconstruction error {target['reconstruction_error']:.6f} vs threshold "
            f"{target['threshold']:.6f} ({target['error_ratio']:.2f}x ratio).",
        )
    if target.get("top_features"):
        _add_unique(
            statistical_signals,
            f"Highest reconstruction-error contributing features: {', '.join(target['top_features'])}.",
        )
    same_endpoint_rel = [r for r in related_incidents if r.get("relationship_type") == "endpoint_time_window"]
    if same_endpoint_rel:
        _add_unique(
            statistical_signals,
            f"{len(same_endpoint_rel)} additional incident(s) occurred on {target['path']} within the investigation window.",
        )

    # Investigation hypotheses (explicitly heuristic & tentative)
    if heur_related:
        rel_types = sorted({str(r.get("relationship_type") or "") for r in heur_related if r.get("relationship_type")})
        _add_unique(
            investigation_hypotheses,
            f"{len(heur_related)} candidate incident(s) show heuristic proximity ({', '.join(rel_types)}); "
            "temporal or service overlap is an investigation lead, not proof of shared root cause.",
        )
    heur_services = [
        svc["service"] for svc in cross_service_activity if svc.get("attribution_type") != "deterministic"
    ]
    if heur_services:
        _add_unique(
            investigation_hypotheses,
            f"Heuristic log/time links suggest possible involvement of {', '.join(heur_services)}; verify request-level traces before attributing blame.",
        )
    if "is_http_error" in target.get("top_features", []) or target["status_code"] >= 500 or target["status_code"] == 0:
        _add_unique(
            investigation_hypotheses,
            f"Server/transport failure indicators on {target['path']} may reflect downstream dependency errors or upstream gateway timeouts.",
        )
    if "response_time_ms" in target.get("top_features", []) or "log_response_time" in target.get("top_features", []):
        _add_unique(
            investigation_hypotheses,
            f"Latency-driven anomaly features on {target['path']} suggest possible downstream saturation, slow queries, or retry queuing.",
        )

    # Evidence gaps & limitations
    if storage_mode == "memory_fallback":
        _add_unique(
            evidence_gaps,
            f"Memory fallback active (retains up to {MAX_INCIDENTS} in-memory incidents): relational request links, log links, lifecycle events, and service attribution are unavailable.",
        )
        if has_request_id:
            _add_unique(
                evidence_gaps,
                "In-memory incident contains an unverified request_id value; relational request-ID trace records cannot be verified in memory_fallback mode.",
            )
    if not service_attribution_available and storage_mode != "memory_fallback":
        _add_unique(evidence_gaps, "Service attribution was unavailable for this investigation.")
    if storage_mode != "memory_fallback" and not has_request_id:
        _add_unique(
            evidence_gaps,
            "Target incident has no persisted request_id mapping; deterministic cross-service trace reconstruction is limited.",
        )
    if not correlated_logs:
        _add_unique(
            evidence_gaps,
            "No persisted correlated logs exist yet for this incident; only incident-level signals and window co-occurrence are available.",
        )
    if lifecycle_events_count == 0:
        _add_unique(
            evidence_gaps,
            "No persisted audit lifecycle events were available; timeline creation time uses target timestamp_utc only.",
        )
    if candidate_overflow:
        _add_unique(
            evidence_gaps,
            f"Candidate scan reached the {MAX_INVESTIGATION_CANDIDATES}-incident cap; additional siblings may be omitted.",
        )
    if correlated_logs_truncated:
        _add_unique(
            evidence_gaps,
            "Persisted correlated logs exceeded the timeline limit and were truncated.",
        )
    if trace_logs_truncated:
        _add_unique(
            evidence_gaps,
            "Cross-service request trace logs exceeded the timeline limit and were truncated.",
        )
    if timeline_truncated:
        _add_unique(
            evidence_gaps,
            "Timeline exceeded the requested entry limit and was truncated chronologically.",
        )
    if partial_coverage and not evidence_gaps:
        _add_unique(evidence_gaps, "Investigation results represent partial bounded coverage.")

    # Advisory recommendations
    if storage_mode == "memory_fallback":
        _add_unique(
            recommended_checks,
            f"Restore persistent database connectivity and inspect structured logs around {target['path']} (+/- 30s) before confirming root cause.",
        )
    elif has_request_id and trace_logs:
        _add_unique(
            recommended_checks,
            "Inspect the cross-service trace sequence in Log Explorer via the target incident's Trace pivot to confirm which service first emitted an error.",
        )
    elif has_request_id:
        _add_unique(
            recommended_checks,
            "No structured logs matched the incident request mapping within bounds; check log ingestion coverage or expand the window.",
        )
    else:
        _add_unique(
            recommended_checks,
            f"Inspect structured logs around {target['path']} (+/- 30s in Log Explorer) and refresh incident log correlation if authorized.",
        )
    if det_related or heur_related:
        _add_unique(
            recommended_checks,
            "Review highest-ranked related incidents to verify whether multiple endpoints degraded from a common dependency or concurrent load spike.",
        )
    if target["status"] == "Open":
        _add_unique(
            recommended_checks,
            "Record findings in Incident Triage Workbench once corroborated across logs before resolving.",
        )

    return {
        "observed_facts": observed_facts,
        "statistical_signals": statistical_signals,
        "investigation_hypotheses": investigation_hypotheses,
        "evidence_gaps": evidence_gaps,
        "recommended_checks": recommended_checks,
        "is_causal_proof": False,
        "disclaimer": ADVISORY_DISCLAIMER,
    }


def _build_investigation_response(
    *,
    storage_mode: str,
    partial_coverage: bool,
    service_attribution_available: bool,
    target: dict[str, Any],
    has_request_id: bool,
    window_minutes: int,
    window_start: Optional[datetime],
    window_end: Optional[datetime],
    related_limit: int,
    timeline_limit: int,
    related_incidents: list[dict[str, Any]],
    total_related: int,
    cross_service_activity: list[dict[str, Any]],
    timeline: list[dict[str, Any]],
    total_timeline: int,
    correlated_logs_count: int,
    trace_logs_count: int,
    investigation_summary: dict[str, Any],
) -> dict[str, Any]:
    det_links = sum(1 for item in related_incidents if item.get("is_heuristic") is False)
    heur_links = sum(1 for item in related_incidents if item.get("is_heuristic") is True)
    return {
        "service": "ecommerce-aiops",
        "storage_mode": storage_mode,
        "partial_coverage": bool(partial_coverage),
        "fallback_capacity": MAX_INCIDENTS if storage_mode == "memory_fallback" else None,
        "service_attribution_available": service_attribution_available,
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
        "is_causal_proof": False,
        "target_incident": {
            "incident_id": target["incident_id"],
            "timestamp_utc": target["timestamp_utc"],
            "severity": target["severity"],
            "status": target["status"],
            "path": target["path"],
            "status_code": target["status_code"],
            "response_time_ms": target["response_time_ms"],
            "reconstruction_error": target["reconstruction_error"],
            "threshold": target["threshold"],
            "error_ratio": target["error_ratio"],
            "primary_feature": target["primary_feature"],
            "top_features": target["top_features"],
            "has_request_id": has_request_id,
        },
        "window": {
            "window_minutes": window_minutes,
            "window_start_utc": window_start.isoformat() if window_start is not None else None,
            "window_end_utc": window_end.isoformat() if window_end is not None else None,
            "related_limit": related_limit,
            "timeline_limit": timeline_limit,
            "candidate_limit": MAX_INVESTIGATION_CANDIDATES,
        },
        "summary": {
            "total_related_incidents": int(total_related),
            "returned_related_incidents": len(related_incidents),
            "deterministic_links": det_links,
            "heuristic_links": heur_links,
            "attributed_services_count": len(cross_service_activity),
            "correlated_logs_count": int(correlated_logs_count),
            "trace_logs_count": int(trace_logs_count),
            "timeline_events_count": int(total_timeline),
            "returned_timeline_events": len(timeline),
        },
        "related_incidents": related_incidents,
        "cross_service_activity": cross_service_activity,
        "timeline": timeline,
        "investigation_summary": investigation_summary,
    }


def get_incident_investigation(
    incident_id: str,
    *,
    window_minutes: int = DEFAULT_INVESTIGATION_WINDOW_MINUTES,
    related_limit: int = DEFAULT_INVESTIGATION_RELATED_LIMIT,
    timeline_limit: int = DEFAULT_INVESTIGATION_TIMELINE_LIMIT,
    now_utc: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Strictly read-only, migration-free incident correlation and root-cause
    investigation engine uniting related-incident discovery, cross-service
    activity, chronological UTC timeline, and explainable non-causal guidance.
    """
    valid_id = validate_incident_id(incident_id)
    valid_window, valid_related_limit, valid_timeline_limit = _validate_investigation_params(
        window_minutes=window_minutes,
        related_limit=related_limit,
        timeline_limit=timeline_limit,
    )
    ref_now = (
        _normalize_utc_dt(now_utc)
        if now_utc is not None
        else datetime.now(timezone.utc)
    )

    db_failed = False

    if _tables_initialized:
        try:
            with _db_lock:
                dialect_name = str(_active_engine.dialect.name)

            with _SessionLocal() as session:
                inc_ts_select = _select_safe_utc_timestamp(
                    AiopsIncident.timestamp_utc, dialect_name
                )
                target_row = (
                    session.execute(
                        select(
                            AiopsIncident.incident_id,
                            inc_ts_select,
                            AiopsIncident.severity,
                            AiopsIncident.status,
                            AiopsIncident.path,
                            AiopsIncident.status_code,
                            AiopsIncident.response_time_ms,
                            AiopsIncident.reconstruction_error,
                            AiopsIncident.threshold,
                            AiopsIncident.top_contributing_features,
                        ).where(AiopsIncident.incident_id == valid_id)
                    )
                    .one_or_none()
                )
                if target_row is None:
                    raise IncidentNotFoundError(f"Incident '{valid_id}' not found.")

                target_norm = _normalize_investigation_incident_fields(
                    incident_id=target_row.incident_id,
                    timestamp_value=target_row.timestamp_utc,
                    severity=target_row.severity,
                    status=target_row.status,
                    path=target_row.path,
                    status_code=target_row.status_code,
                    response_time_ms=target_row.response_time_ms,
                    reconstruction_error=target_row.reconstruction_error,
                    threshold=target_row.threshold,
                    top_contributing_features=target_row.top_contributing_features,
                    ref_now=ref_now,
                )
                if target_norm is None:
                    raise IncidentDatabaseError(
                        f"Target incident '{valid_id}' has missing, invalid, or future timestamp_utc."
                    )

                target_dt = target_norm["timestamp_dt"]
                win_delta = timedelta(minutes=valid_window)
                window_start = target_dt - win_delta
                window_end = min(target_dt + win_delta, ref_now)

                req_map = _load_incident_request_ids(session, [valid_id])
                target_req_id = _sanitize_optional_request_id(req_map.get(valid_id))
                scrub_tokens: list[str] = [target_req_id] if target_req_id else []

                # Read target's persisted log links (never triggers correlation writes).
                # Filter NULL/future timestamps in SQL so invalid/future rows never
                # consume the timeline result limit, and validate in bounded chunks.
                correlated_logs: list[dict[str, Any]] = []
                target_det_log_ids: set[str] = set()
                target_heur_log_ids: set[str] = set()
                correlated_logs_truncated = False
                candidate_overflow = False

                link_batch_size = valid_timeline_limit + 1
                link_scan_cap = MAX_INVESTIGATION_CANDIDATES
                link_scanned = 0

                log_ts_select = _select_safe_utc_timestamp(
                    AiopsLog.timestamp_utc, dialect_name
                )

                while link_scanned < link_scan_cap and len(correlated_logs) <= valid_timeline_limit:
                    fetch_limit = min(link_batch_size, link_scan_cap - link_scanned)
                    link_chunk = session.execute(
                        select(
                            AiopsIncidentLogLink.correlation_type.label("correlation_type"),
                            AiopsIncidentLogLink.correlation_score.label("correlation_score"),
                            AiopsLog.log_id.label("log_id"),
                            log_ts_select,
                            AiopsLog.service.label("service"),
                            AiopsLog.severity.label("severity"),
                            AiopsLog.path.label("path"),
                            AiopsLog.status_code.label("status_code"),
                            AiopsLog.error_type.label("error_type"),
                            AiopsLog.message.label("message"),
                            AiopsLog.request_id.label("request_id"),
                        )
                        .join(AiopsLog, AiopsIncidentLogLink.log_id == AiopsLog.log_id)
                        .where(
                            AiopsIncidentLogLink.incident_id == valid_id,
                            AiopsLog.timestamp_utc.isnot(None),
                            AiopsLog.timestamp_utc <= ref_now,
                        )
                        .order_by(
                            AiopsIncidentLogLink.correlation_score.desc(),
                            AiopsLog.timestamp_utc.desc(),
                            AiopsLog.id.desc(),
                        )
                        .offset(link_scanned)
                        .limit(fetch_limit)
                    ).all()

                    if not link_chunk:
                        break
                    link_scanned += len(link_chunk)

                    for log_row in link_chunk:
                        log_ts_dt = _parse_optional_strict_utc_dt(log_row.timestamp_utc)
                        if log_ts_dt is None or log_ts_dt > ref_now:
                            continue
                        if len(correlated_logs) >= valid_timeline_limit:
                            correlated_logs_truncated = True
                            break
                        is_heur, conf_label = _classify_log_correlation_type(
                            log_row.correlation_type
                        )
                        if is_heur:
                            target_heur_log_ids.add(log_row.log_id)
                        else:
                            target_det_log_ids.add(log_row.log_id)
                        if log_row.request_id:
                            scrub_tokens.append(str(log_row.request_id))
                        correlated_logs.append(
                            {
                                "log_id": log_row.log_id,
                                "timestamp_utc": log_ts_dt.isoformat(),
                                "service": log_row.service,
                                "severity": log_row.severity,
                                "path": log_row.path,
                                "status_code": log_row.status_code,
                                "error_type": log_row.error_type,
                                "message": log_row.message,
                                "correlation_type": log_row.correlation_type,
                                "correlation_score": round(float(log_row.correlation_score), 4),
                                "is_heuristic": is_heur,
                                "confidence_label": conf_label,
                            }
                        )

                    if correlated_logs_truncated or len(link_chunk) < fetch_limit:
                        break

                if not correlated_logs_truncated and link_scanned >= link_scan_cap:
                    candidate_overflow = True

                # Include target anchor_log_ids from deterministic anomaly operations
                target_op_logs = (
                    session.execute(
                        select(AiopsAnomalyOperation.anchor_log_id)
                        .where(AiopsAnomalyOperation.incident_id == valid_id)
                        .order_by(AiopsAnomalyOperation.id.desc())
                        .limit(MAX_INVESTIGATION_CANDIDATES + 1)
                    )
                    .scalars()
                    .all()
                )
                if len(target_op_logs) > MAX_INVESTIGATION_CANDIDATES:
                    candidate_overflow = True
                    target_op_logs = target_op_logs[:MAX_INVESTIGATION_CANDIDATES]
                for anchor_lid in target_op_logs:
                    if isinstance(anchor_lid, str) and anchor_lid.strip():
                        target_det_log_ids.add(anchor_lid.strip())

                # Bounded cross-service trace logs matching target_req_id
                trace_logs: list[dict[str, Any]] = []
                trace_logs_truncated = False
                if target_req_id is not None:
                    trace_batch_size = valid_timeline_limit + 1
                    trace_scan_cap = MAX_INVESTIGATION_CANDIDATES
                    trace_scanned = 0

                    while trace_scanned < trace_scan_cap and len(trace_logs) <= valid_timeline_limit:
                        fetch_limit = min(trace_batch_size, trace_scan_cap - trace_scanned)
                        trace_chunk = session.execute(
                            select(
                                AiopsLog.log_id.label("log_id"),
                                log_ts_select,
                                AiopsLog.service.label("service"),
                                AiopsLog.severity.label("severity"),
                                AiopsLog.event.label("event"),
                                AiopsLog.path.label("path"),
                                AiopsLog.status_code.label("status_code"),
                                AiopsLog.error_type.label("error_type"),
                                AiopsLog.message.label("message"),
                            )
                            .where(
                                AiopsLog.request_id == target_req_id,
                                AiopsLog.timestamp_utc.isnot(None),
                                AiopsLog.timestamp_utc <= ref_now,
                            )
                            .order_by(AiopsLog.timestamp_utc.asc(), AiopsLog.id.asc())
                            .offset(trace_scanned)
                            .limit(fetch_limit)
                        ).all()

                        if not trace_chunk:
                            break
                        trace_scanned += len(trace_chunk)

                        for t_log in trace_chunk:
                            t_log_ts = _parse_optional_strict_utc_dt(t_log.timestamp_utc)
                            if t_log_ts is None or t_log_ts > ref_now:
                                continue
                            if len(trace_logs) >= valid_timeline_limit:
                                trace_logs_truncated = True
                                break
                            target_det_log_ids.add(t_log.log_id)
                            trace_logs.append(
                                {
                                    "log_id": t_log.log_id,
                                    "timestamp_utc": t_log_ts.isoformat(),
                                    "service": t_log.service,
                                    "severity": t_log.severity,
                                    "event": t_log.event,
                                    "path": t_log.path,
                                    "status_code": t_log.status_code,
                                    "error_type": t_log.error_type,
                                    "message": t_log.message,
                                }
                            )

                        if trace_logs_truncated or len(trace_chunk) < fetch_limit:
                            break

                    if not trace_logs_truncated and trace_scanned >= trace_scan_cap:
                        candidate_overflow = True

                # Bounded sibling incident discovery
                exact_req_sibling_ids: set[str] = set()
                if target_req_id is not None:
                    exact_req_rows = (
                        session.execute(
                            select(AiopsIncidentRequest.incident_id)
                            .where(
                                AiopsIncidentRequest.request_id == target_req_id,
                                AiopsIncidentRequest.incident_id != valid_id,
                            )
                            .order_by(AiopsIncidentRequest.id.desc())
                            .limit(MAX_INVESTIGATION_CANDIDATES + 1)
                        )
                        .scalars()
                        .all()
                    )
                    if len(exact_req_rows) > MAX_INVESTIGATION_CANDIDATES:
                        candidate_overflow = True
                        exact_req_rows = exact_req_rows[:MAX_INVESTIGATION_CANDIDATES]
                    exact_req_sibling_ids.update(
                        str(iid).strip()
                        for iid in exact_req_rows
                        if isinstance(iid, str) and iid.strip()
                    )

                    # Also recognize exact_request_id log links tied to trace logs
                    if trace_logs:
                        trace_lid_list = sorted({item["log_id"] for item in trace_logs})
                        exact_link_iids = (
                            session.execute(
                                select(AiopsIncidentLogLink.incident_id)
                                .where(
                                    AiopsIncidentLogLink.incident_id != valid_id,
                                    AiopsIncidentLogLink.correlation_type == "exact_request_id",
                                    AiopsIncidentLogLink.log_id.in_(trace_lid_list),
                                )
                                .order_by(
                                    AiopsIncidentLogLink.correlation_score.desc(),
                                    AiopsIncidentLogLink.id.desc(),
                                )
                                .limit(MAX_INVESTIGATION_CANDIDATES + 1)
                            )
                            .scalars()
                            .all()
                        )
                        if len(exact_link_iids) > MAX_INVESTIGATION_CANDIDATES:
                            candidate_overflow = True
                            exact_link_iids = exact_link_iids[:MAX_INVESTIGATION_CANDIDATES]
                        exact_req_sibling_ids.update(
                            str(iid).strip()
                            for iid in exact_link_iids
                            if isinstance(iid, str) and iid.strip()
                        )

                shared_det_logs_by_incident: dict[str, set[str]] = {}
                shared_heur_logs_by_incident: dict[str, set[str]] = {}
                all_target_log_ids = sorted(target_det_log_ids | target_heur_log_ids)
                if all_target_log_ids:
                    for start_idx in range(0, len(all_target_log_ids), MAX_INVESTIGATION_SERVICE_CHUNK_SIZE):
                        log_chunk = all_target_log_ids[
                            start_idx : start_idx + MAX_INVESTIGATION_SERVICE_CHUNK_SIZE
                        ]
                        sib_link_rows = session.execute(
                            select(
                                AiopsIncidentLogLink.incident_id,
                                AiopsIncidentLogLink.log_id,
                                AiopsIncidentLogLink.correlation_type,
                            )
                            .where(
                                AiopsIncidentLogLink.incident_id != valid_id,
                                AiopsIncidentLogLink.log_id.in_(log_chunk),
                            )
                            .order_by(
                                AiopsIncidentLogLink.correlation_score.desc(),
                                AiopsIncidentLogLink.id.desc(),
                            )
                            .limit(MAX_INVESTIGATION_CANDIDATES + 1)
                        ).all()
                        if len(sib_link_rows) > MAX_INVESTIGATION_CANDIDATES:
                            candidate_overflow = True
                            sib_link_rows = sib_link_rows[:MAX_INVESTIGATION_CANDIDATES]
                        for sib_iid, lid, corr_type in sib_link_rows:
                            if not isinstance(sib_iid, str) or not sib_iid.strip():
                                continue
                            clean_sib = sib_iid.strip()
                            sib_is_heur, _ = _classify_log_correlation_type(corr_type)
                            target_was_det = lid in target_det_log_ids
                            if target_was_det and not sib_is_heur:
                                shared_det_logs_by_incident.setdefault(clean_sib, set()).add(lid)
                            else:
                                shared_heur_logs_by_incident.setdefault(clean_sib, set()).add(lid)

                        sib_op_rows = session.execute(
                            select(
                                AiopsAnomalyOperation.incident_id,
                                AiopsAnomalyOperation.anchor_log_id,
                            )
                            .where(
                                AiopsAnomalyOperation.incident_id != valid_id,
                                AiopsAnomalyOperation.anchor_log_id.in_(log_chunk),
                            )
                            .order_by(AiopsAnomalyOperation.id.desc())
                            .limit(MAX_INVESTIGATION_CANDIDATES + 1)
                        ).all()
                        if len(sib_op_rows) > MAX_INVESTIGATION_CANDIDATES:
                            candidate_overflow = True
                            sib_op_rows = sib_op_rows[:MAX_INVESTIGATION_CANDIDATES]
                        for sib_iid, anchor_lid in sib_op_rows:
                            if not isinstance(sib_iid, str) or not sib_iid.strip():
                                continue
                            clean_sib = sib_iid.strip()
                            if anchor_lid in target_det_log_ids:
                                shared_det_logs_by_incident.setdefault(clean_sib, set()).add(anchor_lid)
                            else:
                                shared_heur_logs_by_incident.setdefault(clean_sib, set()).add(anchor_lid)

                # Load bounded window candidates using safe allow-listed column projection
                win_rows = session.execute(
                    select(
                        AiopsIncident.incident_id,
                        inc_ts_select,
                        AiopsIncident.severity,
                        AiopsIncident.status,
                        AiopsIncident.path,
                        AiopsIncident.status_code,
                        AiopsIncident.response_time_ms,
                        AiopsIncident.reconstruction_error,
                        AiopsIncident.threshold,
                        AiopsIncident.top_contributing_features,
                    )
                    .select_from(AiopsIncident)
                    .where(
                        AiopsIncident.incident_id != valid_id,
                        AiopsIncident.timestamp_utc.isnot(None),
                        AiopsIncident.timestamp_utc >= window_start,
                        AiopsIncident.timestamp_utc <= window_end,
                    )
                    .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
                    .limit(MAX_INVESTIGATION_CANDIDATES + 1)
                ).all()

                if len(win_rows) > MAX_INVESTIGATION_CANDIDATES:
                    candidate_overflow = True
                    win_rows = win_rows[:MAX_INVESTIGATION_CANDIDATES]

                win_by_id: dict[str, dict[str, Any]] = {}
                window_candidates: list[dict[str, Any]] = []
                for row in win_rows:
                    norm_c = _normalize_investigation_incident_fields(
                        incident_id=row.incident_id,
                        timestamp_value=row.timestamp_utc,
                        severity=row.severity,
                        status=row.status,
                        path=row.path,
                        status_code=row.status_code,
                        response_time_ms=row.response_time_ms,
                        reconstruction_error=row.reconstruction_error,
                        threshold=row.threshold,
                        top_contributing_features=row.top_contributing_features,
                        ref_now=ref_now,
                    )
                    if norm_c is not None and norm_c["incident_id"] not in win_by_id:
                        win_by_id[norm_c["incident_id"]] = norm_c
                        window_candidates.append(norm_c)

                # Prioritize deterministic siblings first (exact_request_id, then deterministic shared logs)
                # Never pull heuristic-only siblings from outside [window_start, window_end]
                det_req_list = sorted(exact_req_sibling_ids - {valid_id})
                det_log_list = sorted(
                    set(shared_det_logs_by_incident.keys())
                    - exact_req_sibling_ids
                    - {valid_id}
                )
                all_det_priority_ids = [*det_req_list, *det_log_list]
                if len(all_det_priority_ids) > MAX_INVESTIGATION_CANDIDATES:
                    candidate_overflow = True
                prioritized_det_ids = all_det_priority_ids[:MAX_INVESTIGATION_CANDIDATES]

                missing_det_ids = [iid for iid in prioritized_det_ids if iid not in win_by_id]
                det_by_id: dict[str, dict[str, Any]] = {}
                for iid in prioritized_det_ids:
                    if iid in win_by_id:
                        det_by_id[iid] = win_by_id[iid]

                if missing_det_ids:
                    extra_rows = session.execute(
                        select(
                            AiopsIncident.incident_id,
                            inc_ts_select,
                            AiopsIncident.severity,
                            AiopsIncident.status,
                            AiopsIncident.path,
                            AiopsIncident.status_code,
                            AiopsIncident.response_time_ms,
                            AiopsIncident.reconstruction_error,
                            AiopsIncident.threshold,
                            AiopsIncident.top_contributing_features,
                        )
                        .select_from(AiopsIncident)
                        .where(AiopsIncident.incident_id.in_(missing_det_ids))
                        .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
                    ).all()
                    for row in extra_rows:
                        norm_c = _normalize_investigation_incident_fields(
                            incident_id=row.incident_id,
                            timestamp_value=row.timestamp_utc,
                            severity=row.severity,
                            status=row.status,
                            path=row.path,
                            status_code=row.status_code,
                            response_time_ms=row.response_time_ms,
                            reconstruction_error=row.reconstruction_error,
                            threshold=row.threshold,
                            top_contributing_features=row.top_contributing_features,
                            ref_now=ref_now,
                        )
                        if norm_c is not None:
                            det_by_id[norm_c["incident_id"]] = norm_c

                # Merge deterministically while strictly enforcing total candidate_map <= 200
                candidate_map: dict[str, dict[str, Any]] = {}
                for iid in prioritized_det_ids:
                    if iid in det_by_id and len(candidate_map) < MAX_INVESTIGATION_CANDIDATES:
                        candidate_map[iid] = det_by_id[iid]

                for w_cand in window_candidates:
                    wid = w_cand["incident_id"]
                    if wid in candidate_map:
                        continue
                    if len(candidate_map) >= MAX_INVESTIGATION_CANDIDATES:
                        candidate_overflow = True
                        break
                    candidate_map[wid] = w_cand

                all_candidate_list = list(candidate_map.values())
                service_map = _load_pattern_services_sql(
                    session,
                    [valid_id, *candidate_map.keys()],
                )
                target_services = {svc for svc, _ in service_map.get(valid_id, [])}
                target_services.update(
                    sanitize_log_text(str(item["service"]).strip())
                    for item in [*correlated_logs, *trace_logs]
                    if isinstance(item.get("service"), str) and item["service"].strip()
                )

                related_incidents, total_related = _score_related_candidates(
                    target=target_norm,
                    candidates=all_candidate_list,
                    window_start=window_start,
                    window_end=window_end,
                    window_minutes=valid_window,
                    exact_req_sibling_ids=exact_req_sibling_ids,
                    shared_det_logs_by_incident=shared_det_logs_by_incident,
                    shared_heur_logs_by_incident=shared_heur_logs_by_incident,
                    target_services=target_services,
                    service_map=service_map,
                    service_attribution_available=True,
                    related_limit=valid_related_limit,
                )

                cross_service_activity = _build_investigation_cross_service_summary(
                    target_id=valid_id,
                    target_path=target_norm["path"],
                    related_incidents=related_incidents,
                    correlated_logs=correlated_logs,
                    trace_logs=trace_logs,
                    service_map=service_map,
                    service_attribution_available=True,
                )

                evt_ts_select = _select_safe_utc_timestamp(
                    AiopsIncidentEvent.event_timestamp,
                    dialect_name,
                    label="event_timestamp",
                )
                event_rows = session.execute(
                    select(
                        AiopsIncidentEvent.event_id,
                        AiopsIncidentEvent.incident_id,
                        AiopsIncidentEvent.event_type,
                        AiopsIncidentEvent.previous_status,
                        AiopsIncidentEvent.new_status,
                        evt_ts_select,
                        AiopsIncidentEvent.description,
                    )
                    .where(AiopsIncidentEvent.incident_id == valid_id)
                    .order_by(
                        AiopsIncidentEvent.event_timestamp.asc(),
                        AiopsIncidentEvent.id.asc(),
                    )
                ).all()

                serialized_events: list[dict[str, Any]] = []
                for evt_row in event_rows:
                    evt_ts_dt = _parse_optional_strict_utc_dt(evt_row.event_timestamp)
                    if evt_ts_dt is None or evt_ts_dt > ref_now:
                        continue
                    serialized_events.append(
                        {
                            "event_id": evt_row.event_id,
                            "incident_id": evt_row.incident_id,
                            "event_type": evt_row.event_type,
                            "previous_status": evt_row.previous_status,
                            "new_status": evt_row.new_status,
                            "event_timestamp": evt_ts_dt.isoformat(),
                            "description": evt_row.description,
                        }
                    )
                timeline, total_timeline, raw_timeline_truncated = _build_investigation_timeline(
                    target=target_norm,
                    lifecycle_events=serialized_events,
                    correlated_logs=correlated_logs,
                    trace_logs=trace_logs,
                    related_incidents=related_incidents,
                    timeline_limit=valid_timeline_limit,
                    ref_now=ref_now,
                    scrub_request_ids=scrub_tokens,
                )

                effective_timeline_truncated = bool(
                    raw_timeline_truncated
                    or correlated_logs_truncated
                    or trace_logs_truncated
                )
                partial_cov = bool(
                    candidate_overflow
                    or effective_timeline_truncated
                )
                inv_summary = _build_structured_investigation_summary(
                    target=target_norm,
                    storage_mode=dialect_name,
                    service_attribution_available=True,
                    partial_coverage=partial_cov,
                    has_request_id=target_req_id is not None,
                    lifecycle_events_count=len(serialized_events),
                    correlated_logs=correlated_logs,
                    trace_logs=trace_logs,
                    related_incidents=related_incidents,
                    cross_service_activity=cross_service_activity,
                    candidate_overflow=candidate_overflow,
                    timeline_truncated=raw_timeline_truncated,
                    correlated_logs_truncated=correlated_logs_truncated,
                    trace_logs_truncated=trace_logs_truncated,
                )

                return _build_investigation_response(
                    storage_mode=dialect_name,
                    partial_coverage=partial_cov,
                    service_attribution_available=True,
                    target=target_norm,
                    has_request_id=target_req_id is not None,
                    window_minutes=valid_window,
                    window_start=window_start,
                    window_end=window_end,
                    related_limit=valid_related_limit,
                    timeline_limit=valid_timeline_limit,
                    related_incidents=related_incidents,
                    total_related=total_related,
                    cross_service_activity=cross_service_activity,
                    timeline=timeline,
                    total_timeline=total_timeline,
                    correlated_logs_count=len(correlated_logs),
                    trace_logs_count=len(trace_logs),
                    investigation_summary=inv_summary,
                )
        except (IncidentNotFoundError, InvalidIncidentIdError, IncidentDatabaseError):
            raise
        except SQLAlchemyError as exc:
            db_failed = True
            logger.error(
                "AIOps: Investigation database failure; attempting in-memory fallback",
                extra={
                    "event": "incident_investigation_db_error",
                    "context": {
                        "incident_id": valid_id,
                        "error_type": type(exc).__name__,
                    },
                },
            )

    # Bounded memory_fallback implementation using real _fallback_lock & _fallback_history
    with _fallback_lock:
        snapshot = list(reversed(_fallback_history))

    raw_target = next(
        (
            rec
            for rec in snapshot
            if isinstance(rec, dict) and str(rec.get("incident_id") or "").strip() == valid_id
        ),
        None,
    )
    if raw_target is None:
        if db_failed:
            raise IncidentDatabaseError(
                "Persistent incident store is unavailable for incident investigation."
            )
        raise IncidentNotFoundError(f"Incident '{valid_id}' not found.")

    target_fb = _normalize_investigation_incident_fields(
        incident_id=raw_target.get("incident_id"),
        timestamp_value=raw_target.get("timestamp_utc"),
        severity=raw_target.get("severity"),
        status=raw_target.get("status"),
        path=raw_target.get("path"),
        status_code=raw_target.get("status_code"),
        response_time_ms=raw_target.get("response_time_ms"),
        reconstruction_error=raw_target.get("reconstruction_error"),
        threshold=raw_target.get("threshold"),
        top_contributing_features=raw_target.get("top_contributing_features"),
        ref_now=ref_now,
    )
    if target_fb is None:
        raise IncidentDatabaseError(
            f"Target fallback incident '{valid_id}' has missing, invalid, or future timestamp_utc."
        )

    fb_dt = target_fb["timestamp_dt"]
    fb_delta = timedelta(minutes=valid_window)
    fb_start = fb_dt - fb_delta
    fb_end = min(fb_dt + fb_delta, ref_now)
    fb_has_req_id = _sanitize_optional_request_id(raw_target.get("request_id")) is not None

    fb_candidates: list[dict[str, Any]] = []
    for rec in snapshot:
        if not isinstance(rec, dict):
            continue
        norm_c = _normalize_investigation_incident_fields(
            incident_id=rec.get("incident_id"),
            timestamp_value=rec.get("timestamp_utc"),
            severity=rec.get("severity"),
            status=rec.get("status"),
            path=rec.get("path"),
            status_code=rec.get("status_code"),
            response_time_ms=rec.get("response_time_ms"),
            reconstruction_error=rec.get("reconstruction_error"),
            threshold=rec.get("threshold"),
            top_contributing_features=rec.get("top_contributing_features"),
            ref_now=ref_now,
        )
        if norm_c is None or norm_c["incident_id"] == valid_id:
            continue
        if fb_start <= norm_c["timestamp_dt"] <= fb_end:
            fb_candidates.append(norm_c)

    # In memory_fallback, never fabricate deterministic request/service relationships
    fb_related, fb_total_related = _score_related_candidates(
        target=target_fb,
        candidates=fb_candidates[:MAX_INVESTIGATION_CANDIDATES],
        window_start=fb_start,
        window_end=fb_end,
        window_minutes=valid_window,
        exact_req_sibling_ids=set(),
        shared_det_logs_by_incident={},
        shared_heur_logs_by_incident={},
        target_services=set(),
        service_map={},
        service_attribution_available=False,
        related_limit=valid_related_limit,
    )
    fb_scrub = (
        [str(raw_target.get("request_id"))]
        if isinstance(raw_target.get("request_id"), str)
        else []
    )
    fb_timeline, fb_total_timeline, fb_timeline_truncated = _build_investigation_timeline(
        target=target_fb,
        lifecycle_events=[],
        correlated_logs=[],
        trace_logs=[],
        related_incidents=fb_related,
        timeline_limit=valid_timeline_limit,
        ref_now=ref_now,
        scrub_request_ids=fb_scrub,
    )
    fb_summary = _build_structured_investigation_summary(
        target=target_fb,
        storage_mode="memory_fallback",
        service_attribution_available=False,
        partial_coverage=True,
        has_request_id=fb_has_req_id,
        lifecycle_events_count=0,
        correlated_logs=[],
        trace_logs=[],
        related_incidents=fb_related,
        cross_service_activity=[],
        candidate_overflow=False,
        timeline_truncated=fb_timeline_truncated,
    )
    return _build_investigation_response(
        storage_mode="memory_fallback",
        partial_coverage=True,
        service_attribution_available=False,
        target=target_fb,
        has_request_id=fb_has_req_id,
        window_minutes=valid_window,
        window_start=fb_start,
        window_end=fb_end,
        related_limit=valid_related_limit,
        timeline_limit=valid_timeline_limit,
        related_incidents=fb_related,
        total_related=fb_total_related,
        cross_service_activity=[],
        timeline=fb_timeline,
        total_timeline=fb_total_timeline,
        correlated_logs_count=0,
        trace_logs_count=0,
        investigation_summary=fb_summary,
    )


def get_incident_count() -> int:
    """Return total stored incidents in PostgreSQL (or fallback count if DB unavailable)."""
    if _ensure_tables_ready():
        try:
            with _SessionLocal() as session:
                return int(session.execute(select(func.count()).select_from(AiopsIncident)).scalar_one())
        except SQLAlchemyError:
            pass
    with _fallback_lock:
        return len(_fallback_history)


def clear_incident_history() -> None:
    """
    Clear the in-memory fallback buffer (used for test isolation).
    Does NOT delete persistent incidents from PostgreSQL.
    """
    with _fallback_lock:
        _fallback_history.clear()
