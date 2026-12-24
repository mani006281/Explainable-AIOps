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

import re
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import case, func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload, sessionmaker

from app.database import engine as default_engine
from app.incident_models import (
    AiopsBase,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
)
from app.log_ingestion import (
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
MAX_TRIAGE_SUMMARY_LENGTH: int = 2000
MAX_RESPONSE_ACTION_LENGTH: int = 2000
MAX_OPERATOR_NOTE_LENGTH: int = 500
DEFAULT_ADVISORY_CORRELATED_LOGS_LIMIT: int = 25
MAX_ADVISORY_CORRELATED_LOGS_LIMIT: int = 50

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


def _serialize_incident(
    incident: AiopsIncident,
    include_events: bool = False,
    request_id: Optional[str] = None,
) -> dict:
    payload = {
        "incident_id": incident.incident_id,
        "timestamp_utc": _format_dt(incident.timestamp_utc),
        "updated_at": _format_dt(incident.updated_at),
        "severity": incident.severity,
        "status": incident.status,
        "path": incident.path,
        "status_code": incident.status_code,
        "response_time_ms": round(float(incident.response_time_ms), 2),
        "reconstruction_error": round(float(incident.reconstruction_error), 6),
        "threshold": round(float(incident.threshold), 6),
        "top_contributing_features": incident.top_contributing_features or [],
        "rca_summary": incident.rca_summary,
        "response_action": incident.response_action,
        "request_id": request_id,
        "explanation": EXPLANATION_TEXT,
        "persisted": True,
        "storage_backend": "postgresql",
    }
    if include_events:
        payload["events"] = [_serialize_event(e) for e in (incident.events or [])]
    return payload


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


def _normalize_incident_query_filters(
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    q: Optional[str] = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate and normalize incident query/summary filter arguments."""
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
    norm_q = _validate_incident_search_keyword(q)
    start_dt = parse_iso_utc_timestamp(start_time, param_name="start_time")
    end_dt = parse_iso_utc_timestamp(end_time, param_name="end_time")

    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        raise ValueError("start_time must be earlier than or equal to end_time.")

    normalized = {
        "status": norm_status,
        "severity": norm_severity,
        "start_dt": start_dt,
        "end_dt": end_dt,
        "q": norm_q,
        "q_lower": norm_q.lower() if norm_q is not None else None,
    }
    applied_filters = {
        "status": norm_status,
        "severity": norm_severity,
        "start_time": start_dt.isoformat() if start_dt is not None else None,
        "end_time": end_dt.isoformat() if end_dt is not None else None,
        "q": norm_q,
    }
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
    if isinstance(value, datetime):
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
# Read, Summary & Lifecycle / Triage Update Operations
# ---------------------------------------------------------------------------

def _execute_incident_query(
    *,
    clamped_limit: int,
    safe_offset: int,
    filters: dict[str, Any],
) -> tuple[list[dict], int, str]:
    if _ensure_tables_ready():
        try:
            conditions = _build_sql_incident_conditions(filters)
            with _SessionLocal() as session:
                stmt = select(AiopsIncident)
                count_stmt = select(func.count()).select_from(AiopsIncident)
                if conditions:
                    stmt = stmt.where(*conditions)
                    count_stmt = count_stmt.where(*conditions)

                total_count = int(session.execute(count_stmt).scalar_one())
                rows = (
                    session.execute(
                        stmt.order_by(
                            AiopsIncident.timestamp_utc.desc(),
                            AiopsIncident.id.desc(),
                        )
                        .offset(safe_offset)
                        .limit(clamped_limit)
                    )
                    .scalars()
                    .all()
                )
                req_map = _load_incident_request_ids(
                    session, [r.incident_id for r in rows]
                )
                serialized = [
                    _serialize_incident(r, request_id=req_map.get(r.incident_id))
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
) -> dict[str, Any]:
    """
    Return a paginated incident query envelope including `has_more`, `max_offset`,
    and normalized applied filters while preserving backward-compatible keys.
    """
    safe_limit, safe_offset = validate_incident_pagination(
        limit, offset, strict_limit=True
    )
    filters, applied_filters = _normalize_incident_query_filters(
        status=status,
        severity=severity,
        start_time=start_time,
        end_time=end_time,
        q=q,
    )
    incidents, total_count, storage_mode = _execute_incident_query(
        clamped_limit=safe_limit,
        safe_offset=safe_offset,
        filters=filters,
    )
    return {
        "incident_count": len(incidents),
        "total_count": total_count,
        "limit": safe_limit,
        "offset": safe_offset,
        "has_more": (safe_offset + len(incidents)) < total_count,
        "max_limit": MAX_INCIDENTS,
        "max_offset": MAX_INCIDENT_QUERY_OFFSET,
        "max_capacity": MAX_INCIDENTS,
        "storage_mode": storage_mode,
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

            req_map = _load_incident_request_ids(session, [row.incident_id])
            payload = _serialize_incident(
                row,
                include_events=True,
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
    except (IncidentNotFoundError, InvalidIncidentIdError):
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
