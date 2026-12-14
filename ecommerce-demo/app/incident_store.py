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
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload, sessionmaker

from app.database import engine as default_engine
from app.incident_models import (
    AiopsBase,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentRequest,
)
from app.logging.logger import get_logger


logger = get_logger()

MAX_INCIDENTS: int = 100
DEFAULT_SEVERITY: str = "Medium"
VALID_SEVERITIES: tuple[str, ...] = ("Low", "Medium", "High", "Critical")
VALID_STATUSES: tuple[str, ...] = ("Open", "Acknowledged", "Resolved")
ALLOWED_STATUS_TRANSITIONS: dict[str, set[str]] = {
    "Open": {"Acknowledged", "Resolved"},
    "Acknowledged": {"Resolved"},
    "Resolved": set(),
}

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
    cleaned = str(incident_id or "").strip()
    if not _INCIDENT_ID_PATTERN.match(cleaned):
        raise InvalidIncidentIdError(
            "Invalid incident_id format. Expected 3-64 alphanumeric, '-' or '_' characters."
        )
    return cleaned


def validate_status(status: str) -> str:
    """Validate and normalize a lifecycle status string."""
    cleaned = str(status or "").strip()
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


def _serialize_incident(
    incident: AiopsIncident,
    include_events: bool = False,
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

            serialized = _serialize_incident(incident_row)
            if record["request_id"] is not None:
                serialized["request_id"] = record["request_id"]
            return serialized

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
# Read & Lifecycle Update Operations
# ---------------------------------------------------------------------------

def query_incidents(
    limit: int = MAX_INCIDENTS,
    offset: int = 0,
    status: Optional[str] = None,
    severity: Optional[str] = None,
) -> tuple[list[dict], int, str]:
    """
    Retrieve incidents newest-first from PostgreSQL with optional filters
    and bounded pagination.

    Returns (incidents, total_matching_count, storage_mode).
    Falls back to in-memory records if PostgreSQL is unreachable.
    """
    clamped_limit = max(1, min(int(limit), MAX_INCIDENTS))
    safe_offset = max(0, int(offset))

    normalized_status: Optional[str] = None
    if status is not None and status.strip():
        normalized_status = validate_status(status)

    normalized_severity: Optional[str] = None
    if severity is not None and severity.strip():
        cleaned_sev = severity.strip()
        if cleaned_sev not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity '{cleaned_sev}'. Allowed values: {', '.join(VALID_SEVERITIES)}."
            )
        normalized_severity = cleaned_sev

    if _ensure_tables_ready():
        try:
            with _SessionLocal() as session:
                stmt = select(AiopsIncident)
                count_stmt = select(func.count()).select_from(AiopsIncident)

                if normalized_status is not None:
                    stmt = stmt.where(AiopsIncident.status == normalized_status)
                    count_stmt = count_stmt.where(AiopsIncident.status == normalized_status)

                if normalized_severity is not None:
                    stmt = stmt.where(AiopsIncident.severity == normalized_severity)
                    count_stmt = count_stmt.where(AiopsIncident.severity == normalized_severity)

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
                return ([_serialize_incident(r) for r in rows], total_count, "postgresql")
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

    # Degraded-mode fallback
    with _fallback_lock:
        records = list(reversed(_fallback_history))

    if normalized_status is not None:
        records = [r for r in records if r.get("status") == normalized_status]
    if normalized_severity is not None:
        records = [r for r in records if r.get("severity") == normalized_severity]

    total_fallback = len(records)
    return (records[safe_offset : safe_offset + clamped_limit], total_fallback, "memory_fallback")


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
    Fetch a single persistent incident by `incident_id` including its audit events.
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
            return _serialize_incident(row, include_events=True)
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

            return _serialize_incident(updated, include_events=True)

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
