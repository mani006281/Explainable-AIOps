"""
ecommerce-demo/app/log_anomaly_pipeline.py
==========================================
Stage B2: Persistent database-backed log-to-LSTM anomaly detection pipeline.

Connects persisted `aiops_logs` records to Stage A's pure LSTM inference helper
(`anomaly_detection.evaluate_observation_window`) without mutating live
middleware rolling windows, ML artifacts, or existing incident lifecycle rules.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.anomaly_detection import WINDOW_SIZE, evaluate_observation_window
from app.database import engine as default_engine
from app.incident_models import (
    AiopsAnomalyDedupLock,
    AiopsAnomalyOperation,
    AiopsBase,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentRequest,
    AiopsLog,
    AiopsLogInferenceState,
    AiopsLogPipelineCheckpoint,
)
from app.incident_store import (
    _generate_event_id,
    create_incident_record,
    format_top_contributing_features,
)
from app.log_ingestion import correlate_logs_for_incident, sanitize_log_text
from app.logging.logger import get_logger


logger = get_logger()

PIPELINE_NAME: str = "log_lstm_v1"

DEFAULT_AUTO_ANALYZE_INGESTED_LOGS: bool = True
DEFAULT_MAX_STEP_GAP_SECONDS: int = 3600
DEFAULT_MAX_LOG_EVENT_AGE_SECONDS: int = 3600
DEFAULT_STALE_PROCESSING_TTL_SECONDS: int = 120
DEFAULT_MAX_ATTEMPTS: int = 3
DEFAULT_MAX_PERSISTENCE_ATTEMPTS: int = 5
DEFAULT_MAX_WINDOW_REEVALUATIONS: int = 3
DEFAULT_DEDUP_COOLDOWN_SECONDS: int = 300
DEFAULT_PROCESS_BATCH_LIMIT: int = 50

_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{4,64}$")
_CONN_ERROR_TOKENS: tuple[str, ...] = (
    "connection",
    "timeout",
    "timed out",
    "refused",
    "reset",
    "unreachable",
    "brokenpipe",
    "eof",
    "socket",
)
_MONITORING_SOURCES: frozenset[str] = frozenset(
    {"aiops_remediation", "aiops_pipeline"}
)


@dataclass(frozen=True)
class PipelineConfig:
    """Validated runtime configuration for log anomaly processing."""

    auto_analyze_ingested_logs: bool = DEFAULT_AUTO_ANALYZE_INGESTED_LOGS
    max_step_gap_seconds: int = DEFAULT_MAX_STEP_GAP_SECONDS
    max_log_event_age_seconds: int = DEFAULT_MAX_LOG_EVENT_AGE_SECONDS
    stale_processing_ttl_seconds: int = DEFAULT_STALE_PROCESSING_TTL_SECONDS
    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    max_persistence_attempts: int = DEFAULT_MAX_PERSISTENCE_ATTEMPTS
    max_window_reevaluations: int = DEFAULT_MAX_WINDOW_REEVALUATIONS
    dedup_cooldown_seconds: int = DEFAULT_DEDUP_COOLDOWN_SECONDS


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean environment variable {name}={raw!r}.")


def _parse_int_env(
    name: str,
    default: int,
    *,
    min_value: int,
    max_value: Optional[int] = None,
) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip()
    try:
        value = int(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid integer environment variable {name}={raw!r}.") from exc
    if value < min_value:
        raise ValueError(f"Environment variable {name} must be >= {min_value}, got {value}.")
    if max_value is not None and value > max_value:
        raise ValueError(
            f"Environment variable {name} must be <= {max_value}, got {value}."
        )
    return value


def load_pipeline_config() -> PipelineConfig:
    """Load and validate pipeline configuration from environment variables."""
    return PipelineConfig(
        auto_analyze_ingested_logs=_parse_bool_env(
            "AIOPS_AUTO_ANALYZE_LOGS", DEFAULT_AUTO_ANALYZE_INGESTED_LOGS
        ),
        max_step_gap_seconds=_parse_int_env(
            "AIOPS_LOG_MAX_STEP_GAP_SECONDS",
            DEFAULT_MAX_STEP_GAP_SECONDS,
            min_value=1,
        ),
        max_log_event_age_seconds=_parse_int_env(
            "AIOPS_LOG_MAX_EVENT_AGE_SECONDS",
            DEFAULT_MAX_LOG_EVENT_AGE_SECONDS,
            min_value=1,
        ),
        stale_processing_ttl_seconds=_parse_int_env(
            "AIOPS_LOG_STALE_TTL_SECONDS",
            DEFAULT_STALE_PROCESSING_TTL_SECONDS,
            min_value=10,
        ),
        max_attempts=_parse_int_env(
            "AIOPS_LOG_MAX_ATTEMPTS",
            DEFAULT_MAX_ATTEMPTS,
            min_value=1,
            max_value=10,
        ),
        max_persistence_attempts=_parse_int_env(
            "AIOPS_LOG_MAX_PERSISTENCE_ATTEMPTS",
            DEFAULT_MAX_PERSISTENCE_ATTEMPTS,
            min_value=1,
            max_value=20,
        ),
        max_window_reevaluations=_parse_int_env(
            "AIOPS_LOG_MAX_WINDOW_REEVALS",
            DEFAULT_MAX_WINDOW_REEVALUATIONS,
            min_value=0,
            max_value=10,
        ),
        dedup_cooldown_seconds=_parse_int_env(
            "AIOPS_LOG_DEDUP_COOLDOWN_SECONDS",
            DEFAULT_DEDUP_COOLDOWN_SECONDS,
            min_value=0,
        ),
    )


# ---------------------------------------------------------------------------
# Database Engine / Session Binding
# ---------------------------------------------------------------------------

_db_lock = threading.Lock()
_active_engine: Engine = default_engine
_SessionLocal = sessionmaker(
    bind=_active_engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)
_tables_initialized: bool = False


def configure_pipeline_store(custom_engine: Optional[Engine] = None) -> None:
    """Bind the log anomaly pipeline store to a custom SQLAlchemy engine."""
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


def _normalize_utc_dt(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_error_text(exc: Exception) -> str:
    return sanitize_log_text(f"{type(exc).__name__}: {exc}")[:512]


def _ensure_checkpoint_in_session(
    session: Any,
    activated_at_utc: Optional[datetime] = None,
) -> datetime:
    existing = session.execute(
        select(AiopsLogPipelineCheckpoint).where(
            AiopsLogPipelineCheckpoint.pipeline_name == PIPELINE_NAME
        )
    ).scalar_one_or_none()
    if existing is not None:
        return _normalize_utc_dt(existing.activated_at_utc)

    anchor_dt = (
        _normalize_utc_dt(activated_at_utc)
        if activated_at_utc is not None
        else datetime.now(timezone.utc)
    )
    row = AiopsLogPipelineCheckpoint(
        pipeline_name=PIPELINE_NAME,
        activated_at_utc=anchor_dt,
        updated_at=anchor_dt,
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
        session.commit()
        return anchor_dt
    except IntegrityError:
        existing_after = session.execute(
            select(AiopsLogPipelineCheckpoint).where(
                AiopsLogPipelineCheckpoint.pipeline_name == PIPELINE_NAME
            )
        ).scalar_one()
        return _normalize_utc_dt(existing_after.activated_at_utc)


def init_pipeline_store(activated_at_utc: Optional[datetime] = None) -> bool:
    """
    Idempotently create AIOps tables (`checkfirst=True`) and ensure the
    pipeline activation checkpoint row exists.
    """
    global _tables_initialized
    with _db_lock:
        try:
            AiopsBase.metadata.create_all(bind=_active_engine, checkfirst=True)
            with _SessionLocal() as session:
                _ensure_checkpoint_in_session(session, activated_at_utc=activated_at_utc)
            _tables_initialized = True
            return True
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Failed to initialize log anomaly pipeline tables",
                extra={
                    "event": "log_pipeline_init_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )
            return False


def _ensure_pipeline_ready(now_utc: datetime) -> Optional[datetime]:
    """Ensure schema and checkpoint exist; return normalized `activated_at_utc`."""
    if not _tables_initialized:
        if not init_pipeline_store(activated_at_utc=now_utc):
            return None
    try:
        with _SessionLocal() as session:
            return _ensure_checkpoint_in_session(session, activated_at_utc=now_utc)
    except SQLAlchemyError:
        return None


# ---------------------------------------------------------------------------
# Pure Telemetry, Hashing & Identity Helpers
# ---------------------------------------------------------------------------

def _compute_backoff_seconds(attempt: int) -> int:
    return min(300, 15 * (2 ** max(0, int(attempt) - 1)))


def _compute_window_hash(log_ids: Sequence[str]) -> str:
    joined = "|".join(log_ids)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def _build_operation_key(service: str, anchor_log_id: str, window_hash: str) -> str:
    digest = hashlib.sha256(
        f"{service}|{anchor_log_id}|{window_hash}".encode("utf-8")
    ).hexdigest()[:48]
    return f"log_lstm:{digest}"


def _build_dedup_key(service: str, clean_path: str) -> str:
    return f"{service}:{clean_path}"[:320]


def _is_monitoring_log(log_row: AiopsLog) -> bool:
    if (log_row.source or "").strip().lower() in _MONITORING_SOURCES:
        return True
    raw_path = (log_row.path or "").split("?")[0].strip()
    if not raw_path:
        return False
    norm_path = raw_path.rstrip("/") or "/"
    return norm_path == "/aiops" or norm_path.startswith("/aiops/")


def _has_connection_error_signal(log_row: AiopsLog) -> bool:
    if not (log_row.method or "").strip():
        return False
    err_text = " ".join(
        str(part or "").lower()
        for part in (log_row.error_type, log_row.event, log_row.message)
    )
    if any(tok in err_text for tok in _CONN_ERROR_TOKENS):
        return True
    return bool((log_row.error_type or "").strip())


def validate_log_http_telemetry(
    log_row: AiopsLog,
) -> tuple[bool, Optional[tuple[str, Optional[int], float]], Optional[str]]:
    """
    Strictly validate whether an `AiopsLog` row supplies complete HTTP telemetry
    for Stage A's 12-feature mapping without inventing missing values.
    """
    if _is_monitoring_log(log_row):
        return False, None, "monitoring_path"

    raw_path = log_row.path
    if not isinstance(raw_path, str):
        return False, None, "incomplete_telemetry"
    clean_path = raw_path.split("?")[0].strip()
    if (
        not clean_path
        or not clean_path.startswith("/")
        or any(ord(ch) < 32 for ch in clean_path)
    ):
        return False, None, "incomplete_telemetry"

    resp_raw = log_row.response_time_ms
    if resp_raw is None or isinstance(resp_raw, bool):
        return False, None, "incomplete_telemetry"
    try:
        resp_ms = float(resp_raw)
    except (TypeError, ValueError):
        return False, None, "incomplete_telemetry"
    if not math.isfinite(resp_ms) or resp_ms < 0.0:
        return False, None, "incomplete_telemetry"

    status_code = log_row.status_code
    if status_code is not None:
        if isinstance(status_code, bool) or not isinstance(status_code, int):
            return False, None, "incomplete_telemetry"
        if not (100 <= status_code <= 599):
            return False, None, "incomplete_telemetry"
        return True, (clean_path, status_code, resp_ms), None

    # status_code is None: accept ONLY when explicit HTTP connection-error evidence exists
    if _has_connection_error_signal(log_row):
        return True, (clean_path, None, resp_ms), None
    return False, None, "incomplete_telemetry"


def _anchor_has_fault_signal(obs: tuple[str, Optional[int], float]) -> bool:
    _, status_code, resp_ms = obs
    return status_code is None or status_code >= 400 or resp_ms >= 1000.0


def _is_log_within_event_age(log_row: AiopsLog, max_log_event_age_seconds: int) -> bool:
    """Return True if log event time is within allowed age of ingestion time."""
    ingested_ts = _normalize_utc_dt(log_row.ingested_at)
    event_ts = _normalize_utc_dt(log_row.timestamp_utc)
    return (ingested_ts - event_ts).total_seconds() <= max_log_event_age_seconds


# ---------------------------------------------------------------------------
# Discovery & Atomic Claims (Tx 1)
# ---------------------------------------------------------------------------

def _reclaim_stale_processing_claims(
    session: Any,
    now_utc: datetime,
    config: PipelineConfig,
) -> None:
    cutoff = now_utc - timedelta(seconds=config.stale_processing_ttl_seconds)
    stale_rows = (
        session.execute(
            select(AiopsLogInferenceState).where(
                AiopsLogInferenceState.status == "processing",
                AiopsLogInferenceState.claimed_at <= cutoff,
            )
        )
        .scalars()
        .all()
    )
    for row in stale_rows:
        if row.attempt_count >= config.max_attempts:
            session.execute(
                update(AiopsLogInferenceState)
                .where(
                    AiopsLogInferenceState.id == row.id,
                    AiopsLogInferenceState.status == "processing",
                    AiopsLogInferenceState.attempt_count == row.attempt_count,
                )
                .values(
                    status="failed_permanent",
                    processed_at=now_utc,
                    error_message=(
                        row.error_message
                        or "Stale processing claim exceeded max inference attempts."
                    ),
                )
            )
        else:
            session.execute(
                update(AiopsLogInferenceState)
                .where(
                    AiopsLogInferenceState.id == row.id,
                    AiopsLogInferenceState.status == "processing",
                    AiopsLogInferenceState.attempt_count == row.attempt_count,
                )
                .values(
                    status="failed",
                    next_retry_at=now_utc,
                    error_message="Recovered stale processing claim.",
                )
            )
    if stale_rows:
        session.commit()


def _claim_next_candidate(
    now_utc: datetime,
    activated_at_utc: datetime,
    config: PipelineConfig,
) -> Optional[tuple[AiopsLog, bool]]:
    """
    Atomically claim the next candidate log in chronological `(timestamp_utc, id)` order.
    Returns `(log_row, was_reprocess)` or None.
    """
    with _SessionLocal() as session:
        _reclaim_stale_processing_claims(session, now_utc, config)

        # Collect eligible candidate IDs from 3 pools:
        # 1) Unprocessed logs ingested at/after checkpoint
        # 2) Due retryable `failed` rows
        # 3) Flagged `reprocess_requested` rows
        unprocessed = (
            session.execute(
                select(AiopsLog)
                .outerjoin(
                    AiopsLogInferenceState,
                    AiopsLog.log_id == AiopsLogInferenceState.log_id,
                )
                .where(
                    AiopsLogInferenceState.id.is_(None),
                    AiopsLog.ingested_at >= activated_at_utc,
                )
                .order_by(AiopsLog.timestamp_utc.asc(), AiopsLog.id.asc())
                .limit(10)
            )
            .scalars()
            .all()
        )

        retryable = (
            session.execute(
                select(AiopsLog, AiopsLogInferenceState)
                .join(
                    AiopsLogInferenceState,
                    AiopsLog.log_id == AiopsLogInferenceState.log_id,
                )
                .where(
                    AiopsLogInferenceState.status == "failed",
                    AiopsLogInferenceState.attempt_count < config.max_attempts,
                    or_(
                        AiopsLogInferenceState.next_retry_at.is_(None),
                        AiopsLogInferenceState.next_retry_at <= now_utc,
                    ),
                )
                .order_by(AiopsLog.timestamp_utc.asc(), AiopsLog.id.asc())
                .limit(10)
            )
            .all()
        )

        reprocessable = (
            session.execute(
                select(AiopsLog, AiopsLogInferenceState)
                .join(
                    AiopsLogInferenceState,
                    AiopsLog.log_id == AiopsLogInferenceState.log_id,
                )
                .where(
                    AiopsLogInferenceState.reprocess_requested.is_(True),
                    AiopsLogInferenceState.status.in_(
                        ("completed", "insufficient_window")
                    ),
                    AiopsLogInferenceState.reprocess_count
                    < config.max_window_reevaluations,
                )
                .order_by(AiopsLog.timestamp_utc.asc(), AiopsLog.id.asc())
                .limit(10)
            )
            .all()
        )

        # Merge deterministically by (timestamp_utc, id)
        candidates: list[tuple[datetime, int, str, AiopsLog, Optional[AiopsLogInferenceState]]] = []
        for log_row in unprocessed:
            candidates.append(
                (_normalize_utc_dt(log_row.timestamp_utc), log_row.id, "new", log_row, None)
            )
        for log_row, state_row in retryable:
            candidates.append(
                (_normalize_utc_dt(log_row.timestamp_utc), log_row.id, "retry", log_row, state_row)
            )
        for log_row, state_row in reprocessable:
            candidates.append(
                (_normalize_utc_dt(log_row.timestamp_utc), log_row.id, "reprocess", log_row, state_row)
            )

        candidates.sort(key=lambda item: (item[0], item[1]))

        for _, _, kind, log_row, state_row in candidates:
            if kind == "new":
                claim = AiopsLogInferenceState(
                    log_id=log_row.log_id,
                    service=log_row.service,
                    status="processing",
                    attempt_count=1,
                    persistence_attempts=0,
                    reprocess_count=0,
                    reprocess_requested=False,
                    claimed_at=now_utc,
                )
                try:
                    with session.begin_nested():
                        session.add(claim)
                        session.flush()
                    session.commit()
                    return log_row, False
                except IntegrityError:
                    continue

            if kind == "retry" and state_row is not None:
                res = session.execute(
                    update(AiopsLogInferenceState)
                    .where(
                        AiopsLogInferenceState.id == state_row.id,
                        AiopsLogInferenceState.status == "failed",
                        AiopsLogInferenceState.attempt_count == state_row.attempt_count,
                    )
                    .values(
                        status="processing",
                        attempt_count=state_row.attempt_count + 1,
                        claimed_at=now_utc,
                        next_retry_at=None,
                    )
                )
                if res.rowcount == 1:
                    session.commit()
                    return log_row, False
                session.rollback()

            if kind == "reprocess" and state_row is not None:
                res = session.execute(
                    update(AiopsLogInferenceState)
                    .where(
                        AiopsLogInferenceState.id == state_row.id,
                        AiopsLogInferenceState.status == state_row.status,
                        AiopsLogInferenceState.reprocess_requested.is_(True),
                        AiopsLogInferenceState.reprocess_count == state_row.reprocess_count,
                    )
                    .values(
                        status="processing",
                        reprocess_requested=False,
                        reprocess_count=state_row.reprocess_count + 1,
                        claimed_at=now_utc,
                    )
                )
                if res.rowcount == 1:
                    session.commit()
                    return log_row, True
                session.rollback()

    return None


# ---------------------------------------------------------------------------
# Eligibility, Out-of-Order Marking & Chronological Window Builder (Tx 2)
# ---------------------------------------------------------------------------

def _mark_out_of_order_successors(
    session: Any,
    anchor_log: AiopsLog,
    activated_at_utc: datetime,
    config: PipelineConfig,
) -> int:
    """
    When eligible log `anchor_log` arrives before already-processed logs in the
    same service, flag up to `WINDOW_SIZE - 1` (9) eligible successors for
    bounded re-evaluation.
    """
    if config.max_window_reevaluations <= 0:
        return 0

    anchor_ts = anchor_log.timestamp_utc
    activated_dt = _normalize_utc_dt(activated_at_utc)
    candidate_rows = (
        session.execute(
            select(AiopsLog)
            .where(
                AiopsLog.service == anchor_log.service,
                AiopsLog.ingested_at >= activated_dt,
                or_(
                    AiopsLog.timestamp_utc > anchor_ts,
                    and_(
                        AiopsLog.timestamp_utc == anchor_ts,
                        AiopsLog.id > anchor_log.id,
                    ),
                ),
            )
            .order_by(AiopsLog.timestamp_utc.asc(), AiopsLog.id.asc())
            .limit(WINDOW_SIZE * 5)
        )
        .scalars()
        .all()
    )

    eligible_successor_ids: list[str] = []
    for cand in candidate_rows:
        if not _is_log_within_event_age(cand, config.max_log_event_age_seconds):
            continue
        ok, _, _ = validate_log_http_telemetry(cand)
        if not ok:
            continue
        eligible_successor_ids.append(cand.log_id)
        if len(eligible_successor_ids) >= (WINDOW_SIZE - 1):
            break

    if not eligible_successor_ids:
        return 0

    res = session.execute(
        update(AiopsLogInferenceState)
        .where(
            AiopsLogInferenceState.log_id.in_(eligible_successor_ids),
            AiopsLogInferenceState.status.in_(("completed", "insufficient_window")),
            AiopsLogInferenceState.reprocess_count < config.max_window_reevaluations,
        )
        .values(reprocess_requested=True)
    )
    return int(res.rowcount or 0)


def _is_duplicate_request_log(session: Any, anchor_log: AiopsLog, obs: tuple[str, Optional[int], float]) -> bool:
    """Detect exact duplicate HTTP ingestion payloads with identical `request_id`."""
    req_id = (anchor_log.request_id or "").strip()
    if not req_id:
        return False

    clean_path, status_code, resp_ms = obs
    earlier_rows = (
        session.execute(
            select(AiopsLog, AiopsLogInferenceState)
            .join(
                AiopsLogInferenceState,
                AiopsLog.log_id == AiopsLogInferenceState.log_id,
            )
            .where(
                AiopsLog.service == anchor_log.service,
                AiopsLog.request_id == req_id,
                AiopsLog.log_id != anchor_log.log_id,
                AiopsLogInferenceState.status.in_(
                    ("completed", "insufficient_window", "inference_recorded", "processing")
                ),
                or_(
                    AiopsLog.timestamp_utc < anchor_log.timestamp_utc,
                    and_(
                        AiopsLog.timestamp_utc == anchor_log.timestamp_utc,
                        AiopsLog.id < anchor_log.id,
                    ),
                ),
            )
            .limit(10)
        )
        .all()
    )

    anchor_ts = _normalize_utc_dt(anchor_log.timestamp_utc)
    for other_log, _ in earlier_rows:
        other_path = (other_log.path or "").split("?")[0].strip()
        other_rt = float(other_log.response_time_ms) if other_log.response_time_ms is not None else None
        if (
            _normalize_utc_dt(other_log.timestamp_utc) == anchor_ts
            and other_path == clean_path
            and other_log.status_code == status_code
            and other_rt == resp_ms
        ):
            return True
    return False


def _prepare_window_tx2(
    anchor_log: AiopsLog,
    *,
    activated_at_utc: datetime,
    was_reprocess: bool,
    now_utc: datetime,
    config: PipelineConfig,
) -> dict[str, Any]:
    """
    Tx 2: Validate eligibility, mark out-of-order successors, construct exact
    10-step per-service chronological window, and check unchanged `window_hash`.
    """
    activated_dt = _normalize_utc_dt(activated_at_utc)

    with _SessionLocal() as session:
        state_row = session.execute(
            select(AiopsLogInferenceState).where(
                AiopsLogInferenceState.log_id == anchor_log.log_id
            )
        ).scalar_one()

        prior_had_incident = state_row.incident_id is not None

        ok, anchor_obs, skip_reason = validate_log_http_telemetry(anchor_log)
        if not ok or anchor_obs is None:
            state_row.status = "skipped"
            state_row.skip_reason = skip_reason or "incomplete_telemetry"
            state_row.processed_at = now_utc
            state_row.last_evaluated_at = now_utc
            session.commit()
            return {"outcome": "skipped", "skip_reason": state_row.skip_reason}

        anchor_ts = _normalize_utc_dt(anchor_log.timestamp_utc)
        ingested_ts = _normalize_utc_dt(anchor_log.ingested_at)
        if (
            ingested_ts < activated_dt
            or (ingested_ts - anchor_ts).total_seconds() > config.max_log_event_age_seconds
        ):
            state_row.status = "skipped"
            state_row.skip_reason = "historical_log"
            state_row.processed_at = now_utc
            state_row.last_evaluated_at = now_utc
            session.commit()
            return {"outcome": "skipped", "skip_reason": "historical_log"}

        if not was_reprocess and _is_duplicate_request_log(session, anchor_log, anchor_obs):
            state_row.status = "skipped"
            state_row.skip_reason = "duplicate_log"
            state_row.processed_at = now_utc
            state_row.last_evaluated_at = now_utc
            session.commit()
            return {"outcome": "skipped", "skip_reason": "duplicate_log"}

        # Mark affected successors when an older event-time log arrives
        if not was_reprocess:
            _mark_out_of_order_successors(session, anchor_log, activated_dt, config)

        # Fetch preceding eligible post-activation HTTP logs for the same service
        raw_predecessors = (
            session.execute(
                select(AiopsLog)
                .where(
                    AiopsLog.service == anchor_log.service,
                    AiopsLog.ingested_at >= activated_dt,
                    or_(
                        AiopsLog.timestamp_utc < anchor_log.timestamp_utc,
                        and_(
                            AiopsLog.timestamp_utc == anchor_log.timestamp_utc,
                            AiopsLog.id < anchor_log.id,
                        ),
                    ),
                )
                .order_by(AiopsLog.timestamp_utc.desc(), AiopsLog.id.desc())
                .limit(WINDOW_SIZE * 10)
            )
            .scalars()
            .all()
        )

        valid_predecessors: list[tuple[AiopsLog, tuple[str, Optional[int], float]]] = []
        for pred in raw_predecessors:
            if not _is_log_within_event_age(pred, config.max_log_event_age_seconds):
                continue
            pred_ok, pred_obs, _ = validate_log_http_telemetry(pred)
            if not pred_ok or pred_obs is None:
                continue
            valid_predecessors.append((pred, pred_obs))
            if len(valid_predecessors) >= (WINDOW_SIZE - 1):
                break

        if len(valid_predecessors) < (WINDOW_SIZE - 1):
            state_row.status = "insufficient_window"
            state_row.skip_reason = "insufficient_observations"
            state_row.processed_at = now_utc
            state_row.last_evaluated_at = now_utc
            session.commit()
            return {"outcome": "insufficient_window"}

        ordered_items = list(reversed(valid_predecessors)) + [(anchor_log, anchor_obs)]

        # Check consecutive event-time step gaps
        for idx in range(len(ordered_items) - 1):
            t_curr = _normalize_utc_dt(ordered_items[idx][0].timestamp_utc)
            t_next = _normalize_utc_dt(ordered_items[idx + 1][0].timestamp_utc)
            if (t_next - t_curr).total_seconds() > config.max_step_gap_seconds:
                state_row.status = "skipped"
                state_row.skip_reason = "window_gap"
                state_row.processed_at = now_utc
                state_row.last_evaluated_at = now_utc
                session.commit()
                return {"outcome": "skipped", "skip_reason": "window_gap"}

        window_log_ids = [item[0].log_id for item in ordered_items]
        new_window_hash = _compute_window_hash(window_log_ids)

        if was_reprocess and state_row.window_hash == new_window_hash:
            state_row.status = "completed"
            state_row.last_reeval_outcome = "unchanged_hash"
            state_row.last_evaluated_at = now_utc
            session.commit()
            return {
                "outcome": "unchanged_hash",
                "prior_had_incident": prior_had_incident,
            }

        observations = [item[1] for item in ordered_items]
        predecessor_ids = window_log_ids[:-1]

        session.commit()
        return {
            "outcome": "ready",
            "observations": observations,
            "anchor_obs": anchor_obs,
            "window_hash": new_window_hash,
            "predecessor_ids": predecessor_ids,
            "prior_had_incident": prior_had_incident,
        }


# ---------------------------------------------------------------------------
# Inference Outcome Persistence (Tx 3)
# ---------------------------------------------------------------------------

def _record_inference_failure_tx3(
    log_id: str,
    error_message: str,
    now_utc: datetime,
    config: PipelineConfig,
) -> str:
    with _SessionLocal() as session:
        state_row = session.execute(
            select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_id)
        ).scalar_one()

        safe_err = sanitize_log_text(error_message)[:512]
        if state_row.attempt_count >= config.max_attempts:
            state_row.status = "failed_permanent"
            state_row.processed_at = now_utc
            state_row.next_retry_at = None
        else:
            backoff = _compute_backoff_seconds(state_row.attempt_count)
            state_row.status = "failed"
            state_row.next_retry_at = now_utc + timedelta(seconds=backoff)

        state_row.error_message = safe_err
        state_row.last_evaluated_at = now_utc
        session.commit()
        return state_row.status


def _record_normal_result_tx3(
    log_id: str,
    *,
    mse: float,
    threshold: float,
    window_hash: str,
    was_reprocess: bool,
    now_utc: datetime,
) -> None:
    with _SessionLocal() as session:
        state_row = session.execute(
            select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_id)
        ).scalar_one()

        # Preserve historical initial_incident_id and incident_id on re-evaluation
        if (was_reprocess or state_row.reprocess_count > 0) and state_row.incident_id is not None:
            state_row.last_reeval_outcome = "cleared_on_reeval"

        state_row.status = "completed"
        state_row.is_anomaly = False
        state_row.reconstruction_error = round(float(mse), 6)
        state_row.threshold = round(float(threshold), 6)
        state_row.window_hash = window_hash
        state_row.error_message = None
        state_row.processed_at = now_utc
        state_row.last_evaluated_at = now_utc
        if state_row.incident_id is None:
            state_row.correlation_status = "not_applicable"
        session.commit()


def _record_anomaly_inference_tx3(
    anchor_log: AiopsLog,
    *,
    anchor_obs: tuple[str, Optional[int], float],
    mse: float,
    threshold: float,
    per_feature_errors: Optional[list[dict]],
    window_hash: str,
    now_utc: datetime,
) -> tuple[str, str]:
    clean_path, _, _ = anchor_obs
    dedup_key = _build_dedup_key(anchor_log.service, clean_path)
    operation_key = _build_operation_key(anchor_log.service, anchor_log.log_id, window_hash)
    top_features = format_top_contributing_features(per_feature_errors, top_n=3)

    with _SessionLocal() as session:
        state_row = session.execute(
            select(AiopsLogInferenceState).where(
                AiopsLogInferenceState.log_id == anchor_log.log_id
            )
        ).scalar_one()

        state_row.status = "inference_recorded"
        state_row.is_anomaly = True
        state_row.reconstruction_error = round(float(mse), 6)
        state_row.threshold = round(float(threshold), 6)
        state_row.top_features_json = top_features
        state_row.window_hash = window_hash
        state_row.dedup_key = dedup_key
        state_row.operation_key = operation_key
        state_row.error_message = None
        state_row.inference_completed_at = now_utc
        state_row.last_evaluated_at = now_utc
        session.commit()

    return dedup_key, operation_key


# ---------------------------------------------------------------------------
# Deduplication Lock & Atomic Incident Persistence (Tx 4)
# ---------------------------------------------------------------------------

def _acquire_dedup_lock(
    session: Any,
    dedup_key: str,
    now_utc: datetime,
) -> AiopsAnomalyDedupLock:
    """
    Acquire a transaction-scoped serialization lock for `dedup_key`.
    Uses `SELECT ... FOR UPDATE` on PostgreSQL and immediate write-lock
    promotion on SQLite (`UPDATE` before any `SELECT`), handling initial-row
    creation races via `begin_nested()` savepoints.
    """
    dialect_name = session.bind.dialect.name if session.bind is not None else ""

    if dialect_name == "postgresql":
        session.execute(text("SET LOCAL lock_timeout = '5000ms'"))
        session.execute(text("SET LOCAL statement_timeout = '10000ms'"))

        lock_row = session.execute(
            select(AiopsAnomalyDedupLock)
            .where(AiopsAnomalyDedupLock.dedup_key == dedup_key)
            .with_for_update()
        ).scalar_one_or_none()
        if lock_row is not None:
            return lock_row

        try:
            with session.begin_nested():
                lock_row = AiopsAnomalyDedupLock(
                    dedup_key=dedup_key,
                    created_at=now_utc,
                    updated_at=now_utc,
                )
                session.add(lock_row)
                session.flush()
        except IntegrityError:
            pass

        return session.execute(
            select(AiopsAnomalyDedupLock)
            .where(AiopsAnomalyDedupLock.dedup_key == dedup_key)
            .with_for_update()
        ).scalar_one()

    # SQLite & generic dialects: acquire RESERVED write lock before any SELECT
    # (when combined with WAL + BEGIN IMMEDIATE hook, serializes writers cleanly).
    res = session.execute(
        update(AiopsAnomalyDedupLock)
        .where(AiopsAnomalyDedupLock.dedup_key == dedup_key)
        .values(updated_at=now_utc)
    )
    if res.rowcount == 0:
        try:
            with session.begin_nested():
                session.add(
                    AiopsAnomalyDedupLock(
                        dedup_key=dedup_key,
                        created_at=now_utc,
                        updated_at=now_utc,
                    )
                )
                session.flush()
        except IntegrityError:
            pass

    return session.execute(
        select(AiopsAnomalyDedupLock).where(
            AiopsAnomalyDedupLock.dedup_key == dedup_key
        )
    ).scalar_one()


def _resolve_dedup_target(
    session: Any,
    *,
    anchor_log: AiopsLog,
    state_row: AiopsLogInferenceState,
    dedup_key: str,
    operation_key: str,
    predecessor_ids: Sequence[str],
    config: PipelineConfig,
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Determine whether an anomaly must reuse an existing incident or create a new
    `Open` incident.

    Returns `(existing_incident_id, skip_reason, reeval_outcome)`:
    - `(inc_id, reason, reeval)` -> suppress creating a new incident
    - `(None, None, reeval)` -> create a new `Open` incident
    """
    anchor_ts = _normalize_utc_dt(anchor_log.timestamp_utc)
    clean_path = (anchor_log.path or "").split("?")[0].strip()
    resp_ms = float(anchor_log.response_time_ms or 0.0)
    fault_signal = _anchor_has_fault_signal((clean_path, anchor_log.status_code, resp_ms))

    # 1. Deterministic idempotency check
    op_row = session.execute(
        select(AiopsAnomalyOperation).where(
            AiopsAnomalyOperation.operation_key == operation_key
        )
    ).scalar_one_or_none()
    if op_row is not None:
        return op_row.incident_id, "operation_idempotent", "retained_active"

    # 2. Case A — Active Open/Acknowledged incident for this dedup_key
    active_inc = session.execute(
        select(AiopsIncident)
        .join(
            AiopsAnomalyOperation,
            AiopsIncident.incident_id == AiopsAnomalyOperation.incident_id,
        )
        .where(
            AiopsAnomalyOperation.dedup_key == dedup_key,
            AiopsIncident.status.in_(("Open", "Acknowledged")),
        )
        .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    if active_inc is not None:
        return active_inc.incident_id, "active_incident_exists", "retained_active"

    # 3. Case B — Sliding-window echo suppression on non-fault anchor logs
    if not fault_signal and predecessor_ids:
        pred_matches = session.execute(
            select(AiopsLog, AiopsIncident)
            .join(
                AiopsLogInferenceState,
                AiopsLog.log_id == AiopsLogInferenceState.log_id,
            )
            .join(
                AiopsIncident,
                AiopsLogInferenceState.incident_id == AiopsIncident.incident_id,
            )
            .where(AiopsLog.log_id.in_(list(predecessor_ids)))
            .order_by(AiopsLog.timestamp_utc.desc(), AiopsLog.id.desc())
        ).all()
        for pred_log, pred_inc in pred_matches:
            if pred_inc.status in ("Open", "Acknowledged") or (
                _normalize_utc_dt(pred_log.timestamp_utc) <= _normalize_utc_dt(pred_inc.updated_at)
            ):
                return pred_inc.incident_id, "sliding_window_echo", "retained_active"

    # 4. Case C — Pre-resolution boundary & cooldown check against latest dedup_key incident
    last_inc = session.execute(
        select(AiopsIncident)
        .join(
            AiopsAnomalyOperation,
            AiopsIncident.incident_id == AiopsAnomalyOperation.incident_id,
        )
        .where(AiopsAnomalyOperation.dedup_key == dedup_key)
        .order_by(AiopsIncident.timestamp_utc.desc(), AiopsIncident.id.desc())
        .limit(1)
    ).scalar_one_or_none()

    if last_inc is not None:
        if last_inc.status == "Resolved":
            resolved_at = _normalize_utc_dt(last_inc.updated_at)
            if anchor_ts <= resolved_at:
                return (
                    last_inc.incident_id,
                    "pre_resolution_event",
                    "pre_resolution_suppressed",
                )
            elapsed_since_resolve = (anchor_ts - resolved_at).total_seconds()
            if not fault_signal and elapsed_since_resolve < config.dedup_cooldown_seconds:
                return (
                    last_inc.incident_id,
                    "post_resolution_cooldown",
                    "retained_active",
                )
        else:
            elapsed = (anchor_ts - _normalize_utc_dt(last_inc.timestamp_utc)).total_seconds()
            if elapsed < config.dedup_cooldown_seconds:
                return last_inc.incident_id, "dedup_cooldown", "retained_active"

    # Also protect Resolved boundary if this state row was previously linked directly
    if state_row.incident_id is not None:
        prev_linked = session.execute(
            select(AiopsIncident).where(
                AiopsIncident.incident_id == state_row.incident_id
            )
        ).scalar_one_or_none()
        if prev_linked is not None and prev_linked.status == "Resolved":
            if anchor_ts <= _normalize_utc_dt(prev_linked.updated_at):
                return (
                    prev_linked.incident_id,
                    "pre_resolution_event",
                    "pre_resolution_suppressed",
                )

    reeval_label = "new_incident_created" if state_row.reprocess_count > 0 else None
    return None, None, reeval_label


def _build_predecessor_ids_for_recovery(
    session: Any,
    anchor_log: AiopsLog,
    activated_at_utc: datetime,
    config: PipelineConfig,
) -> list[str]:
    """Reconstruct up to 9 preceding eligible post-activation log IDs for crash recovery Tx 4."""
    activated_dt = _normalize_utc_dt(activated_at_utc)
    raw_preds = (
        session.execute(
            select(AiopsLog)
            .where(
                AiopsLog.service == anchor_log.service,
                AiopsLog.ingested_at >= activated_dt,
                or_(
                    AiopsLog.timestamp_utc < anchor_log.timestamp_utc,
                    and_(
                        AiopsLog.timestamp_utc == anchor_log.timestamp_utc,
                        AiopsLog.id < anchor_log.id,
                    ),
                ),
            )
            .order_by(AiopsLog.timestamp_utc.desc(), AiopsLog.id.desc())
            .limit(WINDOW_SIZE * 10)
        )
        .scalars()
        .all()
    )
    ids: list[str] = []
    for cand in raw_preds:
        if not _is_log_within_event_age(cand, config.max_log_event_age_seconds):
            continue
        ok, _, _ = validate_log_http_telemetry(cand)
        if not ok:
            continue
        ids.append(cand.log_id)
        if len(ids) >= (WINDOW_SIZE - 1):
            break
    ids.reverse()
    return ids


def _persist_anomaly_outcome_tx4(
    log_id: str,
    *,
    predecessor_ids: Optional[Sequence[str]],
    activated_at_utc: Optional[datetime] = None,
    now_utc: datetime,
    config: PipelineConfig,
) -> dict[str, Any]:
    """
    Tx 4: Single atomic transaction handling deduplication locking, active/echo/
    cooldown checks, optional incident + audit event + request mapping + operation
    creation, and `AiopsLogInferenceState` finalization.
    """
    try:
        with _SessionLocal() as session:
            state_row = session.execute(
                select(AiopsLogInferenceState).where(
                    AiopsLogInferenceState.log_id == log_id
                )
            ).scalar_one_or_none()
            if state_row is None or state_row.status != "inference_recorded":
                return {"outcome": "noop", "incident_id": None, "created": False}

            anchor_log = session.execute(
                select(AiopsLog).where(AiopsLog.log_id == log_id)
            ).scalar_one()

            clean_path = (anchor_log.path or "").split("?")[0].strip() or "/"
            dedup_key = state_row.dedup_key or _build_dedup_key(
                anchor_log.service, clean_path
            )
            window_hash = state_row.window_hash or _compute_window_hash([log_id])
            operation_key = state_row.operation_key or _build_operation_key(
                anchor_log.service, log_id, window_hash
            )

            lock_row = _acquire_dedup_lock(session, dedup_key, now_utc)

            if predecessor_ids is not None:
                pred_ids = list(predecessor_ids)
            else:
                effective_activated = (
                    _normalize_utc_dt(activated_at_utc)
                    if activated_at_utc is not None
                    else _ensure_checkpoint_in_session(session, activated_at_utc=now_utc)
                )
                pred_ids = _build_predecessor_ids_for_recovery(
                    session, anchor_log, effective_activated, config
                )

            existing_inc_id, skip_reason, reeval_outcome = _resolve_dedup_target(
                session,
                anchor_log=anchor_log,
                state_row=state_row,
                dedup_key=dedup_key,
                operation_key=operation_key,
                predecessor_ids=pred_ids,
                config=config,
            )

            if existing_inc_id is not None:
                state_row.status = "completed"
                state_row.deduplicated = True
                state_row.skip_reason = skip_reason
                if state_row.initial_incident_id is None:
                    state_row.initial_incident_id = existing_inc_id
                state_row.incident_id = existing_inc_id
                state_row.correlation_status = "not_applicable"
                state_row.error_message = None
                state_row.processed_at = now_utc
                if reeval_outcome and state_row.reprocess_count > 0:
                    state_row.last_reeval_outcome = reeval_outcome
                session.commit()
                return {
                    "outcome": "deduplicated",
                    "incident_id": existing_inc_id,
                    "created": False,
                }

            # Create new Open incident atomically inside this single transaction
            top_feats_raw = state_row.top_features_json or []
            per_feat_input = [
                {
                    "feature": item.get("feature", "unknown"),
                    "mse": item.get("reconstruction_error", 0.0),
                }
                for item in top_feats_raw
                if isinstance(item, dict)
            ]
            req_id_clean = (
                anchor_log.request_id.strip()
                if isinstance(anchor_log.request_id, str)
                and _REQUEST_ID_PATTERN.match(anchor_log.request_id.strip())
                else None
            )

            record = create_incident_record(
                path=clean_path,
                status_code=anchor_log.status_code,
                response_time_ms=float(anchor_log.response_time_ms or 0.0),
                reconstruction_error=float(state_row.reconstruction_error or 0.0),
                threshold=float(state_row.threshold or 0.0),
                per_feature_errors=per_feat_input,
                request_id=req_id_clean,
            )

            anchor_ts = _normalize_utc_dt(anchor_log.timestamp_utc)
            new_inc_id = record["incident_id"]

            incident_row = AiopsIncident(
                incident_id=new_inc_id,
                timestamp_utc=anchor_ts,
                updated_at=now_utc,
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
                incident_id=new_inc_id,
                event_type="incident_created",
                previous_status=None,
                new_status="Open",
                event_timestamp=anchor_ts,
                description=(
                    f"Anomaly detected from structured logs for service "
                    f"'{anchor_log.service}' on {record['path']} "
                    f"(status={record['status_code']}, "
                    f"error={record['reconstruction_error']}, "
                    f"threshold={record['threshold']})."
                ),
            )
            op_row = AiopsAnomalyOperation(
                operation_key=operation_key,
                anchor_log_id=anchor_log.log_id,
                service=anchor_log.service,
                dedup_key=dedup_key,
                window_hash=window_hash,
                incident_id=new_inc_id,
                created_at=now_utc,
            )

            session.add(incident_row)
            session.flush()
            session.add(event_row)
            if record["request_id"] is not None:
                session.add(
                    AiopsIncidentRequest(
                        incident_id=new_inc_id,
                        request_id=record["request_id"],
                        created_at=now_utc,
                    )
                )
            session.add(op_row)

            lock_row.last_incident_id = new_inc_id
            lock_row.updated_at = now_utc

            state_row.status = "completed"
            state_row.deduplicated = False
            state_row.skip_reason = None
            if state_row.initial_incident_id is None:
                state_row.initial_incident_id = new_inc_id
            state_row.incident_id = new_inc_id
            state_row.correlation_status = "pending"
            state_row.error_message = None
            state_row.processed_at = now_utc
            if reeval_outcome:
                state_row.last_reeval_outcome = reeval_outcome

            session.commit()
            return {
                "outcome": "created",
                "incident_id": new_inc_id,
                "created": True,
            }

    except (IntegrityError, OperationalError, DBAPIError, SQLAlchemyError) as exc:
        logger.error(
            "AIOps: Error during atomic anomaly incident persistence",
            extra={
                "event": "log_pipeline_persistence_error",
                "context": {
                    "log_id": log_id,
                    "error_type": type(exc).__name__,
                },
            },
        )
        _record_persistence_failure(log_id, exc, now_utc, config)
        return {"outcome": "persistence_failed", "incident_id": None, "created": False}


def _record_persistence_failure(
    log_id: str,
    exc: Exception,
    now_utc: datetime,
    config: PipelineConfig,
) -> None:
    """Safely update persistence retry counters without losing durable inference state."""
    safe_err = _safe_error_text(exc)
    try:
        with _SessionLocal() as session:
            state_row = session.execute(
                select(AiopsLogInferenceState).where(
                    AiopsLogInferenceState.log_id == log_id
                )
            ).scalar_one_or_none()
            if state_row is None or state_row.status != "inference_recorded":
                return

            next_attempts = state_row.persistence_attempts + 1
            state_row.persistence_attempts = next_attempts
            state_row.error_message = safe_err
            if next_attempts >= config.max_persistence_attempts:
                state_row.status = "failed_permanent"
                state_row.processed_at = now_utc
                state_row.next_retry_at = None
            else:
                backoff = _compute_backoff_seconds(next_attempts)
                state_row.next_retry_at = now_utc + timedelta(seconds=backoff)
            session.commit()
    except SQLAlchemyError:
        pass


# ---------------------------------------------------------------------------
# Best-Effort Post-Commit Correlation (Tx 5)
# ---------------------------------------------------------------------------

def _run_post_commit_correlation(log_id: str, incident_id: str) -> bool:
    """Run log correlation AFTER Tx 4 commits so locks are never held across sessions."""
    corr_status = "failed"
    try:
        correlate_logs_for_incident(incident_id, persist_links=True)
        corr_status = "completed"
    except Exception as exc:
        logger.warning(
            "AIOps: Post-commit log correlation failed; marked for recovery",
            extra={
                "event": "log_pipeline_correlation_error",
                "context": {
                    "log_id": log_id,
                    "incident_id": incident_id,
                    "error_type": type(exc).__name__,
                },
            },
        )

    try:
        with _SessionLocal() as session:
            session.execute(
                update(AiopsLogInferenceState)
                .where(
                    AiopsLogInferenceState.log_id == log_id,
                    AiopsLogInferenceState.status == "completed",
                )
                .values(correlation_status=corr_status)
            )
            session.commit()
    except SQLAlchemyError:
        return False
    return corr_status == "completed"


def _recover_pending_correlations(now_utc: datetime, limit: int = 20) -> int:
    recovered = 0
    try:
        with _SessionLocal() as session:
            pending_rows = session.execute(
                select(
                    AiopsLogInferenceState.log_id,
                    AiopsLogInferenceState.incident_id,
                )
                .where(
                    AiopsLogInferenceState.status == "completed",
                    AiopsLogInferenceState.correlation_status == "pending",
                    AiopsLogInferenceState.incident_id.is_not(None),
                )
                .limit(limit)
            ).all()
    except SQLAlchemyError:
        return 0

    for lid, inc_id in pending_rows:
        if inc_id and _run_post_commit_correlation(lid, inc_id):
            recovered += 1
    _ = now_utc
    return recovered


def _recover_pending_persistence(
    now_utc: datetime,
    config: PipelineConfig,
    *,
    activated_at_utc: Optional[datetime] = None,
    limit: int = 20,
) -> tuple[int, int, int, int]:
    """
    Recover rows in `status == 'inference_recorded'` directly into Tx 4 without
    re-running TensorFlow and independent of inference `attempt_count`.
    Returns `(recovered_count, created_count, dedup_count, perm_failed_count)`.
    """
    recovered = 0
    created = 0
    dedup = 0
    perm_failed = 0

    try:
        with _SessionLocal() as session:
            due_rows = (
                session.execute(
                    select(AiopsLogInferenceState)
                    .where(
                        AiopsLogInferenceState.status == "inference_recorded",
                        AiopsLogInferenceState.persistence_attempts
                        < config.max_persistence_attempts,
                        or_(
                            AiopsLogInferenceState.next_retry_at.is_(None),
                            AiopsLogInferenceState.next_retry_at <= now_utc,
                        ),
                    )
                    .order_by(AiopsLogInferenceState.id.asc())
                    .limit(limit)
                )
                .scalars()
                .all()
            )
    except SQLAlchemyError:
        return 0, 0, 0, 0

    for row in due_rows:
        res = _persist_anomaly_outcome_tx4(
            row.log_id,
            predecessor_ids=None,
            activated_at_utc=activated_at_utc,
            now_utc=now_utc,
            config=config,
        )
        if res["outcome"] in ("created", "deduplicated"):
            recovered += 1
            if res["created"]:
                created += 1
                if res["incident_id"]:
                    _run_post_commit_correlation(row.log_id, res["incident_id"])
            else:
                dedup += 1
        else:
            try:
                with _SessionLocal() as check_sess:
                    latest = check_sess.execute(
                        select(AiopsLogInferenceState.status).where(
                            AiopsLogInferenceState.log_id == row.log_id
                        )
                    ).scalar_one_or_none()
                    if latest == "failed_permanent":
                        perm_failed += 1
            except SQLAlchemyError:
                pass

    return recovered, created, dedup, perm_failed


# ---------------------------------------------------------------------------
# Public Pipeline Driver
# ---------------------------------------------------------------------------

def process_pending_logs(
    *,
    limit: int = DEFAULT_PROCESS_BATCH_LIMIT,
    now_utc: Optional[datetime] = None,
    config: Optional[PipelineConfig] = None,
) -> dict[str, Any]:
    """
    Synchronously execute one bounded pass of the log-to-LSTM pipeline:
    1) Recover pending post-commit log correlations (`correlation_status == 'pending'`).
    2) Recover durable anomaly inferences awaiting atomic persistence
       (`status == 'inference_recorded'`).
    3) Claim, validate, construct 10-log per-service chronological windows,
       evaluate with `evaluate_observation_window()`, and persist outcomes.
    """
    active_config = config or load_pipeline_config()
    effective_now = (
        _normalize_utc_dt(now_utc) if now_utc is not None else datetime.now(timezone.utc)
    )

    summary: dict[str, Any] = {
        "processed": 0,
        "completed": 0,
        "insufficient_window": 0,
        "skipped": 0,
        "failed": 0,
        "failed_permanent": 0,
        "incidents_created": 0,
        "incidents_deduplicated": 0,
        "reprocessed": 0,
        "persistence_recovered": 0,
        "correlations_recovered": 0,
        "storage_available": True,
    }

    activated_at = _ensure_pipeline_ready(effective_now)
    if activated_at is None:
        summary["storage_available"] = False
        return summary

    try:
        summary["correlations_recovered"] = _recover_pending_correlations(
            effective_now, limit=max(1, int(limit))
        )
        p_rec, p_created, p_dedup, p_perm = _recover_pending_persistence(
            effective_now,
            active_config,
            activated_at_utc=activated_at,
            limit=max(1, int(limit)),
        )
        summary["persistence_recovered"] = p_rec
        summary["incidents_created"] += p_created
        summary["incidents_deduplicated"] += p_dedup
        summary["failed_permanent"] += p_perm
    except SQLAlchemyError as exc:
        logger.error(
            "AIOps: Database error during pipeline recovery phase",
            extra={
                "event": "log_pipeline_recovery_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        summary["storage_available"] = False
        return summary

    safe_limit = max(1, int(limit))
    for _ in range(safe_limit):
        try:
            claimed = _claim_next_candidate(effective_now, activated_at, active_config)
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Database error claiming log for pipeline inference",
                extra={
                    "event": "log_pipeline_claim_db_error",
                    "context": {"error_type": type(exc).__name__},
                },
            )
            summary["storage_available"] = False
            break

        if claimed is None:
            break

        anchor_log, was_reprocess = claimed
        summary["processed"] += 1
        if was_reprocess:
            summary["reprocessed"] += 1

        try:
            prep = _prepare_window_tx2(
                anchor_log,
                activated_at_utc=activated_at,
                was_reprocess=was_reprocess,
                now_utc=effective_now,
                config=active_config,
            )
        except SQLAlchemyError as exc:
            logger.error(
                "AIOps: Database error preparing observation window",
                extra={
                    "event": "log_pipeline_prepare_db_error",
                    "context": {"log_id": anchor_log.log_id, "error_type": type(exc).__name__},
                },
            )
            summary["storage_available"] = False
            break

        outcome = prep["outcome"]
        if outcome == "skipped":
            summary["skipped"] += 1
            continue
        if outcome == "insufficient_window":
            summary["insufficient_window"] += 1
            continue
        if outcome == "unchanged_hash":
            summary["completed"] += 1
            continue

        # Pure CPU LSTM evaluation (ZERO database locks held)
        inference_result = evaluate_observation_window(prep["observations"])

        if inference_result.error_message:
            try:
                fail_status = _record_inference_failure_tx3(
                    anchor_log.log_id,
                    inference_result.error_message,
                    effective_now,
                    active_config,
                )
                if fail_status == "failed_permanent":
                    summary["failed_permanent"] += 1
                else:
                    summary["failed"] += 1
            except SQLAlchemyError:
                summary["storage_available"] = False
                break
            continue

        if not inference_result.is_anomaly:
            try:
                _record_normal_result_tx3(
                    anchor_log.log_id,
                    mse=float(inference_result.reconstruction_error or 0.0),
                    threshold=float(inference_result.threshold),
                    window_hash=prep["window_hash"],
                    was_reprocess=was_reprocess,
                    now_utc=effective_now,
                )
                summary["completed"] += 1
            except SQLAlchemyError:
                summary["storage_available"] = False
                break
            continue

        # Anomalous: durably persist inference result BEFORE Tx 4 incident lock
        try:
            _record_anomaly_inference_tx3(
                anchor_log,
                anchor_obs=prep["anchor_obs"],
                mse=float(inference_result.reconstruction_error or 0.0),
                threshold=float(inference_result.threshold),
                per_feature_errors=inference_result.per_feature_errors,
                window_hash=prep["window_hash"],
                now_utc=effective_now,
            )
        except SQLAlchemyError:
            summary["storage_available"] = False
            break

        tx4_res = _persist_anomaly_outcome_tx4(
            anchor_log.log_id,
            predecessor_ids=prep["predecessor_ids"],
            activated_at_utc=activated_at,
            now_utc=effective_now,
            config=active_config,
        )
        if tx4_res["outcome"] == "created":
            summary["completed"] += 1
            summary["incidents_created"] += 1
            if tx4_res["incident_id"]:
                _run_post_commit_correlation(anchor_log.log_id, tx4_res["incident_id"])
        elif tx4_res["outcome"] == "deduplicated":
            summary["completed"] += 1
            summary["incidents_deduplicated"] += 1
        else:
            # Tx 4 recorded persistence failure safely on `inference_recorded`
            try:
                with _SessionLocal() as sess:
                    st = sess.execute(
                        select(AiopsLogInferenceState.status).where(
                            AiopsLogInferenceState.log_id == anchor_log.log_id
                        )
                    ).scalar_one_or_none()
                    if st == "failed_permanent":
                        summary["failed_permanent"] += 1
                    else:
                        summary["failed"] += 1
            except SQLAlchemyError:
                summary["storage_available"] = False
                break

    return summary


# ---------------------------------------------------------------------------
# Stage B3.1: Single-Process Coalescing Background Worker & Safe Config
# ---------------------------------------------------------------------------

WORKER_PASS_BATCH_LIMIT: int = 25
WORKER_MAX_PASSES_PER_WAKEUP: int = 20
WORKER_RETRY_POLL_SECONDS: float = 15.0
WORKER_SHUTDOWN_TIMEOUT_SECONDS: float = 5.0


def _load_pipeline_config_safe() -> Optional[PipelineConfig]:
    """
    Safely load runtime pipeline configuration for background execution.

    Returns `None` on invalid environment settings (after logging a sanitized
    warning) so callers keep automatic background execution disabled without
    crashing application startup or ingestion handlers.
    Direct callers of `load_pipeline_config()` retain strict `ValueError` validation.
    """
    try:
        return load_pipeline_config()
    except ValueError as exc:
        logger.warning(
            "AIOps: Invalid log anomaly pipeline configuration; automatic analysis disabled",
            extra={
                "event": "log_pipeline_invalid_config",
                "context": {
                    "error_type": type(exc).__name__,
                    "detail": _safe_error_text(exc),
                },
            },
        )
        return None


def _snapshot_due_recovery_state(
    now_utc: datetime,
    config: PipelineConfig,
    limit: int,
) -> Optional[dict[str, frozenset[Any]]]:
    """
    Read-only snapshot of due correlation and durable-persistence recovery keys.
    Returns `None` if tables are not yet initialized or storage is unavailable.
    """
    if not _tables_initialized:
        return None
    safe_limit = max(1, int(limit))
    try:
        with _SessionLocal() as session:
            corr_rows = session.execute(
                select(AiopsLogInferenceState.log_id)
                .where(
                    AiopsLogInferenceState.status == "completed",
                    AiopsLogInferenceState.correlation_status == "pending",
                    AiopsLogInferenceState.incident_id.is_not(None),
                )
                .order_by(AiopsLogInferenceState.id.asc())
                .limit(safe_limit)
            ).scalars().all()

            pers_rows = session.execute(
                select(
                    AiopsLogInferenceState.log_id,
                    AiopsLogInferenceState.persistence_attempts,
                )
                .where(
                    AiopsLogInferenceState.status == "inference_recorded",
                    AiopsLogInferenceState.persistence_attempts
                    < config.max_persistence_attempts,
                    or_(
                        AiopsLogInferenceState.next_retry_at.is_(None),
                        AiopsLogInferenceState.next_retry_at <= now_utc,
                    ),
                )
                .order_by(AiopsLogInferenceState.id.asc())
                .limit(safe_limit)
            ).all()

        return {
            "corr_ids": frozenset(corr_rows),
            "pers_rows": frozenset((lid, int(pa)) for lid, pa in pers_rows),
        }
    except SQLAlchemyError:
        return None


def _has_deferred_retry_rows(config: PipelineConfig) -> bool:
    """
    Return True if any retry-eligible `failed` or `inference_recorded` rows
    exist (e.g. awaiting exponential backoff).
    """
    if not _tables_initialized:
        return False
    try:
        with _SessionLocal() as session:
            row_id = session.execute(
                select(AiopsLogInferenceState.id)
                .where(
                    or_(
                        and_(
                            AiopsLogInferenceState.status == "failed",
                            AiopsLogInferenceState.attempt_count < config.max_attempts,
                        ),
                        and_(
                            AiopsLogInferenceState.status == "inference_recorded",
                            AiopsLogInferenceState.persistence_attempts
                            < config.max_persistence_attempts,
                        ),
                    )
                )
                .limit(1)
            ).scalar_one_or_none()
            return row_id is not None
    except SQLAlchemyError:
        return False


class LogPipelineWorker:
    """
    Single-threaded, event-coalescing background coordinator around `process_pending_logs()`.

    Designed for single-process Uvicorn deployments (`--workers 1`):
    - At most one daemon worker thread exists per coordinator instance.
    - Repeated `notify()` calls coalesce onto a single `threading.Event` with no queue.
    - Every DB session is opened and closed inside Stage B2 short context managers.
    """

    def __init__(
        self,
        *,
        batch_limit: int = WORKER_PASS_BATCH_LIMIT,
        max_passes_per_wakeup: int = WORKER_MAX_PASSES_PER_WAKEUP,
        retry_poll_seconds: float = WORKER_RETRY_POLL_SECONDS,
        shutdown_timeout_seconds: float = WORKER_SHUTDOWN_TIMEOUT_SECONDS,
    ) -> None:
        self.batch_limit = max(1, int(batch_limit))
        self.max_passes_per_wakeup = max(1, int(max_passes_per_wakeup))
        self.retry_poll_seconds = max(0.05, float(retry_poll_seconds))
        self.shutdown_timeout_seconds = max(0.05, float(shutdown_timeout_seconds))

        self._lock = threading.Lock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._passes_completed: int = 0
        self._last_run_at: Optional[str] = None
        self._last_summary: Optional[dict[str, Any]] = None
        self._last_error: Optional[str] = None

    def start(self, *, trigger_initial_pass: bool = True) -> bool:
        """
        Start the single background worker thread if `AIOPS_AUTO_ANALYZE_LOGS`
        is validly enabled. Idempotent; never creates duplicate worker threads.
        """
        cfg = _load_pipeline_config_safe()
        if cfg is None or not cfg.auto_analyze_ingested_logs:
            return False

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                if self._stop_event.is_set():
                    logger.warning(
                        "AIOps: Pipeline worker is shutting down; refusing duplicate start",
                        extra={"event": "log_pipeline_worker_stopping"},
                    )
                    return False
                if trigger_initial_pass:
                    self._wake_event.set()
                return True

            self._stop_event.clear()
            if trigger_initial_pass:
                self._wake_event.set()
            else:
                self._wake_event.clear()

            worker_thread = threading.Thread(
                target=self._run_loop,
                name="aiops-log-pipeline-worker",
                daemon=True,
            )
            self._thread = worker_thread
            worker_thread.start()
            return True

    def notify(self) -> bool:
        """
        Coalesce a non-blocking wakeup onto the active worker thread.
        Returns True if a running worker with auto-analysis enabled was notified.
        """
        cfg = _load_pipeline_config_safe()
        if cfg is None or not cfg.auto_analyze_ingested_logs:
            return False

        with self._lock:
            if (
                self._thread is None
                or not self._thread.is_alive()
                or self._stop_event.is_set()
            ):
                return False
            self._wake_event.set()
            return True

    def stop(self, timeout: Optional[float] = None) -> bool:
        """
        Signal graceful shutdown, wake the worker thread immediately, and join up
        to `timeout` seconds. Returns True if stopped cleanly or not running.
        """
        effective_timeout = (
            self.shutdown_timeout_seconds
            if timeout is None
            else max(0.05, float(timeout))
        )

        with self._lock:
            thread = self._thread
            self._stop_event.set()
            self._wake_event.set()

        if thread is None:
            return True

        thread.join(timeout=effective_timeout)
        still_alive = thread.is_alive()
        if still_alive:
            logger.warning(
                "AIOps: Pipeline worker did not finish before shutdown timeout",
                extra={
                    "event": "log_pipeline_worker_shutdown_timeout",
                    "context": {"timeout_seconds": effective_timeout},
                },
            )
            return False

        with self._lock:
            if self._thread is thread and not thread.is_alive():
                self._thread = None
        return True

    def status(self) -> dict[str, Any]:
        """Return sanitized runtime diagnostics for the background pipeline worker."""
        cfg = _load_pipeline_config_safe()
        with self._lock:
            alive = self._thread is not None and self._thread.is_alive()
            stop_requested = self._stop_event.is_set()
            wake_pending = self._wake_event.is_set()
            passes_completed = self._passes_completed
            last_run_at = self._last_run_at
            last_summary = dict(self._last_summary) if self._last_summary is not None else None
            last_error = self._last_error

        return {
            "running": alive and not stop_requested,
            "thread_alive": alive,
            "auto_analyze_enabled": bool(cfg is not None and cfg.auto_analyze_ingested_logs),
            "stop_requested": stop_requested,
            "wake_pending": wake_pending,
            "batch_limit": self.batch_limit,
            "max_passes_per_wakeup": self.max_passes_per_wakeup,
            "passes_completed": passes_completed,
            "last_run_at": last_run_at,
            "last_summary": last_summary,
            "last_error": last_error,
        }

    def _run_loop(self) -> None:
        next_wait: Optional[float] = None
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=next_wait)
            if self._stop_event.is_set():
                break

            # Clear BEFORE draining so any notify() arriving mid-pass is never lost.
            self._wake_event.clear()
            next_wait = self._drain_wakeup_passes()

    def _drain_wakeup_passes(self) -> Optional[float]:
        """
        Execute up to `max_passes_per_wakeup` bounded passes of `process_pending_logs()`.
        Returns the next wait timeout in seconds (or `None` to sleep until notified).
        """
        next_wait: Optional[float] = None

        for pass_idx in range(self.max_passes_per_wakeup):
            if self._stop_event.is_set():
                break

            cfg = _load_pipeline_config_safe()
            if cfg is None or not cfg.auto_analyze_ingested_logs:
                break

            now_pre = datetime.now(timezone.utc)
            before_rec = _snapshot_due_recovery_state(now_pre, cfg, self.batch_limit)

            try:
                summary = process_pending_logs(limit=self.batch_limit, config=cfg)
            except Exception as exc:
                safe_err = _safe_error_text(exc)
                with self._lock:
                    self._last_run_at = datetime.now(timezone.utc).isoformat()
                    self._last_error = safe_err
                logger.error(
                    "AIOps: Unexpected error in log pipeline worker pass",
                    extra={
                        "event": "log_pipeline_worker_error",
                        "context": {
                            "error_type": type(exc).__name__,
                            "detail": safe_err,
                        },
                    },
                )
                return self.retry_poll_seconds

            now_post = datetime.now(timezone.utc)
            after_rec = _snapshot_due_recovery_state(now_post, cfg, self.batch_limit)

            with self._lock:
                self._passes_completed += 1
                self._last_run_at = now_post.isoformat()
                self._last_summary = dict(summary)
                self._last_error = None

            if not summary.get("storage_available", True):
                return self.retry_poll_seconds

            if summary.get("failed", 0) > 0 or _has_deferred_retry_rows(cfg):
                next_wait = self.retry_poll_seconds

            corr_recovered = int(summary.get("correlations_recovered", 0))
            pers_recovered = int(summary.get("persistence_recovered", 0))
            claimed_processed = int(summary.get("processed", 0))

            hit_claim_cap = claimed_processed >= self.batch_limit
            snapshot_uncertain = before_rec is None or after_rec is None

            # Account for candidates examined as well as successful recoveries so
            # failing one candidate does not strand a bounded recovery backlog.
            more_corr_due = False
            more_pers_due = False
            recovery_stalled = False

            if snapshot_uncertain:
                hit_pers_cap = False
                hit_corr_cap = False
                next_wait = self.retry_poll_seconds
            else:
                hit_pers_cap = pers_recovered >= self.batch_limit
                hit_corr_cap = corr_recovered >= self.batch_limit

                corr_before = before_rec["corr_ids"]
                corr_after = after_rec["corr_ids"]
                pers_before = before_rec["pers_rows"]
                pers_after = after_rec["pers_rows"]

                corr_examined = len(corr_before)
                pers_examined = len(pers_before)

                corr_progressed = bool(corr_before) and (corr_after != corr_before)
                pers_progressed = bool(pers_before) and (pers_after != pers_before)

                if corr_after and (
                    corr_progressed
                    or (corr_examined >= self.batch_limit and corr_recovered > 0)
                ):
                    more_corr_due = True
                elif corr_before and corr_after == corr_before and corr_recovered == 0:
                    recovery_stalled = True

                if pers_after and (
                    pers_progressed
                    or (pers_examined >= self.batch_limit and pers_recovered > 0)
                ):
                    more_pers_due = True
                elif pers_before and pers_after == pers_before and pers_recovered == 0:
                    recovery_stalled = True

                if (
                    recovery_stalled
                    or (corr_after and not more_corr_due)
                    or (pers_after and not more_pers_due)
                ):
                    next_wait = self.retry_poll_seconds

            more_due = (
                hit_claim_cap
                or hit_pers_cap
                or hit_corr_cap
                or more_corr_due
                or more_pers_due
            )
            if not more_due:
                break

            if pass_idx == self.max_passes_per_wakeup - 1:
                next_wait = self.retry_poll_seconds

        return next_wait


_pipeline_worker = LogPipelineWorker()


def start_pipeline_worker(*, trigger_initial_pass: bool = True) -> bool:
    """Start the process-local single-thread log anomaly pipeline worker."""
    return _pipeline_worker.start(trigger_initial_pass=trigger_initial_pass)


def stop_pipeline_worker(timeout: Optional[float] = None) -> bool:
    """Gracefully stop and join the log anomaly pipeline worker."""
    return _pipeline_worker.stop(timeout=timeout)


def notify_pipeline_worker() -> bool:
    """Coalesce a non-blocking wakeup onto the active log anomaly pipeline worker."""
    return _pipeline_worker.notify()


def get_pipeline_worker_status() -> dict[str, Any]:
    """Return sanitized diagnostic state for the log anomaly pipeline worker."""
    return _pipeline_worker.status()


def get_pipeline_status_snapshot() -> dict[str, Any]:
    """
    Return a strictly read-only, JSON-serializable snapshot of background pipeline
    worker health, checkpoint activation status, and persisted queue counts.

    Counting semantics (`queue_counts`):
    - `unclaimed_logs`: rows in `aiops_logs` with NO `aiops_log_inference_state`
      row (`LEFT OUTER JOIN ... WHERE state.id IS NULL`) ingested at/after the
      active checkpoint `activated_at_utc` (`0` if no checkpoint row exists).
    - `processing`: `aiops_log_inference_state` rows with `status == "processing"`.
    - `reprocess_queued`: `aiops_log_inference_state` rows eligible for
      re-evaluation (`reprocess_requested IS TRUE`, `status IN ("completed",
      "insufficient_window")`, and `reprocess_count < max_window_reevaluations`).
    - `pending`: `unclaimed_logs + processing + reprocess_queued` (mutually
      exclusive sets; avoids double-counting).
    - `inference_recorded`: rows in `status == "inference_recorded"`.
    - `completed`: rows in `status == "completed"`.
    - `failed`: retryable failure rows (`status == "failed"`).
    - `failed_permanent`: terminal failure rows (`status == "failed_permanent"`).
    - `skipped`: rows in `status == "skipped"`.
    - `insufficient_window`: rows in `status == "insufficient_window"`.
    - `correlation_pending`: rows with `status == "completed"`,
      `correlation_status == "pending"`, and `incident_id IS NOT NULL`.

    Safety guarantees:
    - Releases worker locks before performing any database I/O.
    - Never calls `_ensure_checkpoint_in_session()`, `_ensure_pipeline_ready()`,
      `init_pipeline_store()`, `notify()`, `start()`, `stop()`, or `process_pending_logs()`.
    - On uninitialized stores or `SQLAlchemyError`, preserves worker status and
      returns `storage_available=False`, `storage_mode="unavailable"`,
      `queue_counts=None` without exposing raw database errors or secrets.
    """
    cfg = _load_pipeline_config_safe()
    worker_status = get_pipeline_worker_status()

    with _db_lock:
        tables_ready = _tables_initialized
        dialect_name = str(_active_engine.dialect.name)

    unavailable_checkpoint = {
        "active": False,
        "pipeline_name": PIPELINE_NAME,
        "activated_at_utc": None,
    }

    if not tables_ready:
        return {
            "service": "ecommerce-aiops",
            "pipeline_name": PIPELINE_NAME,
            "config_valid": cfg is not None,
            "storage_available": False,
            "storage_mode": "unavailable",
            "checkpoint": unavailable_checkpoint,
            "worker": worker_status,
            "queue_counts": None,
        }

    max_reevals = (
        cfg.max_window_reevaluations
        if cfg is not None
        else DEFAULT_MAX_WINDOW_REEVALUATIONS
    )

    try:
        with _SessionLocal() as session:
            cp_row = session.execute(
                select(AiopsLogPipelineCheckpoint).where(
                    AiopsLogPipelineCheckpoint.pipeline_name == PIPELINE_NAME
                )
            ).scalar_one_or_none()

            if cp_row is not None:
                activated_dt = _normalize_utc_dt(cp_row.activated_at_utc)
                checkpoint_info = {
                    "active": True,
                    "pipeline_name": PIPELINE_NAME,
                    "activated_at_utc": activated_dt.isoformat(),
                }
                unclaimed_logs = int(
                    session.execute(
                        select(func.count(AiopsLog.id))
                        .select_from(AiopsLog)
                        .outerjoin(
                            AiopsLogInferenceState,
                            AiopsLog.log_id == AiopsLogInferenceState.log_id,
                        )
                        .where(
                            AiopsLogInferenceState.id.is_(None),
                            AiopsLog.ingested_at >= activated_dt,
                        )
                    ).scalar_one()
                )
            else:
                checkpoint_info = unavailable_checkpoint
                unclaimed_logs = 0

            status_rows = session.execute(
                select(
                    AiopsLogInferenceState.status,
                    func.count(AiopsLogInferenceState.id),
                ).group_by(AiopsLogInferenceState.status)
            ).all()
            status_map: dict[str, int] = {
                str(st): int(cnt) for st, cnt in status_rows if st is not None
            }

            reprocess_queued = int(
                session.execute(
                    select(func.count(AiopsLogInferenceState.id)).where(
                        AiopsLogInferenceState.reprocess_requested.is_(True),
                        AiopsLogInferenceState.status.in_(
                            ("completed", "insufficient_window")
                        ),
                        AiopsLogInferenceState.reprocess_count < max_reevals,
                    )
                ).scalar_one()
            )

            correlation_pending = int(
                session.execute(
                    select(func.count(AiopsLogInferenceState.id)).where(
                        AiopsLogInferenceState.status == "completed",
                        AiopsLogInferenceState.correlation_status == "pending",
                        AiopsLogInferenceState.incident_id.is_not(None),
                    )
                ).scalar_one()
            )

        processing = status_map.get("processing", 0)
        queue_counts = {
            "pending": unclaimed_logs + processing + reprocess_queued,
            "unclaimed_logs": unclaimed_logs,
            "processing": processing,
            "reprocess_queued": reprocess_queued,
            "inference_recorded": status_map.get("inference_recorded", 0),
            "completed": status_map.get("completed", 0),
            "failed": status_map.get("failed", 0),
            "failed_permanent": status_map.get("failed_permanent", 0),
            "skipped": status_map.get("skipped", 0),
            "insufficient_window": status_map.get("insufficient_window", 0),
            "correlation_pending": correlation_pending,
        }

        return {
            "service": "ecommerce-aiops",
            "pipeline_name": PIPELINE_NAME,
            "config_valid": cfg is not None,
            "storage_available": True,
            "storage_mode": dialect_name,
            "checkpoint": checkpoint_info,
            "worker": worker_status,
            "queue_counts": queue_counts,
        }

    except SQLAlchemyError as exc:
        logger.warning(
            "AIOps: Pipeline status snapshot query failed; reporting storage unavailable",
            extra={
                "event": "log_pipeline_status_db_error",
                "context": {"error_type": type(exc).__name__},
            },
        )
        return {
            "service": "ecommerce-aiops",
            "pipeline_name": PIPELINE_NAME,
            "config_valid": cfg is not None,
            "storage_available": False,
            "storage_mode": "unavailable",
            "checkpoint": unavailable_checkpoint,
            "worker": worker_status,
            "queue_counts": None,
        }
