"""
ecommerce-demo/scripts/test_stage_3_3_4_2_patterns.py
=====================================================
Stage 3.3.4.2B isolated WAL SQLite & service verification suite for the
historical incident pattern engine (`app.incident_store.get_incident_patterns`).

Safety guarantees:
* Uses ONLY isolated temporary file-backed SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Installs a fail-closed SQLAlchemy `do_connect` guard on `app.database.engine`
  blocking any connection attempt to the real PostgreSQL database.
* Uses deterministic fixed UTC timestamps (`_FIXED_NOW`) and exclusively
  synthetic test values.
* Restores all global store bindings, fallback buffers, detector window, and
  environment state and removes temporary directories in `finally`.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from unittest.mock import patch

from sqlalchemy import create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as anomaly_detection
import app.auth as auth
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
from app.incident_models import (
    AiopsAnomalyOperation,
    AiopsIncident,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
)


_passed = 0
_failed = 0
_failed_names: list[str] = []

_env_depth = 0
_FIXED_NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


class _FixedDateTime(datetime):
    """Deterministic datetime subclass keeping isinstance(..., datetime) intact."""

    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return _FIXED_NOW.replace(tzinfo=None)
        return _FIXED_NOW.astimezone(tz)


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


def _new_file_wal_engine(db_path: Path):
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _connection_record):
        dbapi_conn.isolation_level = None
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn):
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


@contextmanager
def _isolated_env_vars(overrides: dict[str, Optional[str]]):
    global _env_depth
    keys = set(overrides.keys()) | {
        "AIOPS_AUTH_ENABLED",
        "AIOPS_AUTH_SECRET",
        "AIOPS_AUTH_TOKEN_TTL_MINUTES",
        "AIOPS_CORS_ORIGINS",
        "APP_ENV",
        "AIOPS_AUTO_ANALYZE_LOGS",
    }
    saved = {k: os.environ.get(k) for k in keys}
    entered_depth = _env_depth
    _env_depth += 1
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
        _env_depth -= 1
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextmanager
def _isolated_app_environment():
    """Bind all four AIOps stores to a temporary WAL SQLite DB and guard default_engine."""
    tmpdir = None
    engine = None
    pg_guard = None

    saved_auth_state = None
    saved_inc_state = None
    saved_log_state = None
    saved_pipe_state = None
    saved_inc_fb = None
    saved_log_fb = None
    saved_det_window = None
    main_latest_saved = False
    saved_main_latest = None

    try:
        @event.listens_for(app_db.engine, "do_connect")
        def _block_default_pg_connect(_dialect, _conn_rec, _cargs, _cparams):
            raise AssertionError(
                "FAIL-CLOSED GUARD: Attempted connection to app.database.engine."
            )

        pg_guard = _block_default_pg_connect
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_3_4_2_")
        db_file = Path(tmpdir.name) / "stage3_3_4_2_isolated.db"
        engine = _new_file_wal_engine(db_file)

        with auth._db_lock:
            saved_auth_state = (auth._active_engine, auth._SessionLocal, auth._tables_initialized)
        with incident_store._db_lock:
            saved_inc_state = (
                incident_store._active_engine,
                incident_store._SessionLocal,
                incident_store._tables_initialized,
            )
        with log_ingestion._db_lock:
            saved_log_state = (
                log_ingestion._active_engine,
                log_ingestion._SessionLocal,
                log_ingestion._tables_initialized,
            )
        with pipeline._db_lock:
            saved_pipe_state = (
                pipeline._active_engine,
                pipeline._SessionLocal,
                pipeline._tables_initialized,
            )

        with incident_store._fallback_lock:
            saved_inc_fb = copy.deepcopy(list(incident_store._fallback_history))
        with log_ingestion._fallback_lock:
            saved_log_fb = copy.deepcopy(list(log_ingestion._log_fallback))
        with anomaly_detection._window_lock:
            saved_det_window = [copy.deepcopy(x) for x in anomaly_detection._window]
        saved_main_latest = copy.deepcopy(app_main._latest_detection_result)
        main_latest_saved = True

        auth.configure_auth_store(engine)
        incident_store.configure_incident_store(engine)
        log_ingestion.configure_log_store(engine)
        pipeline.configure_pipeline_store(engine)

        for store_name, store_mod in (
            ("auth", auth),
            ("incident_store", incident_store),
            ("log_ingestion", log_ingestion),
            ("pipeline", pipeline),
        ):
            with store_mod._db_lock:
                if (
                    store_mod._active_engine is not engine
                    or store_mod._active_engine is app_db.engine
                    or store_mod._active_engine.dialect.name != "sqlite"
                ):
                    raise RuntimeError(
                        f"Store {store_name} failed isolated SQLite binding check."
                    )

        if not incident_store.init_incident_store():
            raise RuntimeError("Failed to initialize isolated incident schema.")

        incident_store.clear_incident_history()
        log_ingestion.clear_log_fallback()
        anomaly_detection.reset_window()
        app_main._latest_detection_result = None

        yield engine
    finally:
        try:
            stopped = pipeline.stop_pipeline_worker(timeout=5.0)
            worker_status = pipeline.get_pipeline_worker_status()
            if not (stopped and not worker_status["thread_alive"]):
                stopped = pipeline.stop_pipeline_worker(timeout=5.0)
                worker_status = pipeline.get_pipeline_worker_status()
            if not (stopped and not worker_status["thread_alive"]):
                raise RuntimeError(
                    f"Pipeline worker remained alive after bounded shutdown: {worker_status}"
                )

            try:
                if saved_auth_state is not None:
                    with auth._db_lock:
                        auth._active_engine, auth._SessionLocal, auth._tables_initialized = saved_auth_state
                if saved_inc_state is not None:
                    with incident_store._db_lock:
                        (
                            incident_store._active_engine,
                            incident_store._SessionLocal,
                            incident_store._tables_initialized,
                        ) = saved_inc_state
                if saved_log_state is not None:
                    with log_ingestion._db_lock:
                        (
                            log_ingestion._active_engine,
                            log_ingestion._SessionLocal,
                            log_ingestion._tables_initialized,
                        ) = saved_log_state
                if saved_pipe_state is not None:
                    with pipeline._db_lock:
                        (
                            pipeline._active_engine,
                            pipeline._SessionLocal,
                            pipeline._tables_initialized,
                        ) = saved_pipe_state

                if saved_inc_fb is not None:
                    with incident_store._fallback_lock:
                        incident_store._fallback_history.clear()
                        incident_store._fallback_history.extend(saved_inc_fb)
                if saved_log_fb is not None:
                    with log_ingestion._fallback_lock:
                        log_ingestion._log_fallback.clear()
                        log_ingestion._log_fallback.extend(saved_log_fb)
                if saved_det_window is not None:
                    with anomaly_detection._window_lock:
                        anomaly_detection._window.clear()
                        anomaly_detection._window.extend(saved_det_window)
                if main_latest_saved:
                    app_main._latest_detection_result = saved_main_latest
            finally:
                try:
                    if engine is not None:
                        engine.dispose()
                finally:
                    if tmpdir is not None:
                        try:
                            tmpdir.cleanup()
                        except OSError:
                            pass
        finally:
            if pg_guard is not None and event.contains(app_db.engine, "do_connect", pg_guard):
                event.remove(app_db.engine, "do_connect", pg_guard)


def _session_factory(engine):
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _make_incident(
    *,
    incident_id: str,
    timestamp_utc: datetime,
    path: str = "/orders/",
    status_code: int = 500,
    severity: str = "High",
    status: str = "Open",
    response_time_ms: float = 1200.0,
    reconstruction_error: float = 0.08,
    threshold: float = 0.02,
    primary_feature: Optional[str] = "status_code",
    top_features: Optional[list[dict[str, Any]]] = None,
    rca_summary: Optional[str] = None,
    response_action: Optional[str] = None,
) -> AiopsIncident:
    if top_features is not None:
        features_payload = top_features
    elif primary_feature is not None:
        features_payload = [
            {"rank": 1, "feature": primary_feature, "reconstruction_error": 0.05},
            {"rank": 2, "feature": "response_time_ms", "reconstruction_error": 0.02},
        ]
    else:
        features_payload = []

    return AiopsIncident(
        incident_id=incident_id,
        timestamp_utc=timestamp_utc,
        updated_at=timestamp_utc,
        severity=severity,
        path=path,
        status_code=status_code,
        response_time_ms=response_time_ms,
        reconstruction_error=reconstruction_error,
        threshold=threshold,
        top_contributing_features=features_payload,
        status=status,
        rca_summary=rca_summary,
        response_action=response_action,
    )


def _make_log(
    *,
    log_id: str,
    timestamp_utc: datetime,
    service: str,
    request_id: Optional[str] = None,
    path: str = "/orders/",
    status_code: int = 500,
    message: str = "Simulated failure",
) -> AiopsLog:
    return AiopsLog(
        log_id=log_id,
        timestamp_utc=timestamp_utc,
        ingested_at=timestamp_utc,
        source="cloud_api",
        service=service,
        severity="ERROR",
        event="http_error",
        request_id=request_id,
        method="POST",
        path=path,
        status_code=status_code,
        response_time_ms=1100.0,
        error_type="UpstreamError",
        message=message,
        context=None,
    )


def _fallback_record(
    *,
    incident_id: str,
    timestamp_utc: Any,
    path: str = "/orders/",
    status_code: int = 500,
    severity: str = "Medium",
    status: str = "Open",
    reconstruction_error: Any = 0.06,
    threshold: Any = 0.02,
    primary_feature: Optional[str] = "status_code",
    rca_summary: Optional[str] = None,
    response_action: Optional[str] = None,
    request_id: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "incident_id": incident_id,
        "timestamp_utc": (
            timestamp_utc.isoformat()
            if isinstance(timestamp_utc, datetime)
            else timestamp_utc
        ),
        "updated_at": _FIXED_NOW.isoformat(),
        "severity": severity,
        "status": status,
        "path": path,
        "status_code": status_code,
        "response_time_ms": 1100.0,
        "reconstruction_error": reconstruction_error,
        "threshold": threshold,
        "top_contributing_features": (
            [{"rank": 1, "feature": primary_feature, "reconstruction_error": 0.05}]
            if primary_feature is not None
            else []
        ),
        "rca_summary": rca_summary,
        "response_action": response_action,
        "request_id": request_id,
    }


def _pattern_by_signature(
    result: dict[str, Any],
    *,
    path: str,
    status_group: str,
    primary_feature: str,
) -> Optional[dict[str, Any]]:
    for pat in result.get("patterns", []):
        sig = pat.get("signature", {})
        if (
            sig.get("path") == path
            and sig.get("status_group") == status_group
            and sig.get("primary_feature") == primary_feature
        ):
            return pat
    return None


@contextmanager
def _capture_select_queries(engine):
    captured: list[tuple[str, Any]] = []

    def _before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        stmt_str = str(statement or "").strip()
        if stmt_str.upper().startswith("SELECT"):
            captured.append((stmt_str, parameters))

    event.listen(engine, "before_cursor_execute", _before_cursor_execute)
    try:
        yield captured
    finally:
        if event.contains(engine, "before_cursor_execute", _before_cursor_execute):
            event.remove(engine, "before_cursor_execute", _before_cursor_execute)


# ---------------------------------------------------------------------------
# Group 1: Deterministic Signature Clustering
# ---------------------------------------------------------------------------

def test_group_1_signature_clustering() -> None:
    print("\n[Group 1] Deterministic Signature Clustering")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        with SessionLocal() as sess:
            rows = [
                # Pattern A: /orders/ + 5xx (500 and 502) + primary feature status_code -> 2
                _make_incident(
                    incident_id="INC-SIG-01",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=3),
                    path="/orders/",
                    status_code=500,
                    primary_feature="status_code",
                ),
                _make_incident(
                    incident_id="INC-SIG-02",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=2),
                    path="/orders/",
                    status_code=502,
                    primary_feature="status_code",
                ),
                # Pattern B: Same path & 5xx, DIFFERENT primary_feature -> 2
                _make_incident(
                    incident_id="INC-SIG-03",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=2),
                    path="/orders/",
                    status_code=500,
                    primary_feature="response_time_ms",
                ),
                _make_incident(
                    incident_id="INC-SIG-04",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=1),
                    path="/orders/",
                    status_code=503,
                    primary_feature="response_time_ms",
                ),
                # Pattern C: Same path & primary_feature, DIFFERENT status_group (4xx) -> 2
                _make_incident(
                    incident_id="INC-SIG-05",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=4),
                    path="/orders/",
                    status_code=404,
                    primary_feature="status_code",
                ),
                _make_incident(
                    incident_id="INC-SIG-06",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=1),
                    path="/orders/",
                    status_code=429,
                    primary_feature="status_code",
                ),
                # Pattern D: connection_error (status_code=0) distinct from 5xx/4xx -> 2
                _make_incident(
                    incident_id="INC-SIG-07",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=5),
                    path="/orders/",
                    status_code=0,
                    primary_feature="status_code",
                ),
                _make_incident(
                    incident_id="INC-SIG-08",
                    timestamp_utc=_FIXED_NOW - timedelta(minutes=30),
                    path="/orders/",
                    status_code=0,
                    primary_feature="status_code",
                ),
            ]
            sess.add_all(rows)
            sess.commit()

        result = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)
        pat_5xx_sc = _pattern_by_signature(
            result, path="/orders/", status_group="5xx", primary_feature="status_code"
        )
        pat_5xx_rt = _pattern_by_signature(
            result, path="/orders/", status_group="5xx", primary_feature="response_time_ms"
        )
        pat_4xx_sc = _pattern_by_signature(
            result, path="/orders/", status_group="4xx", primary_feature="status_code"
        )
        pat_conn_sc = _pattern_by_signature(
            result, path="/orders/", status_group="connection_error", primary_feature="status_code"
        )

        pattern_ids = {
            p["pattern_id"]
            for p in (pat_5xx_sc, pat_5xx_rt, pat_4xx_sc, pat_conn_sc)
            if p is not None
        }
        _assert(
            pat_5xx_sc is not None
            and pat_5xx_sc["occurrence_count"] == 2
            and pat_5xx_sc["status_codes"] == [500, 502],
            "Same path, 5xx status_group (500 & 502), and primary_feature cluster together",
            f"pat={pat_5xx_sc}",
        )
        _assert(
            pat_5xx_rt is not None
            and pat_5xx_sc is not None
            and pat_5xx_rt["occurrence_count"] == 2
            and pat_5xx_rt["pattern_id"] != pat_5xx_sc["pattern_id"],
            "Different primary_feature produces a distinct pattern",
        )
        _assert(
            pat_4xx_sc is not None
            and pat_conn_sc is not None
            and len(pattern_ids) == 4
            and result["summary"]["total_recurring_patterns"] == 4,
            "Different status_groups (5xx, 4xx, connection_error) produce separate patterns",
            f"ids={pattern_ids} summary={result['summary']}",
        )


# ---------------------------------------------------------------------------
# Group 2: Recurrence Metrics & Minimum Occurrence Filtering
# ---------------------------------------------------------------------------

def test_group_2_recurrence_and_filtering() -> None:
    print("\n[Group 2] Recurrence Counts, Intervals & Minimum Occurrence Filtering")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        t0 = _FIXED_NOW - timedelta(hours=3)
        t1 = _FIXED_NOW - timedelta(hours=2, minutes=30)
        t2 = _FIXED_NOW - timedelta(hours=2)
        t3 = _FIXED_NOW - timedelta(hours=1)
        # Total span = 2 hours (7200s) across 4 occurrences -> 7200 / 3 = 2400.0s
        with SessionLocal() as sess:
            rows = [
                _make_incident(incident_id="INC-REC-1", timestamp_utc=t0, path="/checkout/"),
                _make_incident(incident_id="INC-REC-2", timestamp_utc=t1, path="/checkout/"),
                _make_incident(incident_id="INC-REC-3", timestamp_utc=t2, path="/checkout/"),
                _make_incident(incident_id="INC-REC-4", timestamp_utc=t3, path="/checkout/"),
                # Singleton signature (occurrence_count=1)
                _make_incident(incident_id="INC-REC-SINGLE", timestamp_utc=t2, path="/health/"),
            ]
            sess.add_all(rows)
            sess.commit()

        res_min2 = incident_store.get_incident_patterns(min_occurrences=2, now_utc=_FIXED_NOW)
        pat_checkout = _pattern_by_signature(
            res_min2, path="/checkout/", status_group="5xx", primary_feature="status_code"
        )
        pat_health_min2 = _pattern_by_signature(
            res_min2, path="/health/", status_group="5xx", primary_feature="status_code"
        )

        _assert(
            pat_checkout is not None
            and pat_checkout["occurrence_count"] == 4
            and pat_checkout["first_seen_utc"] == t0.isoformat()
            and pat_checkout["last_seen_utc"] == t3.isoformat()
            and pat_checkout["span_seconds"] == 7200.0
            and pat_checkout["avg_recurrence_seconds"] == 2400.0,
            "Computes occurrence_count, first/last UTC timestamps, span, and avg_recurrence_seconds",
            f"pat={pat_checkout}",
        )
        _assert(
            pat_health_min2 is None
            and res_min2["summary"]["total_signatures"] == 2
            and res_min2["summary"]["total_recurring_patterns"] == 1,
            "min_occurrences=2 excludes singleton patterns while preserving total_signatures=2",
        )

        res_min1 = incident_store.get_incident_patterns(min_occurrences=1, now_utc=_FIXED_NOW)
        pat_health_min1 = _pattern_by_signature(
            res_min1, path="/health/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            pat_health_min1 is not None and pat_health_min1["avg_recurrence_seconds"] is None,
            "min_occurrences=1 includes singleton with avg_recurrence_seconds=None",
        )


# ---------------------------------------------------------------------------
# Group 3: Lifecycle Status & Severity Distribution
# ---------------------------------------------------------------------------

def test_group_3_lifecycle_and_severity() -> None:
    print("\n[Group 3] Lifecycle Status & Severity Breakdowns")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        with SessionLocal() as sess:
            rows = [
                _make_incident(
                    incident_id="INC-LS-1",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=5),
                    path="/payments/",
                    status="Open",
                    severity="Critical",
                ),
                _make_incident(
                    incident_id="INC-LS-2",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=4),
                    path="/payments/",
                    status="Open",
                    severity="High",
                ),
                _make_incident(
                    incident_id="INC-LS-3",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=3),
                    path="/payments/",
                    status="Acknowledged",
                    severity="Medium",
                ),
                _make_incident(
                    incident_id="INC-LS-4",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=2),
                    path="/payments/",
                    status="Resolved",
                    severity="Low",
                ),
            ]
            sess.add_all(rows)
            sess.commit()

        res = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)
        pat = _pattern_by_signature(
            res, path="/payments/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            pat is not None
            and pat["open_count"] == 2
            and pat["acknowledged_count"] == 1
            and pat["resolved_count"] == 1
            and pat["status_counts"] == {"Open": 2, "Acknowledged": 1, "Resolved": 1}
            and pat["severity_counts"] == {"Low": 1, "Medium": 1, "High": 1, "Critical": 1},
            "Lifecycle (Open/Acknowledged/Resolved) and severity counts match seeded incidents",
            f"pat={pat}",
        )


# ---------------------------------------------------------------------------
# Group 4: Anomaly Ratio Calculation & Invalid Numeric Handling
# ---------------------------------------------------------------------------

def test_group_4_anomaly_ratio() -> None:
    print("\n[Group 4] Anomaly Ratio Calculation & Edge Case Validation")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        with SessionLocal() as sess:
            rows = [
                # Valid pattern: ratios 4.0 and 2.0 -> avg = 3.0; plus invalid zero/negative ignored
                _make_incident(
                    incident_id="INC-AR-1",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=4),
                    path="/ratio-mixed/",
                    reconstruction_error=0.10,
                    threshold=0.025,
                ),
                _make_incident(
                    incident_id="INC-AR-2",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=3),
                    path="/ratio-mixed/",
                    reconstruction_error=0.05,
                    threshold=0.025,
                ),
                _make_incident(
                    incident_id="INC-AR-3",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=2),
                    path="/ratio-mixed/",
                    reconstruction_error=0.10,
                    threshold=0.0,
                ),
                _make_incident(
                    incident_id="INC-AR-4",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=1),
                    path="/ratio-mixed/",
                    reconstruction_error=-0.05,
                    threshold=0.025,
                ),
                # Pattern with exclusively zero/negative thresholds -> avg_error_ratio=None
                _make_incident(
                    incident_id="INC-AR-5",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=2),
                    path="/ratio-none/",
                    reconstruction_error=0.10,
                    threshold=-1.0,
                ),
                _make_incident(
                    incident_id="INC-AR-6",
                    timestamp_utc=_FIXED_NOW - timedelta(hours=1),
                    path="/ratio-none/",
                    reconstruction_error=-0.10,
                    threshold=0.0,
                ),
            ]
            sess.add_all(rows)
            sess.commit()

        res_sql = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)
        pat_mixed = _pattern_by_signature(
            res_sql, path="/ratio-mixed/", status_group="5xx", primary_feature="status_code"
        )
        pat_none = _pattern_by_signature(
            res_sql, path="/ratio-none/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            pat_mixed is not None and pat_mixed["avg_error_ratio"] == 3.0,
            "SQL averages valid error ratios while skipping zero-threshold and negative errors",
            f"pat={pat_mixed}",
        )
        _assert(
            pat_none is not None and pat_none["avg_error_ratio"] is None,
            "SQL returns avg_error_ratio=None when all rows have invalid ratio inputs",
            f"pat={pat_none}",
        )

    # NaN, +/-Inf, bool, string checks on helper and memory fallback
    _assert(
        incident_store._compute_valid_anomaly_ratio(float("nan"), 0.05) is None
        and incident_store._compute_valid_anomaly_ratio(0.05, float("nan")) is None
        and incident_store._compute_valid_anomaly_ratio(float("inf"), 0.05) is None
        and incident_store._compute_valid_anomaly_ratio(0.05, float("inf")) is None
        and incident_store._compute_valid_anomaly_ratio(float("-inf"), 0.05) is None
        and incident_store._compute_valid_anomaly_ratio(True, 0.05) is None
        and incident_store._compute_valid_anomaly_ratio(0.05, True) is None
        and incident_store._compute_valid_anomaly_ratio(0.0, 0.05) == 0.0,
        "_compute_valid_anomaly_ratio rejects NaN, +/-Inf, bool while accepting valid zero error",
    )


# ---------------------------------------------------------------------------
# Group 5: Historical Comparison & 5,000-Row Baseline Cap
# ---------------------------------------------------------------------------

def test_group_5_historical_comparison_and_baseline_cap() -> None:
    print("\n[Group 5] Historical Period Comparison & Baseline Scan Cap (5,000)")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        cur_t = _FIXED_NOW - timedelta(days=1)
        prev_t = _FIXED_NOW - timedelta(days=10)

        with SessionLocal() as sess:
            rows: list[AiopsIncident] = []
            # 1. Increasing: prev=4, cur=6 -> +50.0%
            for i in range(4):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-INC-P{i}",
                        timestamp_utc=prev_t + timedelta(minutes=i),
                        path="/inc/",
                        primary_feature="status_code",
                    )
                )
            for i in range(6):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-INC-C{i}",
                        timestamp_utc=cur_t + timedelta(minutes=i),
                        path="/inc/",
                        primary_feature="status_code",
                    )
                )

            # 2. Decreasing: prev=5, cur=3 -> -40.0%
            for i in range(5):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-DEC-P{i}",
                        timestamp_utc=prev_t + timedelta(minutes=20 + i),
                        path="/dec/",
                        primary_feature="status_code",
                    )
                )
            for i in range(3):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-DEC-C{i}",
                        timestamp_utc=cur_t + timedelta(minutes=20 + i),
                        path="/dec/",
                        primary_feature="status_code",
                    )
                )

            # 3. Stable / Flat: prev=4, cur=4 -> 0.0%
            for i in range(4):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-FLT-P{i}",
                        timestamp_utc=prev_t + timedelta(minutes=40 + i),
                        path="/flat/",
                        primary_feature="status_code",
                    )
                )
            for i in range(4):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-FLT-C{i}",
                        timestamp_utc=cur_t + timedelta(minutes=40 + i),
                        path="/flat/",
                        primary_feature="status_code",
                    )
                )

            # 4. Zero previous baseline: prev=0 (plus prev rows on DIFFERENT feature!), cur=3
            for i in range(4):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-OTHERFEAT-P{i}",
                        timestamp_utc=prev_t + timedelta(minutes=60 + i),
                        path="/zero-base/",
                        primary_feature="response_time_ms",
                    )
                )
            for i in range(3):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-ZERO-C{i}",
                        timestamp_utc=cur_t + timedelta(minutes=60 + i),
                        path="/zero-base/",
                        primary_feature="status_code",
                    )
                )

            # 5. Low baseline volume: prev=2 (<3), cur=4 -> +100.0%, low_baseline_volume=True
            for i in range(2):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-LOW-P{i}",
                        timestamp_utc=prev_t + timedelta(minutes=80 + i),
                        path="/low-base/",
                        primary_feature="status_code",
                    )
                )
            for i in range(4):
                rows.append(
                    _make_incident(
                        incident_id=f"INC-CMP-LOW-C{i}",
                        timestamp_utc=cur_t + timedelta(minutes=80 + i),
                        path="/low-base/",
                        primary_feature="status_code",
                    )
                )

            sess.add_all(rows)
            sess.commit()

        res = incident_store.get_incident_patterns(window_days=7, now_utc=_FIXED_NOW)
        p_inc = _pattern_by_signature(
            res, path="/inc/", status_group="5xx", primary_feature="status_code"
        )
        p_dec = _pattern_by_signature(
            res, path="/dec/", status_group="5xx", primary_feature="status_code"
        )
        p_flt = _pattern_by_signature(
            res, path="/flat/", status_group="5xx", primary_feature="status_code"
        )
        p_zero = _pattern_by_signature(
            res, path="/zero-base/", status_group="5xx", primary_feature="status_code"
        )
        p_low = _pattern_by_signature(
            res, path="/low-base/", status_group="5xx", primary_feature="status_code"
        )

        _assert(
            p_inc is not None
            and p_inc["period_comparison"]["previous_count"] == 4
            and p_inc["period_comparison"]["delta_count"] == 2
            and p_inc["period_comparison"]["delta_pct"] == 50.0
            and p_inc["period_comparison"]["direction"] == "increasing"
            and p_inc["period_comparison"]["comparison_available"] is True
            and p_inc["period_comparison"]["low_baseline_volume"] is False,
            "Increasing pattern reports exact delta (+2, +50.0%, direction=increasing)",
            f"cmp={p_inc['period_comparison'] if p_inc else None}",
        )
        _assert(
            p_dec is not None
            and p_dec["period_comparison"]["previous_count"] == 5
            and p_dec["period_comparison"]["delta_count"] == -2
            and p_dec["period_comparison"]["delta_pct"] == -40.0
            and p_dec["period_comparison"]["direction"] == "decreasing",
            "Decreasing pattern reports exact delta (-2, -40.0%, direction=decreasing)",
        )
        _assert(
            p_flt is not None
            and p_flt["period_comparison"]["delta_count"] == 0
            and p_flt["period_comparison"]["delta_pct"] == 0.0
            and p_flt["period_comparison"]["direction"] == "flat",
            "Stable pattern reports delta=0, delta_pct=0.0, direction=flat",
        )
        _assert(
            p_zero is not None
            and p_zero["period_comparison"]["previous_count"] == 0
            and p_zero["period_comparison"]["delta_pct"] is None
            and p_zero["period_comparison"]["comparison_available"] is False
            and p_zero["period_comparison"]["insufficient_history"] is True
            and p_zero["period_comparison"]["low_baseline_volume"] is True,
            "Zero previous baseline omits misleading delta_pct and ignores different-feature previous rows",
            f"cmp={p_zero['period_comparison'] if p_zero else None}",
        )
        _assert(
            p_low is not None
            and p_low["period_comparison"]["previous_count"] == 2
            and p_low["period_comparison"]["delta_pct"] == 100.0
            and p_low["period_comparison"]["low_baseline_volume"] is True
            and p_low["period_comparison"]["comparison_available"] is True,
            "Low baseline volume (<3) flags low_baseline_volume=True while reporting delta_pct",
            f"cmp={p_low['period_comparison'] if p_low else None}",
        )

    # Separate DB check for baseline scan exceeding 5,000 records
    with _isolated_app_environment() as engine_cap:
        SessionCap = _session_factory(engine_cap)
        prev_start_t = _FIXED_NOW - timedelta(days=10)
        cur_start_t = _FIXED_NOW - timedelta(hours=2)
        with SessionCap() as sess:
            bulk_rows = [
                _make_incident(
                    incident_id=f"INC-BASE-P-{idx:04d}",
                    timestamp_utc=prev_start_t + timedelta(seconds=idx),
                    path="/heavy-base/",
                    primary_feature="status_code",
                )
                for idx in range(5010)
            ]
            bulk_rows.extend(
                [
                    _make_incident(
                        incident_id="INC-BASE-C-0001",
                        timestamp_utc=cur_start_t,
                        path="/heavy-base/",
                        primary_feature="status_code",
                    ),
                    _make_incident(
                        incident_id="INC-BASE-C-0002",
                        timestamp_utc=cur_start_t + timedelta(minutes=5),
                        path="/heavy-base/",
                        primary_feature="status_code",
                    ),
                ]
            )
            sess.bulk_save_objects(bulk_rows)
            sess.commit()

        res_cap = incident_store.get_incident_patterns(window_days=7, now_utc=_FIXED_NOW)
        pat_cap = _pattern_by_signature(
            res_cap, path="/heavy-base/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            res_cap["partial_coverage"] is True
            and res_cap["period_comparison"]["previous_count"] == 5010
            and pat_cap is not None
            and pat_cap["period_comparison"]["previous_count"] == 5000
            and pat_cap["period_comparison"]["insufficient_history"] is True
            and pat_cap["period_comparison"]["comparison_available"] is False,
            "Baseline scan exceeding 5,000 rows sets partial_coverage=True and insufficient_history=True",
            f"partial={res_cap['partial_coverage']} pat_cmp={pat_cap['period_comparison'] if pat_cap else None}",
        )


# ---------------------------------------------------------------------------
# Group 6: Timestamp Handling & UTC Window Boundaries
# ---------------------------------------------------------------------------

def test_group_6_timestamps_and_utc_boundaries() -> None:
    print("\n[Group 6] Timestamp Validation & UTC Window Boundaries")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        cur_start = _FIXED_NOW - timedelta(days=7)

        with SessionLocal() as sess:
            rows = [
                # Strictly on cur_start -> belongs to CURRENT window
                _make_incident(
                    incident_id="INC-TS-BOUND-START",
                    timestamp_utc=cur_start,
                    path="/bounds/",
                ),
                # Strictly 1s before cur_start -> belongs to PREVIOUS window
                _make_incident(
                    incident_id="INC-TS-BOUND-PREV",
                    timestamp_utc=cur_start - timedelta(seconds=1),
                    path="/bounds/",
                ),
                # Strictly on _FIXED_NOW -> belongs to CURRENT window
                _make_incident(
                    incident_id="INC-TS-BOUND-NOW",
                    timestamp_utc=_FIXED_NOW,
                    path="/bounds/",
                ),
                # Future timestamp -> MUST be excluded everywhere
                _make_incident(
                    incident_id="INC-TS-FUTURE",
                    timestamp_utc=_FIXED_NOW + timedelta(seconds=1),
                    path="/bounds/",
                ),
            ]
            sess.add_all(rows)
            sess.commit()

        with patch("app.incident_store.datetime", _FixedDateTime):
            res_sql = incident_store.get_incident_patterns(window_days=7)
        pat_bounds = _pattern_by_signature(
            res_sql, path="/bounds/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            pat_bounds is not None
            and pat_bounds["occurrence_count"] == 2
            and pat_bounds["period_comparison"]["previous_count"] == 1
            and res_sql["summary"]["total_matching_incidents"] == 2
            and res_sql["period_comparison"]["previous_count"] == 1,
            "SQL UTC boundaries include [cur_start, now] (2), assign cur_start-1s to prev (1), exclude future",
            f"pat={pat_bounds} global={res_sql['period_comparison']}",
        )

    # Validation edge cases (future start_time, >90 days, invalid ISO string)
    validation_errors = []
    for label, kwargs in (
        ("future_start_time", {"start_time": (_FIXED_NOW + timedelta(minutes=5)).isoformat()}),
        ("range_over_90_days", {"window_days": 91}),
        (
            "explicit_range_over_90_days",
            {
                "start_time": (_FIXED_NOW - timedelta(days=95)).isoformat(),
                "end_time": _FIXED_NOW.isoformat(),
            },
        ),
        ("invalid_timestamp", {"start_time": "not-a-timestamp"}),
    ):
        try:
            incident_store.get_incident_patterns(now_utc=_FIXED_NOW, **kwargs)
            raised = False
        except ValueError:
            raised = True
        validation_errors.append((label, raised))

    _assert(
        all(ok for _, ok in validation_errors),
        "Rejects future start_time, >90 day windows, and malformed timestamps with ValueError",
        f"results={validation_errors}",
    )

    # Direct extraction check for missing/invalid/future timestamp rejection
    _assert(
        incident_store._extract_valid_pattern_record(
            incident_id="INC-MISSTS",
            timestamp_value=None,
            severity="Medium",
            status="Open",
            path="/x/",
            status_code=500,
            reconstruction_error=0.05,
            threshold=0.02,
            top_contributing_features=[],
            ref_now=_FIXED_NOW,
        )
        is None
        and incident_store._extract_valid_pattern_record(
            incident_id="INC-BADTS",
            timestamp_value="not-iso",
            severity="Medium",
            status="Open",
            path="/x/",
            status_code=500,
            reconstruction_error=0.05,
            threshold=0.02,
            top_contributing_features=[],
            ref_now=_FIXED_NOW,
        )
        is None
        and incident_store._extract_valid_pattern_record(
            incident_id="INC-FUTTS",
            timestamp_value=_FIXED_NOW + timedelta(seconds=10),
            severity="Medium",
            status="Open",
            path="/x/",
            status_code=500,
            reconstruction_error=0.05,
            threshold=0.02,
            top_contributing_features=[],
            ref_now=_FIXED_NOW,
        )
        is None,
        "_extract_valid_pattern_record excludes missing, invalid, and future timestamps",
    )


# ---------------------------------------------------------------------------
# Group 7: Service Attribution & Deterministic Precedence
# ---------------------------------------------------------------------------

def test_group_7_service_attribution() -> None:
    print("\n[Group 7] Service Attribution, Precedence & Deduplication")

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        t_base = _FIXED_NOW - timedelta(hours=2)

        with SessionLocal() as sess:
            incidents = [
                # INC-SVC-1: AiopsIncidentRequest -> deterministic (orders-service)
                _make_incident(incident_id="INC-SVC-1", timestamp_utc=t_base, path="/orders/"),
                # INC-SVC-2: exact_request_id log link -> deterministic (payments-service)
                _make_incident(incident_id="INC-SVC-2", timestamp_utc=t_base + timedelta(minutes=1), path="/orders/"),
                # INC-SVC-3: AiopsAnomalyOperation -> deterministic (auth-gateway)
                _make_incident(incident_id="INC-SVC-3", timestamp_utc=t_base + timedelta(minutes=2), path="/orders/"),
                # INC-SVC-4: heuristic endpoint_time_window only -> heuristic (inventory-service)
                _make_incident(incident_id="INC-SVC-4", timestamp_utc=t_base + timedelta(minutes=3), path="/orders/"),
                # INC-SVC-5: heuristic error_proximity only -> heuristic (shipping-service)
                _make_incident(incident_id="INC-SVC-5", timestamp_utc=t_base + timedelta(minutes=4), path="/orders/"),
                # INC-SVC-6: OVERLAP (orders-service via heuristic error_proximity AND deterministic AiopsIncidentRequest)
                # Must count ONCE as deterministic, NEVER twice!
                _make_incident(incident_id="INC-SVC-6", timestamp_utc=t_base + timedelta(minutes=5), path="/orders/"),
                # INC-SVC-7: Unattributed incident (no links, requests, or operations)
                _make_incident(incident_id="INC-SVC-7", timestamp_utc=t_base + timedelta(minutes=6), path="/orders/"),
            ]
            logs = [
                _make_log(log_id="LOG-SVC-1", timestamp_utc=t_base, service="orders-service", request_id="req-det-01"),
                _make_log(log_id="LOG-SVC-2", timestamp_utc=t_base, service="payments-service", request_id="req-det-02"),
                _make_log(log_id="LOG-SVC-3", timestamp_utc=t_base, service="auth-gateway", request_id="req-det-03"),
                _make_log(log_id="LOG-SVC-4", timestamp_utc=t_base, service="inventory-service", request_id=None),
                _make_log(log_id="LOG-SVC-5", timestamp_utc=t_base, service="shipping-service", request_id=None),
                _make_log(log_id="LOG-SVC-6", timestamp_utc=t_base, service="orders-service", request_id="req-overlap-06"),
            ]
            sess.add_all(incidents + logs)
            sess.flush()

            sess.add_all(
                [
                    AiopsIncidentRequest(incident_id="INC-SVC-1", request_id="req-det-01", created_at=t_base),
                    AiopsIncidentLogLink(
                        incident_id="INC-SVC-2",
                        log_id="LOG-SVC-2",
                        correlation_type="exact_request_id",
                        correlation_score=1.0,
                        created_at=t_base,
                    ),
                    AiopsAnomalyOperation(
                        operation_key="op-svc-3",
                        anchor_log_id="LOG-SVC-3",
                        service="auth-gateway",
                        dedup_key="auth-gateway:/orders/",
                        window_hash="hash-svc-3",
                        incident_id="INC-SVC-3",
                        created_at=t_base,
                    ),
                    AiopsIncidentLogLink(
                        incident_id="INC-SVC-4",
                        log_id="LOG-SVC-4",
                        correlation_type="endpoint_time_window",
                        correlation_score=0.6,
                        created_at=t_base,
                    ),
                    AiopsIncidentLogLink(
                        incident_id="INC-SVC-5",
                        log_id="LOG-SVC-5",
                        correlation_type="error_proximity",
                        correlation_score=0.5,
                        created_at=t_base,
                    ),
                    # Overlap for INC-SVC-6 on orders-service: both heuristic link AND deterministic request
                    AiopsIncidentLogLink(
                        incident_id="INC-SVC-6",
                        log_id="LOG-SVC-6",
                        correlation_type="error_proximity",
                        correlation_score=0.5,
                        created_at=t_base,
                    ),
                    AiopsIncidentRequest(incident_id="INC-SVC-6", request_id="req-overlap-06", created_at=t_base),
                ]
            )
            sess.commit()

        res = incident_store.get_incident_patterns(pattern_limit=20, now_utc=_FIXED_NOW)
        svc_by_name = {item["service"]: item for item in res.get("service_patterns", [])}

        orders = svc_by_name.get("orders-service")
        payments = svc_by_name.get("payments-service")
        auth_gw = svc_by_name.get("auth-gateway")
        inventory = svc_by_name.get("inventory-service")
        shipping = svc_by_name.get("shipping-service")

        _assert(
            res["service_attribution_available"] is True
            and orders is not None
            and orders["incident_count"] == 2
            and orders["deterministic_count"] == 2
            and orders["heuristic_count"] == 0,
            "Deterministic precedence deduplicates (INC-SVC-6, orders-service) into 1 deterministic count",
            f"orders={orders}",
        )
        _assert(
            payments is not None
            and payments["deterministic_count"] == 1
            and payments["heuristic_count"] == 0
            and auth_gw is not None
            and auth_gw["deterministic_count"] == 1
            and auth_gw["heuristic_count"] == 0,
            "exact_request_id and AiopsAnomalyOperation classify as deterministic",
            f"payments={payments} auth_gw={auth_gw}",
        )
        _assert(
            inventory is not None
            and inventory["heuristic_count"] == 1
            and inventory["deterministic_count"] == 0
            and shipping is not None
            and shipping["heuristic_count"] == 1
            and shipping["deterministic_count"] == 0,
            "endpoint_time_window and error_proximity classify as heuristic",
            f"inventory={inventory} shipping={shipping}",
        )
        _assert(
            res["summary"]["unattributed_service_incidents"] == 1
            and res["summary"]["deterministic_attributed_incidents"] == 4
            and res["summary"]["heuristic_only_attributed_incidents"] == 2,
            "Counts unattributed (1), deterministic (4), and heuristic-only (2) incidents accurately",
            f"summary={res['summary']}",
        )


# ---------------------------------------------------------------------------
# Group 8: Memory Fallback Parity & Safety Disclosures
# ---------------------------------------------------------------------------

def test_group_8_memory_fallback() -> None:
    print("\n[Group 8] Memory Fallback Capacity (100), Unreliable History & No Fabricated Services")

    with _isolated_app_environment():
        incident_store.clear_incident_history()
        with incident_store._fallback_lock:
            # Seed 105 current incidents -> bounded deque retains newest 100
            for idx in range(105):
                incident_store._fallback_history.append(
                    _fallback_record(
                        incident_id=f"INC-FB-{idx:03d}",
                        timestamp_utc=_FIXED_NOW - timedelta(minutes=105 - idx),
                        path="/fb-orders/",
                        primary_feature="status_code",
                    )
                )
            # Note: since maxlen=100, appending 5 more evicts oldest 5 (total retained = 100)
            retained_len = len(incident_store._fallback_history)

        with patch(
            "app.incident_store._SessionLocal",
            side_effect=OperationalError("SELECT", {}, Exception("simulated db outage")),
        ):
            res_fb = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)

        pat_fb = _pattern_by_signature(
            res_fb, path="/fb-orders/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            retained_len == 100
            and res_fb["storage_mode"] == "memory_fallback"
            and res_fb["partial_coverage"] is True
            and res_fb["fallback_capacity"] == 100
            and res_fb["summary"]["sampled_incidents"] == 100
            and pat_fb is not None
            and pat_fb["occurrence_count"] == 100,
            "Memory fallback enforces 100-record capacity and discloses fallback_capacity=100",
            f"retained={retained_len} mode={res_fb['storage_mode']} summary={res_fb['summary']}",
        )
        _assert(
            res_fb["period_comparison"]["comparison_available"] is False
            and res_fb["period_comparison"]["insufficient_history"] is True
            and res_fb["period_comparison"]["delta_pct"] is None
            and pat_fb is not None
            and pat_fb["period_comparison"]["comparison_available"] is False
            and pat_fb["period_comparison"]["delta_pct"] is None,
            "Memory fallback discloses unreliable historical comparison (comparison_available=False, delta_pct=None)",
        )
        _assert(
            res_fb["service_attribution_available"] is False
            and res_fb["service_patterns"] == []
            and res_fb["summary"]["unattributed_service_incidents"] == 100,
            "Memory fallback does not fabricate service attribution",
        )


# ---------------------------------------------------------------------------
# Group 9: Security & Sanitized Evidence Allow-Listing
# ---------------------------------------------------------------------------

def test_group_9_security_and_evidence_allowlist() -> None:
    print("\n[Group 9] Security Allow-Listing & Sensitive Field Non-Leakage")

    secret_rca = "SECRET_RCA_INTERNAL_ROOT_CAUSE_TOKEN"
    secret_action = "SECRET_ACTION_ROTATE_KEY_NOW"
    secret_log_msg = "SECRET_RAW_LOG_MESSAGE postgresql://FAKE_USER:FAKE_PASS@fake.invalid/db"
    secret_req_id = "req-secret-trace-9988"

    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        t_cur = _FIXED_NOW - timedelta(hours=1)
        with SessionLocal() as sess:
            inc1 = _make_incident(
                incident_id="INC-SEC-01",
                timestamp_utc=t_cur,
                path="/secure-endpoint/",
                rca_summary=secret_rca,
                response_action=secret_action,
            )
            inc2 = _make_incident(
                incident_id="INC-SEC-02",
                timestamp_utc=t_cur + timedelta(minutes=5),
                path="/secure-endpoint/",
                rca_summary=secret_rca,
                response_action=secret_action,
            )
            log1 = _make_log(
                log_id="LOG-SEC-01",
                timestamp_utc=t_cur,
                service="orders-service",
                request_id=secret_req_id,
                message=secret_log_msg,
            )
            sess.add_all([inc1, inc2, log1])
            sess.flush()
            sess.add(
                AiopsIncidentRequest(
                    incident_id="INC-SEC-01",
                    request_id=secret_req_id,
                    created_at=t_cur,
                )
            )
            sess.commit()

        res = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)
        pat = _pattern_by_signature(
            res, path="/secure-endpoint/", status_group="5xx", primary_feature="status_code"
        )
        supp = pat["supporting_incidents"] if pat else []
        serialized = json.dumps(res)

        expected_keys = {"incident_id", "timestamp_utc", "severity", "status"}
        keys_ok = bool(supp) and all(set(item.keys()) == expected_keys for item in supp)
        no_secret_leak = (
            secret_rca not in serialized
            and secret_action not in serialized
            and secret_log_msg not in serialized
            and "FAKE_PASS" not in serialized
            and secret_req_id not in serialized
        )
        _assert(
            keys_ok and no_secret_leak,
            "Supporting evidence contains only allow-listed fields; no RCA, action, log message, or request_id leaked",
            f"keys={[set(i.keys()) for i in supp]} leak_free={no_secret_leak}",
        )


# ---------------------------------------------------------------------------
# Group 10: Performance Caps, Chunking, No N+1 & Determinism
# ---------------------------------------------------------------------------

def test_group_10_performance_chunking_and_determinism() -> None:
    print("\n[Group 10] 2,000 Sample Cap, <=500 Chunking, No N+1 & Determinism")

    # Part A: Candidate cap of 2,000 + chunked service lookup across 620 attributed incidents
    with _isolated_app_environment() as engine:
        SessionLocal = _session_factory(engine)
        t_start = _FIXED_NOW - timedelta(hours=36)

        with SessionLocal() as sess:
            inc_objs = [
                _make_incident(
                    incident_id=f"INC-PERF-{idx:04d}",
                    timestamp_utc=t_start + timedelta(seconds=idx),
                    path="/perf-ep/",
                    primary_feature="status_code",
                )
                for idx in range(2020)
            ]
            # Seed 620 logs and link newest 620 incidents (> 500 chunk boundary)
            log_objs = [
                _make_log(
                    log_id=f"LOG-PERF-{idx:04d}",
                    timestamp_utc=t_start + timedelta(seconds=idx),
                    service="orders-service",
                    request_id=f"req-perf-{idx:04d}",
                )
                for idx in range(1400, 2020)
            ]
            sess.bulk_save_objects(inc_objs)
            sess.bulk_save_objects(log_objs)
            sess.flush()

            link_objs = [
                AiopsIncidentLogLink(
                    incident_id=f"INC-PERF-{idx:04d}",
                    log_id=f"LOG-PERF-{idx:04d}",
                    correlation_type="exact_request_id",
                    correlation_score=1.0,
                    created_at=_FIXED_NOW,
                )
                for idx in range(1400, 2020)
            ]
            sess.bulk_save_objects(link_objs)
            sess.commit()

        with _capture_select_queries(engine) as select_queries:
            res_run1 = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)
            res_run2 = incident_store.get_incident_patterns(now_utc=_FIXED_NOW)

        # Inspect SELECT query IN-clause sizes across a single execution (half of captured)
        single_run_queries = select_queries[: len(select_queries) // 2]
        max_param_batch = 0
        for _stmt, params in single_run_queries:
            if isinstance(params, (tuple, list)):
                max_param_batch = max(max_param_batch, len(params))
            elif isinstance(params, dict):
                max_param_batch = max(max_param_batch, len(params))

        pat_perf = _pattern_by_signature(
            res_run1, path="/perf-ep/", status_group="5xx", primary_feature="status_code"
        )
        _assert(
            res_run1["summary"]["total_matching_incidents"] == 2020
            and res_run1["summary"]["sampled_incidents"] == 2000
            and res_run1["partial_coverage"] is True
            and pat_perf is not None
            and len(pat_perf["supporting_incidents"]) == 5,
            "Enforces 2,000-incident sample cap and caps supporting_incidents at 5",
            f"summary={res_run1['summary']}",
        )
        _assert(
            res_run1 == res_run2,
            "Repeated get_incident_patterns() calls return byte-identical deterministic output",
        )
        _assert(
            0 < max_param_batch <= 510 and len(single_run_queries) <= 20,
            "Service enrichment uses chunked <=500 batches and avoids per-incident N+1 queries",
            f"queries={len(single_run_queries)} max_params={max_param_batch}",
        )

    # Part B: Explicit constant-query N+1 invariance (10 incidents vs 120 incidents)
    def _measure_query_count(incident_count: int) -> int:
        with _isolated_app_environment() as eng:
            Sess = _session_factory(eng)
            t0 = _FIXED_NOW - timedelta(hours=3)
            with Sess() as s:
                s.add_all(
                    [
                        _make_incident(
                            incident_id=f"INC-N1-{i:03d}",
                            timestamp_utc=t0 + timedelta(seconds=i),
                            path="/n1/",
                        )
                        for i in range(incident_count)
                    ]
                )
                s.add_all(
                    [
                        _make_log(
                            log_id=f"LOG-N1-{i:03d}",
                            timestamp_utc=t0 + timedelta(seconds=i),
                            service="orders-service",
                            request_id=f"req-n1-{i:03d}",
                        )
                        for i in range(incident_count)
                    ]
                )
                s.flush()
                s.add_all(
                    [
                        AiopsIncidentRequest(
                            incident_id=f"INC-N1-{i:03d}",
                            request_id=f"req-n1-{i:03d}",
                            created_at=t0,
                        )
                        for i in range(incident_count)
                    ]
                )
                s.commit()

            with _capture_select_queries(eng) as qlog:
                incident_store.get_incident_patterns(now_utc=_FIXED_NOW)
            return len(qlog)

    q_10 = _measure_query_count(10)
    q_120 = _measure_query_count(120)
    _assert(
        q_10 == q_120 and q_10 <= 10,
        "Zero N+1 query scaling: SELECT count is identical for 10 vs 120 attributed incidents",
        f"q_10={q_10} q_120={q_120}",
    )


def main() -> int:
    print("=== Explainable-AIOps Stage 3.3.4.2B Isolated Pattern Tests ===")
    test_group_1_signature_clustering()
    test_group_2_recurrence_and_filtering()
    test_group_3_lifecycle_and_severity()
    test_group_4_anomaly_ratio()
    test_group_5_historical_comparison_and_baseline_cap()
    test_group_6_timestamps_and_utc_boundaries()
    test_group_7_service_attribution()
    test_group_8_memory_fallback()
    test_group_9_security_and_evidence_allowlist()
    test_group_10_performance_chunking_and_determinism()

    print(f"\n=== Summary: {_passed} passed, {_failed} failed ===")
    if _failed > 0:
        print("Failed assertions:")
        for item in _failed_names:
            print(f"  - {item}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
