"""
ecommerce-demo/scripts/test_log_pipeline_integration.py
=========================================================
Stage B3.3 end-to-end integration test suite for the automatic
structured-log -> Stage B3.1 background worker -> Stage B2 pipeline ->
Stage A LSTM inference -> persistent incident lifecycle.

Safety Guarantees:
* Uses ONLY temporary file-backed SQLite databases with NullPool,
  check_same_thread=False, WAL mode, PRAGMA foreign_keys=ON,
  busy_timeout=5000, and BEGIN IMMEDIATE.
* Binds incident_store, log_ingestion, and log_anomaly_pipeline to the
  same isolated engine and verifies none reference app.database.engine.
* Never modifies ML artifacts, scalers, thresholds, or application code.
* Every test guarantees ordered cleanup via try/finally + ExitStack.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
import tempfile
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional
from unittest.mock import patch

from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import selectinload
from sqlalchemy.pool import NullPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as anomaly_detection
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
from app.anomaly_detection import AnomalyResult, FEATURE_NAMES
from app.incident_models import (
    AiopsAnomalyOperation,
    AiopsIncident,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
    AiopsLogInferenceState,
    AiopsLogPipelineCheckpoint,
)
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []

_TEST_THRESHOLD = 0.025898804888129234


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
    """Create an isolated WAL file-backed SQLite engine matching Stage B2."""
    engine = create_engine(
        f"sqlite:///{db_path}",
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


def _fake_result(
    *,
    is_anomaly: bool = False,
    mse: Optional[float] = None,
    error_message: Optional[str] = None,
) -> AnomalyResult:
    if error_message is not None:
        return AnomalyResult(
            window_ready=False,
            is_anomaly=False,
            reconstruction_error=None,
            threshold=_TEST_THRESHOLD,
            window_size=10,
            error_message=error_message,
        )
    score = mse if mse is not None else (0.195 if is_anomaly else 0.008)
    return AnomalyResult(
        window_ready=True,
        is_anomaly=is_anomaly,
        reconstruction_error=score,
        threshold=_TEST_THRESHOLD,
        window_size=10,
        feature_vector=[{"feature": f, "value": 0.0} for f in FEATURE_NAMES],
        per_feature_errors=[
            {"feature": "response_time_ms", "mse": score},
            {"feature": "log_response_time", "mse": round(score * 0.5, 6)},
            {"feature": "is_http_error", "mse": round(score * 0.2, 6)},
        ],
        error_message=None,
    )


@contextmanager
def _isolated_environment():
    """
    Create an isolated WAL SQLite database bound to all three AIOps stores
    and enforce strict setup tracking and worker-safe teardown ordering on exit.
    """
    tmpdir: Optional[tempfile.TemporaryDirectory] = None
    engine = None
    exit_stack = ExitStack()

    incident_fallback_saved = False
    saved_incident_fallback: list[dict[str, Any]] = []
    log_fallback_saved = False
    saved_log_fallback: list[dict[str, Any]] = []
    detector_state_saved = False
    saved_detector_window: list[Any] = []
    saved_latest_detection_result: Any = None

    incident_store_bound = False
    log_store_bound = False
    pipeline_store_bound = False

    try:
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_b3_e2e_")
        db_file = Path(tmpdir.name) / "pipeline_e2e.db"
        engine = _new_file_wal_engine(db_file)

        # Snapshot pre-existing global state under each module's lock before clearing
        with incident_store._fallback_lock:
            saved_incident_fallback = copy.deepcopy(list(incident_store._fallback_history))
            incident_fallback_saved = True
        with log_ingestion._fallback_lock:
            saved_log_fallback = copy.deepcopy(list(log_ingestion._log_fallback))
            log_fallback_saved = True
        with anomaly_detection._window_lock:
            saved_detector_window = [
                copy.deepcopy(item) for item in anomaly_detection._window
            ]
            saved_latest_detection_result = copy.deepcopy(
                app_main._latest_detection_result
            )
            detector_state_saved = True

        # Bind all three stores to the identical isolated engine before lifespan
        incident_store.configure_incident_store(engine)
        incident_store_bound = True
        log_ingestion.configure_log_store(engine)
        log_store_bound = True
        pipeline.configure_pipeline_store(engine)
        pipeline_store_bound = True

        incident_store.clear_incident_history()
        log_ingestion.clear_log_fallback()
        anomaly_detection.reset_window()

        yield engine, exit_stack
    finally:
        # 1. Bounded worker shutdown with retry before touching shared resources
        stopped = pipeline.stop_pipeline_worker(timeout=5.0)
        worker_status = pipeline.get_pipeline_worker_status()
        if not (stopped and not worker_status["thread_alive"]):
            stopped = pipeline.stop_pipeline_worker(timeout=5.0)
            worker_status = pipeline.get_pipeline_worker_status()

        worker_stopped = bool(stopped and not worker_status["thread_alive"])
        _assert(
            worker_stopped,
            "Cleanup stopped pipeline worker cleanly",
            f"stopped={stopped}, status={worker_status}",
        )
        if not worker_stopped:
            # Preserve store bindings, snapshots, engine, tmpdir, and patches
            # because the live worker thread may still be referencing them.
            raise RuntimeError(
                f"Pipeline worker remained alive after bounded shutdown attempts: {worker_status}"
            )

        try:
            # 2-4. Restore only store bindings that were configured
            if incident_store_bound:
                incident_store.configure_incident_store(None)
            if log_store_bound:
                log_ingestion.configure_log_store(None)
            if pipeline_store_bound:
                pipeline.configure_pipeline_store(None)

            # 5. Restore only global states that were successfully snapshotted
            if incident_fallback_saved:
                with incident_store._fallback_lock:
                    incident_store._fallback_history.clear()
                    incident_store._fallback_history.extend(saved_incident_fallback)
            if log_fallback_saved:
                with log_ingestion._fallback_lock:
                    log_ingestion._log_fallback.clear()
                    log_ingestion._log_fallback.extend(saved_log_fallback)
            if detector_state_saved:
                with anomaly_detection._window_lock:
                    anomaly_detection._window.clear()
                    anomaly_detection._window.extend(saved_detector_window)
                    app_main._latest_detection_result = saved_latest_detection_result
        finally:
            # 6. Dispose isolated engine and clean temporary directory safely
            try:
                if engine is not None:
                    engine.dispose()
            finally:
                try:
                    if tmpdir is not None:
                        tmpdir.cleanup()
                finally:
                    # 7. Restore environment variables and monkeypatches last
                    exit_stack.close()


async def _asgi_request(
    method: str,
    path: str,
    payload: Any = None,
    raw_body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
) -> tuple[int, dict, dict[str, str]]:
    """Invoke the real FastAPI ASGI app in-process without external dependencies."""
    body = (
        raw_body
        if raw_body is not None
        else (json.dumps(payload).encode("utf-8") if payload is not None else b"")
    )
    raw_headers = [(b"host", b"testserver"), (b"content-type", b"application/json")]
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
        "root_path": "",
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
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
    raw_resp = b"".join(resp_chunks).decode("utf-8")
    return status_code, json.loads(raw_resp) if raw_resp else {}, resp_headers


async def _wait_until(
    predicate: Callable[[], bool],
    *,
    timeout: float = 8.0,
    interval: float = 0.05,
) -> bool:
    """Asynchronously poll predicate without blocking the event loop."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(interval)
    return bool(predicate())


def _build_log_entry(
    *,
    service: str,
    path: str = "/products/",
    method: str = "GET",
    status_code: int = 200,
    response_time_ms: float = 25.0,
    timestamp_utc: datetime,
    request_id: Optional[str] = None,
    severity: str = "INFO",
    message: str = "E2E pipeline integration log entry",
) -> dict[str, Any]:
    return {
        "timestamp_utc": timestamp_utc.isoformat(),
        "source": "ecommerce_app",
        "service": service,
        "severity": severity,
        "event": "http_request",
        "request_id": request_id or f"req-e2e-{uuid.uuid4().hex[:10]}",
        "method": method,
        "path": path,
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "message": message,
    }


def _assert_stores_isolated(engine) -> None:
    _assert(
        incident_store._active_engine is engine
        and incident_store._active_engine is not app_db.engine,
        "incident_store bound to isolated WAL SQLite (not ecommerce_db)",
    )
    _assert(
        log_ingestion._active_engine is engine
        and log_ingestion._active_engine is not app_db.engine,
        "log_ingestion bound to isolated WAL SQLite (not ecommerce_db)",
    )
    _assert(
        pipeline._active_engine is engine
        and pipeline._active_engine is not app_db.engine,
        "log_anomaly_pipeline bound to isolated WAL SQLite (not ecommerce_db)",
    )


# ---------------------------------------------------------------------------
# Integration Tests 1..10
# ---------------------------------------------------------------------------

def test_01_store_binding_lifespan_checkpoint_and_shutdown() -> None:
    print("\n[1] Store binding, lifespan init, checkpoint creation, worker start/stop")
    with _isolated_environment() as (engine, _stack):
        _assert_stores_isolated(engine)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                st = pipeline.get_pipeline_worker_status()
                _assert(st["running"] and st["thread_alive"], "Lifespan starts background worker")
                _assert(
                    anomaly_detection.get_detector_status()["window_size"] == 0,
                    "Live middleware window starts clean",
                )

            st_after = pipeline.get_pipeline_worker_status()
            _assert(
                not st_after["running"] and not st_after["thread_alive"],
                "Lifespan exit cleanly stops worker",
            )

        asyncio.run(_run())

        tables = set(inspect(engine).get_table_names())
        for tbl in (
            "aiops_incidents",
            "aiops_incident_events",
            "aiops_logs",
            "aiops_incident_requests",
            "aiops_incident_log_links",
            "aiops_log_pipeline_checkpoints",
            "aiops_anomaly_operations",
            "aiops_anomaly_dedup_locks",
            "aiops_log_inference_state",
        ):
            _assert(tbl in tables, f"Table initialized during lifespan: {tbl}")

        with pipeline._SessionLocal() as sess:
            cps = sess.execute(select(AiopsLogPipelineCheckpoint)).scalars().all()
            _assert(
                len(cps) == 1 and cps[0].pipeline_name == pipeline.PIPELINE_NAME,
                "Activation checkpoint created once on startup",
            )


def test_02_real_ingestion_and_real_lstm_pipeline() -> None:
    print("\n[2] Real ingestion -> real Stage A LSTM inference -> persisted inference & incident check")
    with _isolated_environment() as (engine, _stack):
        _assert_stores_isolated(engine)
        svc = "real-e2e-svc"
        base_ts = datetime.now(timezone.utc) - timedelta(seconds=90)
        cyclic = [
            ("/health", 200, 25.0),
            ("/products/", 200, 28.0),
            ("/debug/test-latency", 200, 135.0),
        ]
        entries = []
        for i in range(9):
            ep, sc, rt = cyclic[i % len(cyclic)]
            entries.append(
                _build_log_entry(
                    service=svc,
                    path=ep,
                    status_code=sc,
                    response_time_ms=rt,
                    timestamp_utc=base_ts + timedelta(seconds=i * 3),
                )
            )
        target_req_id = f"req-real-lstm-{uuid.uuid4().hex[:8]}"
        entries.append(
            _build_log_entry(
                service=svc,
                path="/orders/",
                method="POST",
                status_code=500,
                response_time_ms=4800.0,
                severity="ERROR",
                request_id=target_req_id,
                timestamp_utc=base_ts + timedelta(seconds=30),
                message="Simulated payment/order latency spike",
            )
        )

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                status, resp, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"logs": entries},
                )
                _assert(
                    status == 200
                    and resp.get("service") == "ecommerce-aiops"
                    and resp.get("received") == 10
                    and resp.get("accepted") == 10
                    and resp.get("persisted") == 10
                    and resp.get("failed") == 0
                    and len(resp.get("log_ids", [])) == 10,
                    "POST /aiops/logs/ingest preserves exact response schema and persists 10 logs",
                )

                target_log_id = resp["log_ids"][9]

                def _done() -> bool:
                    with pipeline._SessionLocal() as sess:
                        row = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id == target_log_id
                            )
                        ).scalar_one_or_none()
                        return (
                            row is not None
                            and row.status == "completed"
                            and row.correlation_status != "pending"
                        )

                reached = await _wait_until(_done, timeout=15.0)
                _assert(reached, "Worker processed real 10-log window to completion")

                with pipeline._SessionLocal() as sess:
                    st_row = sess.execute(
                        select(AiopsLogInferenceState).where(
                            AiopsLogInferenceState.log_id == target_log_id
                        )
                    ).scalar_one()
                    _assert(
                        st_row.reconstruction_error is not None
                        and st_row.threshold is not None
                        and st_row.threshold > 0.0
                        and st_row.is_anomaly == (st_row.reconstruction_error > st_row.threshold),
                        "Persisted inference state records real reconstruction_error, threshold, and is_anomaly",
                        f"mse={st_row.reconstruction_error}, threshold={st_row.threshold}, is_anomaly={st_row.is_anomaly}",
                    )

                    if st_row.is_anomaly:
                        _assert(
                            st_row.incident_id is not None
                            and st_row.initial_incident_id == st_row.incident_id,
                            "Anomalous real LSTM evaluation created and linked an incident",
                        )
                        inc = sess.execute(
                            select(AiopsIncident)
                            .options(selectinload(AiopsIncident.events))
                            .where(AiopsIncident.incident_id == st_row.incident_id)
                        ).scalar_one_or_none()
                        op = sess.execute(
                            select(AiopsAnomalyOperation).where(
                                AiopsAnomalyOperation.incident_id == st_row.incident_id
                            )
                        ).scalar_one_or_none()
                        req_map = sess.execute(
                            select(AiopsIncidentRequest).where(
                                AiopsIncidentRequest.incident_id == st_row.incident_id
                            )
                        ).scalar_one_or_none()
                        links = sess.execute(
                            select(AiopsIncidentLogLink).where(
                                AiopsIncidentLogLink.incident_id == st_row.incident_id
                            )
                        ).scalars().all()
                        _assert(
                            inc is not None
                            and inc.status == "Open"
                            and len(inc.events) == 1
                            and inc.events[0].event_type == "incident_created"
                            and op is not None
                            and op.operation_key == st_row.operation_key
                            and req_map is not None
                            and req_map.request_id == target_req_id
                            and len(links) >= 1,
                            "Real LSTM anomaly persisted incident, audit event, operation, request map, and correlation link",
                        )
                    else:
                        incs = sess.execute(select(AiopsIncident)).scalars().all()
                        _assert(
                            st_row.incident_id is None and len(incs) == 0,
                            "Normal real LSTM evaluation persisted no incident",
                        )

                _assert(
                    anomaly_detection.get_detector_status()["window_size"] == 0,
                    "Ingest API /aiops/logs/ingest did not pollute live middleware LSTM window",
                )

        asyncio.run(_run())


def test_03_non_blocking_http_under_slow_inference() -> None:
    print("\n[3] Non-blocking HTTP ingestion while inference is deliberately paused")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        inf_entered = threading.Event()
        inf_release = threading.Event()

        def _blocking_eval(_obs_window):
            inf_entered.set()
            inf_release.wait(timeout=5.0)
            return _fake_result(is_anomaly=True, mse=0.25)

        stack.enter_context(
            patch.object(pipeline, "evaluate_observation_window", side_effect=_blocking_eval)
        )

        svc = "slow-inf-svc"
        base_ts = datetime.now(timezone.utc) - timedelta(seconds=60)
        entries = [
            _build_log_entry(
                service=svc,
                path="/orders/" if i == 9 else "/products/",
                status_code=500 if i == 9 else 200,
                response_time_ms=4100.0 if i == 9 else 20.0,
                timestamp_utc=base_ts + timedelta(seconds=i * 2),
            )
            for i in range(10)
        ]

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                t_start = time.monotonic()
                status, resp, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"logs": entries},
                )
                http_elapsed = time.monotonic() - t_start
                _assert(
                    status == 200 and resp.get("persisted") == 10,
                    "Ingest returned HTTP 200 while worker inference is gated",
                )
                _assert(
                    not inf_release.is_set() and http_elapsed < 1.0,
                    "HTTP response returned immediately without blocking on inference",
                    f"http_elapsed={http_elapsed:.3f}s",
                )

                entered = await _wait_until(inf_entered.is_set, timeout=5.0)
                _assert(entered, "Background worker entered evaluate_observation_window()")
                inf_release.set()

                target_lid = resp["log_ids"][9]

                def _completed() -> bool:
                    with pipeline._SessionLocal() as sess:
                        st = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id == target_lid
                            )
                        ).scalar_one_or_none()
                        return st is not None and st.status == "completed" and st.incident_id is not None

                _assert(
                    await _wait_until(_completed, timeout=8.0),
                    "After releasing gate, worker finished incident persistence",
                )

        asyncio.run(_run())


def test_04_validation_failures_and_memory_fallback_do_not_notify() -> None:
    print("\n[4] Validation failures and memory_fallback do not notify worker")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        notify_mock = stack.enter_context(
            patch.object(app_main, "notify_pipeline_worker", wraps=pipeline.notify_pipeline_worker)
        )

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                # 422 empty message
                st_422, _, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"message": "   "},
                )
                # 400 malformed JSON
                st_400, _, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    raw_body=b"{invalid json",
                )
                # 200 degraded memory_fallback (persisted == 0, accepted == 2)
                with patch.object(
                    log_ingestion,
                    "_SessionLocal",
                    side_effect=OperationalError("stmt", {}, Exception("simulated outage")),
                ):
                    st_fb, resp_fb, _ = await _asgi_request(
                        "POST",
                        "/aiops/logs/ingest",
                        payload={
                            "logs": [
                                _build_log_entry(
                                    service="fb-svc",
                                    timestamp_utc=datetime.now(timezone.utc) - timedelta(seconds=5),
                                ),
                                _build_log_entry(
                                    service="fb-svc",
                                    timestamp_utc=datetime.now(timezone.utc) - timedelta(seconds=4),
                                ),
                            ]
                        },
                    )

                _assert(
                    st_422 == 422 and st_400 == 400,
                    "Invalid ingestion payloads return 422 and 400",
                )
                _assert(
                    st_fb == 200
                    and resp_fb.get("accepted") == 2
                    and resp_fb.get("persisted") == 0
                    and resp_fb.get("storage_backend") == "memory_fallback",
                    "DB outage returns memory_fallback with accepted=2 and persisted=0",
                )
                _assert(
                    notify_mock.call_count == 0,
                    "Neither validation errors nor memory_fallback triggered notify_pipeline_worker()",
                    f"call_count={notify_mock.call_count}",
                )

        asyncio.run(_run())


def test_05_duplicate_logs_and_incident_deduplication() -> None:
    print("\n[5] Duplicate log skip and active incident deduplication")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        stack.enter_context(
            patch.object(
                pipeline,
                "evaluate_observation_window",
                return_value=_fake_result(is_anomaly=True, mse=0.24),
            )
        )

        svc = "dedup-e2e-svc"
        base_ts = datetime.now(timezone.utc) - timedelta(seconds=90)
        ts_9 = base_ts + timedelta(seconds=30)

        first_batch = [
            _build_log_entry(
                service=svc,
                path="/products/",
                status_code=200,
                response_time_ms=25.0,
                timestamp_utc=base_ts + timedelta(seconds=i * 3),
            )
            for i in range(9)
        ]
        first_batch.append(
            _build_log_entry(
                service=svc,
                path="/orders/",
                method="POST",
                status_code=500,
                response_time_ms=4100.0,
                severity="ERROR",
                request_id="req-dup-e2e-001",
                timestamp_utc=ts_9,
                message="Initial checkout 500 error",
            )
        )

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                _, r1, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"logs": first_batch},
                )
                lid_initial = r1["log_ids"][9]

                def _inc_ready() -> bool:
                    with pipeline._SessionLocal() as sess:
                        st = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id == lid_initial
                            )
                        ).scalar_one_or_none()
                        return st is not None and st.status == "completed" and st.incident_id is not None

                _assert(await _wait_until(_inc_ready, timeout=8.0), "Initial anomaly created Open incident")

                with pipeline._SessionLocal() as sess:
                    inc_id = sess.execute(
                        select(AiopsLogInferenceState.incident_id).where(
                            AiopsLogInferenceState.log_id == lid_initial
                        )
                    ).scalar_one()

                # Ingest exact duplicate request_id + timestamp + endpoint + status + latency
                dup_entry = _build_log_entry(
                    service=svc,
                    path="/orders/",
                    method="POST",
                    status_code=500,
                    response_time_ms=4100.0,
                    severity="ERROR",
                    request_id="req-dup-e2e-001",
                    timestamp_utc=ts_9,
                    message="Retransmitted duplicate request log",
                )
                # Plus second distinct fault on same service:/orders/ while Open incident active
                second_fault = _build_log_entry(
                    service=svc,
                    path="/orders/",
                    method="POST",
                    status_code=503,
                    response_time_ms=4400.0,
                    severity="CRITICAL",
                    request_id="req-dup-e2e-002",
                    timestamp_utc=ts_9 + timedelta(seconds=5),
                    message="Subsequent fault during active incident",
                )

                _, r2, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"logs": [dup_entry, second_fault]},
                )
                lid_dup, lid_second = r2["log_ids"][0], r2["log_ids"][1]

                def _followup_done() -> bool:
                    with pipeline._SessionLocal() as sess:
                        rows = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id.in_([lid_dup, lid_second])
                            )
                        ).scalars().all()
                        return len(rows) == 2 and all(
                            r.status in ("skipped", "completed") for r in rows
                        )

                _assert(await _wait_until(_followup_done, timeout=8.0), "Duplicate and active-dedup logs processed")

                with pipeline._SessionLocal() as sess:
                    st_dup = sess.execute(
                        select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == lid_dup)
                    ).scalar_one()
                    st_second = sess.execute(
                        select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == lid_second)
                    ).scalar_one()
                    all_incs = sess.execute(select(AiopsIncident)).scalars().all()

                _assert(
                    st_dup.status == "skipped" and st_dup.skip_reason == "duplicate_log",
                    "Exact duplicate request log skipped as duplicate_log",
                )
                _assert(
                    st_second.status == "completed"
                    and st_second.deduplicated is True
                    and st_second.skip_reason == "active_incident_exists"
                    and st_second.incident_id == inc_id,
                    "Second fault deduplicated against existing active incident",
                )
                _assert(len(all_incs) == 1, "Zero duplicate Open incidents created", f"count={len(all_incs)}")

        asyncio.run(_run())


def test_06_100_log_batch_multi_pass_draining() -> None:
    print("\n[6] 100-log batch drains across multiple bounded worker passes")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        stack.enter_context(
            patch.object(
                pipeline,
                "evaluate_observation_window",
                return_value=_fake_result(is_anomaly=False, mse=0.006),
            )
        )

        svc = "burst-100-svc"
        base_ts = datetime.now(timezone.utc) - timedelta(seconds=150)
        entries = [
            _build_log_entry(
                service=svc,
                path="/products/",
                status_code=200,
                response_time_ms=22.0 + (i % 10),
                timestamp_utc=base_ts + timedelta(seconds=i),
                message=f"Burst log {i + 1}",
            )
            for i in range(100)
        ]

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                startup_ready = await _wait_until(
                    lambda: pipeline.get_pipeline_worker_status()["passes_completed"] >= 1,
                    timeout=5.0,
                )
                _assert(startup_ready, "worker startup initial pass completed")
                passes_before = pipeline.get_pipeline_worker_status()["passes_completed"]
                status, resp, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"logs": entries},
                )
                _assert(
                    status == 200 and resp.get("persisted") == 100,
                    "Ingested full 100-log batch in single HTTP call",
                )

                def _all_drained() -> bool:
                    with pipeline._SessionLocal() as sess:
                        rows = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.service == svc
                            )
                        ).scalars().all()
                        return len(rows) == 100 and all(
                            r.status in ("completed", "insufficient_window") for r in rows
                        )

                drained = await _wait_until(_all_drained, timeout=12.0)
                await _wait_until(
                    lambda: (
                        pipeline.get_pipeline_worker_status()["passes_completed"]
                        - passes_before
                    ) >= 4,
                    timeout=5.0,
                )
                passes_after = pipeline.get_pipeline_worker_status()["passes_completed"]

                with pipeline._SessionLocal() as sess:
                    rows = sess.execute(
                        select(AiopsLogInferenceState).where(
                            AiopsLogInferenceState.service == svc
                        )
                    ).scalars().all()
                    ins_count = sum(1 for r in rows if r.status == "insufficient_window")
                    comp_count = sum(1 for r in rows if r.status == "completed")
                    incs = sess.execute(select(AiopsIncident)).scalars().all()

                _assert(drained, "All 100 logs drained completely via worker passes")
                _assert(
                    (passes_after - passes_before) >= 4,
                    "100-log burst drained across multiple bounded 25-item passes",
                    f"passes_delta={passes_after - passes_before}",
                )
                _assert(
                    ins_count == 9 and comp_count == 91 and len(incs) == 0,
                    "Exactly 9 insufficient_window and 91 normal completed logs persisted",
                    f"ins={ins_count}, comp={comp_count}, incs={len(incs)}",
                )

        asyncio.run(_run())


def test_07_startup_recovery_and_checkpoint_non_replay() -> None:
    print("\n[7] Startup recovery (inference_recorded, stale processing, pending correlation) & pre-activation non-replay")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        t_act = datetime.now(timezone.utc) - timedelta(minutes=3)

        # Initialize stores with explicit checkpoint timestamp BEFORE seeding pre/post logs
        incident_store.init_incident_store()
        log_ingestion.init_log_store()
        pipeline.init_pipeline_store(activated_at_utc=t_act)

        pre_lid = f"LOG-PRE-{uuid.uuid4().hex[:8].upper()}"
        inf_lid = f"LOG-INFREC-{uuid.uuid4().hex[:8].upper()}"
        stale_lid = f"LOG-STALE-{uuid.uuid4().hex[:8].upper()}"
        corr_lid = f"LOG-CORR-{uuid.uuid4().hex[:8].upper()}"
        corr_inc_rec = incident_store.create_incident_record(
            path="/orders/",
            status_code=500,
            response_time_ms=3400.0,
            reconstruction_error=0.29,
            threshold=_TEST_THRESHOLD,
            request_id="req-rec-corr-1",
        )
        existing_corr_inc_id = corr_inc_rec["incident_id"]

        with pipeline._SessionLocal() as sess:
            # 1) Pre-activation historical log (must never be replayed)
            sess.add(
                AiopsLog(
                    log_id=pre_lid,
                    timestamp_utc=t_act - timedelta(seconds=60),
                    ingested_at=t_act - timedelta(seconds=60),
                    source="ecommerce_app",
                    service="pre-hist-svc",
                    severity="ERROR",
                    event="http_request",
                    method="POST",
                    path="/orders/",
                    status_code=500,
                    response_time_ms=4500.0,
                    message="Pre-activation log",
                )
            )
            # 2) Durable `inference_recorded` row at attempt_count=3 (no TF rerun allowed)
            sess.add(
                AiopsLog(
                    log_id=inf_lid,
                    timestamp_utc=t_act + timedelta(seconds=10),
                    ingested_at=t_act + timedelta(seconds=10),
                    source="ecommerce_app",
                    service="rec-inf-svc",
                    severity="ERROR",
                    event="http_request",
                    request_id="req-rec-inf-01",
                    method="POST",
                    path="/payments/",
                    status_code=503,
                    response_time_ms=3900.0,
                    message="Crashed before Tx4 commit",
                )
            )
            # 3) Stale `processing` claim (claimed > 120s ago at attempt_count=3)
            sess.add(
                AiopsLog(
                    log_id=stale_lid,
                    timestamp_utc=t_act + timedelta(seconds=15),
                    ingested_at=t_act + timedelta(seconds=15),
                    source="ecommerce_app",
                    service="rec-stale-svc",
                    severity="INFO",
                    event="http_request",
                    method="GET",
                    path="/products/",
                    status_code=200,
                    response_time_ms=24.0,
                    message="Stale claim log",
                )
            )
            # 4) Pending correlation log & pre-existing incident
            sess.add(
                AiopsIncident(
                    incident_id=existing_corr_inc_id,
                    timestamp_utc=t_act + timedelta(seconds=20),
                    updated_at=t_act + timedelta(seconds=20),
                    severity="High",
                    path="/orders/",
                    status_code=500,
                    response_time_ms=3400.0,
                    reconstruction_error=0.29,
                    threshold=_TEST_THRESHOLD,
                    top_contributing_features=[],
                    status="Open",
                )
            )
            sess.flush()
            sess.add(
                AiopsIncidentRequest(
                    incident_id=existing_corr_inc_id,
                    request_id="req-rec-corr-1",
                    created_at=t_act + timedelta(seconds=20),
                )
            )
            sess.add(
                AiopsLog(
                    log_id=corr_lid,
                    timestamp_utc=t_act + timedelta(seconds=20),
                    ingested_at=t_act + timedelta(seconds=20),
                    source="ecommerce_app",
                    service="rec-corr-svc",
                    severity="ERROR",
                    event="http_request",
                    request_id="req-rec-corr-1",
                    method="POST",
                    path="/orders/",
                    status_code=500,
                    response_time_ms=3400.0,
                    message="Pending correlation target log",
                )
            )
            sess.flush()
            sess.add(
                AiopsLogInferenceState(
                    log_id=inf_lid,
                    service="rec-inf-svc",
                    status="inference_recorded",
                    attempt_count=3,
                    persistence_attempts=0,
                    is_anomaly=True,
                    reconstruction_error=0.31,
                    threshold=_TEST_THRESHOLD,
                    top_features_json=[
                        {
                            "rank": 1,
                            "feature": "response_time_ms",
                            "reconstruction_error": 0.31,
                            "metric_type": "reconstruction_error_contribution",
                            "note": "stat",
                        }
                    ],
                    window_hash="rec_hash_001",
                    dedup_key="rec-inf-svc:/payments/",
                    operation_key=f"log_lstm:rec_{uuid.uuid4().hex[:16]}",
                    claimed_at=t_act + timedelta(seconds=10),
                    inference_completed_at=t_act + timedelta(seconds=10),
                )
            )
            sess.add(
                AiopsLogInferenceState(
                    log_id=stale_lid,
                    service="rec-stale-svc",
                    status="processing",
                    attempt_count=3,
                    claimed_at=t_act - timedelta(minutes=10),
                )
            )
            sess.add(
                AiopsLogInferenceState(
                    log_id=corr_lid,
                    service="rec-corr-svc",
                    status="completed",
                    attempt_count=1,
                    is_anomaly=True,
                    reconstruction_error=0.29,
                    threshold=_TEST_THRESHOLD,
                    window_hash="rec_corr_hash_1",
                    dedup_key="rec-corr-svc:/orders/",
                    operation_key=f"log_lstm:corr_{uuid.uuid4().hex[:16]}",
                    initial_incident_id=existing_corr_inc_id,
                    incident_id=existing_corr_inc_id,
                    correlation_status="pending",
                    claimed_at=t_act + timedelta(seconds=20),
                    processed_at=t_act + timedelta(seconds=20),
                )
            )
            sess.commit()

        mock_tf = stack.enter_context(
            patch.object(
                pipeline,
                "evaluate_observation_window",
                side_effect=AssertionError("TensorFlow must NOT re-run during startup recovery"),
            )
        )

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                def _recovered() -> bool:
                    with pipeline._SessionLocal() as sess:
                        st_inf = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id == inf_lid
                            )
                        ).scalar_one()
                        st_stale = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id == stale_lid
                            )
                        ).scalar_one()
                        st_corr = sess.execute(
                            select(AiopsLogInferenceState).where(
                                AiopsLogInferenceState.log_id == corr_lid
                            )
                        ).scalar_one()
                        return (
                            st_inf.status == "completed"
                            and st_inf.incident_id is not None
                            and st_stale.status == "failed_permanent"
                            and st_corr.correlation_status == "completed"
                        )

                ok = await _wait_until(_recovered, timeout=10.0)
                _assert(ok, "Lifespan startup pass recovered all 3 pending pipeline states")

            # Restart FastAPI lifespan a second time and verify checkpoint stability
            async with fastapi_app.router.lifespan_context(fastapi_app):
                pass

        asyncio.run(_run())

        with pipeline._SessionLocal() as sess:
            pre_st = sess.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == pre_lid)
            ).scalar_one_or_none()
            inf_st = sess.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == inf_lid)
            ).scalar_one()
            links_corr = sess.execute(
                select(AiopsIncidentLogLink).where(
                    AiopsIncidentLogLink.incident_id == existing_corr_inc_id
                )
            ).scalars().all()
            cp = sess.execute(select(AiopsLogPipelineCheckpoint)).scalar_one()

        _assert(mock_tf.call_count == 0, "Zero TensorFlow calls executed during startup recovery")
        _assert(pre_st is None, "Pre-activation historical log remained untouched across restarts")
        _assert(
            inf_st.incident_id is not None and inf_st.incident_id != existing_corr_inc_id,
            "inference_recorded row recovered into its own dynamically generated Open incident",
        )
        _assert(len(links_corr) >= 1, "Pending correlation row linked incident logs during startup")
        _assert(
            pipeline._normalize_utc_dt(cp.activated_at_utc) == pipeline._normalize_utc_dt(t_act),
            "Checkpoint activated_at_utc preserved across restart",
        )


def test_08_auto_analyze_disabled_allows_manual_processing() -> None:
    print("\n[8] AIOPS_AUTO_ANALYZE_LOGS=false disables worker while manual processing works")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        stack.enter_context(patch.dict(os.environ, {"AIOPS_AUTO_ANALYZE_LOGS": "false"}))
        stack.enter_context(
            patch.object(
                pipeline,
                "evaluate_observation_window",
                return_value=_fake_result(is_anomaly=True, mse=0.28),
            )
        )

        svc = "manual-only-svc"
        base_ts = datetime.now(timezone.utc) - timedelta(seconds=60)
        entries = [
            _build_log_entry(
                service=svc,
                path="/orders/" if i == 9 else "/products/",
                status_code=500 if i == 9 else 200,
                response_time_ms=4300.0 if i == 9 else 20.0,
                timestamp_utc=base_ts + timedelta(seconds=i * 2),
            )
            for i in range(10)
        ]

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                w_st = pipeline.get_pipeline_worker_status()
                _assert(
                    not w_st["running"]
                    and not w_st["thread_alive"]
                    and not w_st["auto_analyze_enabled"],
                    "Worker did not start when AIOPS_AUTO_ANALYZE_LOGS=false",
                )
                status, resp, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={"logs": entries},
                )
                _assert(
                    status == 200 and resp.get("persisted") == 10,
                    "Ingestion still persists logs normally when auto-analysis is disabled",
                )
                await asyncio.sleep(0.25)
                with pipeline._SessionLocal() as sess:
                    states_before = sess.execute(
                        select(AiopsLogInferenceState).where(
                            AiopsLogInferenceState.service == svc
                        )
                    ).scalars().all()
                _assert(
                    len(states_before) == 0,
                    "Automatic analysis remained idle with 0 inference rows created",
                )

                manual_summary = await asyncio.to_thread(pipeline.process_pending_logs)
                _assert(
                    manual_summary["processed"] == 10
                    and manual_summary["incidents_created"] == 1,
                    "Manual process_pending_logs() remains functional when auto-analysis is disabled",
                )

        asyncio.run(_run())


def test_09_invalid_env_config_does_not_crash_startup() -> None:
    print("\n[9] Invalid environment configuration does not crash FastAPI startup")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        stack.enter_context(patch.dict(os.environ, {"AIOPS_AUTO_ANALYZE_LOGS": "invalid_bool_val"}))

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                w_st = pipeline.get_pipeline_worker_status()
                _assert(
                    not w_st["running"] and not w_st["thread_alive"],
                    "Invalid env config keeps automatic background worker safely disabled",
                )
                status, resp, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload=_build_log_entry(
                        service="invalid-env-svc",
                        timestamp_utc=datetime.now(timezone.utc) - timedelta(seconds=5),
                    ),
                )
                _assert(
                    status == 200 and resp.get("persisted") == 1,
                    "FastAPI startup and HTTP ingestion remain healthy under invalid pipeline env config",
                )

        asyncio.run(_run())


def test_10_worker_exception_resilience_and_idempotent_shutdown() -> None:
    print("\n[10] Worker exception resilience and clean, idempotent shutdown")
    with _isolated_environment() as (engine, stack):
        _assert_stores_isolated(engine)
        stack.enter_context(
            patch.object(
                pipeline,
                "evaluate_observation_window",
                return_value=_fake_result(is_anomaly=False, mse=0.005),
            )
        )

        orig_process = pipeline.process_pending_logs
        attempt_counter = {"n": 0}

        def _flaky_process(*args, **kwargs):
            attempt_counter["n"] += 1
            if attempt_counter["n"] == 1:
                raise RuntimeError("Simulated transient worker failure")
            return orig_process(*args, **kwargs)

        stack.enter_context(
            patch.object(pipeline, "process_pending_logs", side_effect=_flaky_process)
        )

        svc = "resilience-svc"
        base_ts = datetime.now(timezone.utc) - timedelta(seconds=40)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                # Call 1 runs startup recovery and raises once -> worker stays alive
                errored = await _wait_until(
                    lambda: (
                        pipeline.get_pipeline_worker_status()["last_error"] is not None
                        and pipeline.get_pipeline_worker_status()["thread_alive"]
                    ),
                    timeout=5.0,
                )
                _assert(
                    errored,
                    "Worker caught unexpected pass exception, recorded last_error, and stayed alive",
                )

                # Subsequent ingestion still wakes the live worker and completes cleanly
                status, resp, _ = await _asgi_request(
                    "POST",
                    "/aiops/logs/ingest",
                    payload={
                        "logs": [
                            _build_log_entry(
                                service=svc,
                                timestamp_utc=base_ts + timedelta(seconds=i),
                            )
                            for i in range(10)
                        ]
                    },
                )
                _assert(status == 200 and resp.get("persisted") == 10, "Ingested 10 logs after worker error")

                recovered = await _wait_until(
                    lambda: _all_svc_logs_done(svc, 10)
                    and pipeline.get_pipeline_worker_status()["last_error"] is None,
                    timeout=8.0,
                )
                _assert(recovered, "Worker processed subsequent batch and cleared last_error")

            # Outside lifespan: verify zero worker threads left behind & stop is idempotent
            _assert(
                all(t.name != "aiops-log-pipeline-worker" for t in threading.enumerate()),
                "No lingering worker thread remains after lifespan exit",
            )
            _assert(
                pipeline.stop_pipeline_worker(timeout=1.0) is True,
                "Repeated stop_pipeline_worker() after shutdown is idempotent",
            )

        def _all_svc_logs_done(target_svc: str, expected: int) -> bool:
            with pipeline._SessionLocal() as sess:
                rows = sess.execute(
                    select(AiopsLogInferenceState).where(
                        AiopsLogInferenceState.service == target_svc
                    )
                ).scalars().all()
                return len(rows) == expected and all(
                    r.status in ("completed", "insufficient_window") for r in rows
                )

        asyncio.run(_run())


def run_all_tests() -> int:
    print("=" * 72)
    print("  STAGE B3.3 — END-TO-END LOG PIPELINE INTEGRATION TEST SUITE")
    print("=" * 72)

    test_01_store_binding_lifespan_checkpoint_and_shutdown()
    test_02_real_ingestion_and_real_lstm_pipeline()
    test_03_non_blocking_http_under_slow_inference()
    test_04_validation_failures_and_memory_fallback_do_not_notify()
    test_05_duplicate_logs_and_incident_deduplication()
    test_06_100_log_batch_multi_pass_draining()
    test_07_startup_recovery_and_checkpoint_non_replay()
    test_08_auto_analyze_disabled_allows_manual_processing()
    test_09_invalid_env_config_does_not_crash_startup()
    test_10_worker_exception_resilience_and_idempotent_shutdown()

    print("\n" + "=" * 72)
    total = _passed + _failed
    if _failed == 0:
        print(f"  ALL {total} INTEGRATION ASSERTIONS PASSED ({_passed} passed, 0 failed)")
    else:
        print(f"  {_failed}/{total} ASSERTIONS FAILED:")
        for item in _failed_names:
            print(f"    - {item}")
    print("=" * 72)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
