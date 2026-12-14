"""
ecommerce-demo/scripts/test_log_anomaly_pipeline.py
===================================================
Stage B2 isolated SQLite test suite for `app/log_anomaly_pipeline.py` and the
four persistent pipeline ORM models in `app/incident_models.py`.

Safety:
* Uses ONLY isolated in-memory SQLite (`StaticPool`) and temporary file-backed
  SQLite (`NullPool` + `WAL` + `busy_timeout=5000` + `BEGIN IMMEDIATE`).
* Enables `PRAGMA foreign_keys=ON` on all test engines.
* NEVER connects to, queries, or modifies the live `ecommerce_db`.
* Restores all patched store engines and fallback buffers in `finally` blocks.
"""

from __future__ import annotations

import copy
import os
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.pool import NullPool, StaticPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
from app.anomaly_detection import AnomalyResult, FEATURE_NAMES
from app.incident_models import (
    AiopsAnomalyDedupLock,
    AiopsAnomalyOperation,
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
    AiopsLogInferenceState,
    AiopsLogPipelineCheckpoint,
)


_passed = 0
_failed = 0
_failed_names: list[str] = []

_THRESHOLD = 0.025898804888129234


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


def _new_memory_engine():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    return engine


def _new_file_wal_engine(db_path: Path):
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _rec):
        dbapi_conn.isolation_level = None
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn):
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


_fallback_snapshots: list[tuple[list[dict], list[dict]]] = []


def _bind_all_stores(engine, activated_at_utc: datetime | None = None) -> None:
    with incident_store._fallback_lock:
        saved_incidents = copy.deepcopy(list(incident_store._fallback_history))
    with log_ingestion._fallback_lock:
        saved_logs = copy.deepcopy(list(log_ingestion._log_fallback))
    _fallback_snapshots.append((saved_incidents, saved_logs))

    incident_store.configure_incident_store(engine)
    log_ingestion.configure_log_store(engine)
    pipeline.configure_pipeline_store(engine)
    incident_store.clear_incident_history()
    log_ingestion.clear_log_fallback()
    incident_store.init_incident_store()
    log_ingestion.init_log_store()
    pipeline.init_pipeline_store(activated_at_utc=activated_at_utc)


def _restore_all_stores() -> None:
    incident_store.configure_incident_store(None)
    log_ingestion.configure_log_store(None)
    pipeline.configure_pipeline_store(None)
    saved_incidents, saved_logs = (
        _fallback_snapshots.pop() if _fallback_snapshots else ([], [])
    )
    with incident_store._fallback_lock:
        incident_store._fallback_history.clear()
        incident_store._fallback_history.extend(saved_incidents)
    with log_ingestion._fallback_lock:
        log_ingestion._log_fallback.clear()
        log_ingestion._log_fallback.extend(saved_logs)


def _fake_result(
    *,
    is_anomaly: bool = False,
    mse: float | None = None,
    error_message: str | None = None,
) -> AnomalyResult:
    if error_message is not None:
        return AnomalyResult(
            window_ready=False,
            is_anomaly=False,
            reconstruction_error=None,
            threshold=_THRESHOLD,
            window_size=10,
            error_message=error_message,
        )
    score = mse if mse is not None else (0.185 if is_anomaly else 0.008)
    return AnomalyResult(
        window_ready=True,
        is_anomaly=is_anomaly,
        reconstruction_error=score,
        threshold=_THRESHOLD,
        window_size=10,
        feature_vector=[{"feature": f, "value": 0} for f in FEATURE_NAMES],
        per_feature_errors=[
            {"feature": "response_time_ms", "mse": score},
            {"feature": "log_response_time", "mse": score * 0.5},
            {"feature": "is_http_error", "mse": score * 0.2},
        ],
        error_message=None,
    )


def _insert_raw_log(
    *,
    log_id: str | None = None,
    service: str = "orders-service",
    source: str = "ecommerce_app",
    method: str | None = "GET",
    path: str | None = "/orders/",
    status_code: int | None = 200,
    response_time_ms: float | None = 25.0,
    timestamp_utc: datetime,
    ingested_at: datetime | None = None,
    request_id: str | None = None,
    error_type: str | None = None,
    event_name: str | None = "http_request",
    severity: str = "INFO",
    message: str = "Synthetic pipeline test log",
) -> str:
    lid = log_id or f"LOG-{uuid.uuid4().hex[:12].upper()}"
    ing_ts = ingested_at or timestamp_utc
    with pipeline._SessionLocal() as session:
        session.add(
            AiopsLog(
                log_id=lid,
                timestamp_utc=timestamp_utc,
                ingested_at=ing_ts,
                source=source,
                service=service,
                severity=severity,
                event=event_name,
                request_id=request_id,
                method=method,
                path=path,
                status_code=status_code,
                response_time_ms=response_time_ms,
                error_type=error_type,
                message=message,
                context={"test": True},
            )
        )
        session.commit()
    return lid


def _seed_normal_prefix(
    t0: datetime,
    *,
    count: int = 9,
    service: str = "orders-service",
    step_sec: int = 5,
    ingested_at: datetime | None = None,
) -> list[str]:
    lids = []
    for i in range(count):
        ts = t0 + timedelta(seconds=i * step_sec)
        lids.append(
            _insert_raw_log(
                service=service,
                path="/products/" if i % 2 == 0 else "/health",
                status_code=200,
                response_time_ms=22.0 + i,
                timestamp_utc=ts,
                ingested_at=ingested_at or ts,
                request_id=f"req-pref-{service[:4]}-{i}-{uuid.uuid4().hex[:6]}",
            )
        )
    return lids


# ---------------------------------------------------------------------------
# Test Groups
# ---------------------------------------------------------------------------

def test_models_checkpoint_and_filters() -> None:
    print("\n[1-5, 7-8] Models, FKs, checkpoint, historical/monitoring/incomplete, insufficient & gap")
    eng = _new_memory_engine()
    base_time = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
    try:
        _bind_all_stores(eng, activated_at_utc=base_time)

        # 1. Table inspection & FK constraint check
        inspector = inspect(eng)
        tables = set(inspector.get_table_names())
        for tbl in (
            "aiops_log_pipeline_checkpoints",
            "aiops_anomaly_operations",
            "aiops_anomaly_dedup_locks",
            "aiops_log_inference_state",
        ):
            _assert(tbl in tables, f"Table {tbl} created")

        fk_failed = False
        try:
            with pipeline._SessionLocal() as s:
                s.add(
                    AiopsLogInferenceState(
                        log_id="LOG-DOES-NOT-EXIST",
                        service="orders-service",
                        status="processing",
                        claimed_at=base_time,
                    )
                )
                s.commit()
        except IntegrityError:
            fk_failed = True
        _assert(fk_failed, "PRAGMA foreign_keys=ON enforces AiopsLogInferenceState.log_id FK")

        # 2. Checkpoint idempotency
        _assert(pipeline.init_pipeline_store(activated_at_utc=base_time + timedelta(hours=1)) is True, "Re-init returns True")
        with pipeline._SessionLocal() as s:
            cps = s.execute(select(AiopsLogPipelineCheckpoint)).scalars().all()
        _assert(
            len(cps) == 1 and pipeline._normalize_utc_dt(cps[0].activated_at_utc) == base_time,
            "Checkpoint preserves initial activated_at_utc without overwriting",
        )

        # 3. Historical log exclusion (pre-checkpoint & aged event)
        pre_id = _insert_raw_log(
            timestamp_utc=base_time - timedelta(seconds=30),
            ingested_at=base_time - timedelta(seconds=30),
        )
        aged_id = _insert_raw_log(
            timestamp_utc=base_time - timedelta(hours=3),
            ingested_at=base_time + timedelta(seconds=5),
        )
        # 4. Monitoring path exclusion
        mon_id = _insert_raw_log(
            path="/aiops/logs",
            timestamp_utc=base_time + timedelta(seconds=6),
        )
        # 5. Incomplete telemetry + valid connection-error telemetry
        inc1_id = _insert_raw_log(
            path=None,
            timestamp_utc=base_time + timedelta(seconds=7),
        )
        inc2_id = _insert_raw_log(
            response_time_ms=None,
            timestamp_utc=base_time + timedelta(seconds=8),
        )
        inc3_id = _insert_raw_log(
            method=None,
            status_code=None,
            error_type=None,
            timestamp_utc=base_time + timedelta(seconds=9),
        )

        with patch.object(pipeline, "evaluate_observation_window", side_effect=AssertionError("Should not run TF")):
            summary = pipeline.process_pending_logs(now_utc=base_time + timedelta(seconds=20))

        with pipeline._SessionLocal() as s:
            pre_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == pre_id)
            ).scalar_one_or_none()
            aged_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == aged_id)
            ).scalar_one()
            mon_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == mon_id)
            ).scalar_one()
            inc1_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == inc1_id)
            ).scalar_one()
            inc2_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == inc2_id)
            ).scalar_one()
            inc3_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == inc3_id)
            ).scalar_one()

        _assert(pre_state is None, "Pre-activation historical log untouched")
        _assert(aged_state.skip_reason == "historical_log", "Old event-time log skipped as historical_log")
        _assert(mon_state.skip_reason == "monitoring_path", "Monitoring /aiops/logs skipped")
        _assert(
            inc1_state.skip_reason == "incomplete_telemetry"
            and inc2_state.skip_reason == "incomplete_telemetry"
            and inc3_state.skip_reason == "incomplete_telemetry",
            "Incomplete logs (missing path, latency, or non-conn null status) skipped without zero-fill",
        )
        _assert(summary["skipped"] == 5, "Summary recorded 5 skipped logs")

        # 7. Insufficient window (<10 valid logs) + valid connection-error recognition
        _seed_normal_prefix(base_time + timedelta(seconds=100), count=8)
        conn_id = _insert_raw_log(
            method="POST",
            path="/orders/",
            status_code=None,
            response_time_ms=2400.0,
            error_type="ConnectionError",
            event_name="connection_error",
            timestamp_utc=base_time + timedelta(seconds=145),
        )
        # Total valid logs = 9 (< 10)
        summary_ins = pipeline.process_pending_logs(now_utc=base_time + timedelta(seconds=150))
        _assert(summary_ins["insufficient_window"] == 9, "All 9 logs marked insufficient_window without padding")

        with pipeline._SessionLocal() as s:
            conn_row = s.execute(select(AiopsLog).where(AiopsLog.log_id == conn_id)).scalar_one()
            ok_conn, obs_conn, _ = pipeline.validate_log_http_telemetry(conn_row)
            _assert(ok_conn and obs_conn == ("/orders/", None, 2400.0), "Explicit HTTP connection error preserved")

        # 8. Max step-gap check: 10th log arrives 2 hours later (> 3600s default)
        t_gap = base_time + timedelta(seconds=145 + 4000)
        gap_id = _insert_raw_log(
            path="/orders/",
            status_code=200,
            response_time_ms=30.0,
            timestamp_utc=t_gap,
        )
        summary_gap = pipeline.process_pending_logs(now_utc=t_gap + timedelta(seconds=5))
        with pipeline._SessionLocal() as s:
            gap_state = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == gap_id)
            ).scalar_one()
        _assert(
            summary_gap["skipped"] == 1 and gap_state.skip_reason == "window_gap",
            "Window with step gap > max_step_gap_seconds skipped cleanly",
        )
    finally:
        _restore_all_stores()


def test_normal_anomaly_dedup_and_post_resolved() -> None:
    print("\n[6, 9-14] Window construction, normal/anomaly, active/echo suppression, post-Resolved & op-key")
    eng = _new_memory_engine()
    t0 = datetime.now(timezone.utc) - timedelta(seconds=120)
    try:
        _bind_all_stores(eng, activated_at_utc=t0)

        # Seed 9 normal logs + 10th normal log
        _seed_normal_prefix(t0, count=9, service="ecommerce-demo", step_sec=5)
        tenth_norm = _insert_raw_log(
            service="ecommerce-demo",
            path="/debug/test-latency",
            status_code=200,
            response_time_ms=130.0,
            timestamp_utc=t0 + timedelta(seconds=45),
        )

        # Evaluate mocked 10-log normal window (also tests tie-breaking & valid 10-obs;
        # real Stage A LSTM inference is tested in test_real_stage_a_integration)
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=False)) as mock_eval:
            s_norm = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=60))
        _assert(mock_eval.call_count == 1 and len(mock_eval.call_args[0][0]) == 10, "Evaluated exact 10-observation window")
        _assert(s_norm["completed"] == 1 and s_norm["incidents_created"] == 0, "Normal window creates 0 incidents")

        # 10. Anomaly result on /orders/ (500) + correlation
        anom_1 = _insert_raw_log(
            service="ecommerce-demo",
            path="/orders/",
            status_code=500,
            response_time_ms=4200.0,
            request_id="req-anom-001",
            timestamp_utc=t0 + timedelta(seconds=50),
        )
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=True, mse=0.22)):
            s_anom1 = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=65))
        _assert(s_anom1["incidents_created"] == 1, "Anomalous window creates 1 Open incident")

        with pipeline._SessionLocal() as s:
            st1 = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == anom_1)
            ).scalar_one()
            inc1 = s.execute(
                select(AiopsIncident).where(AiopsIncident.incident_id == st1.incident_id)
            ).scalar_one()
            links = s.execute(
                select(AiopsIncidentLogLink).where(AiopsIncidentLogLink.incident_id == inc1.incident_id)
            ).scalars().all()
            ops = s.execute(select(AiopsAnomalyOperation)).scalars().all()
        _assert(
            inc1.status == "Open" and st1.initial_incident_id == inc1.incident_id and len(links) >= 1 and len(ops) == 1,
            "Incident, audit event, correlation link, and AiopsAnomalyOperation persisted",
        )

        # 11. Active incident suppression on same service:path
        anom_2 = _insert_raw_log(
            service="ecommerce-demo",
            path="/orders/",
            status_code=500,
            response_time_ms=3900.0,
            request_id="req-anom-002",
            timestamp_utc=t0 + timedelta(seconds=55),
        )
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=True, mse=0.25)):
            s_anom2 = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=70))
        with pipeline._SessionLocal() as s:
            st2 = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == anom_2)
            ).scalar_one()
        _assert(
            s_anom2["incidents_created"] == 0
            and s_anom2["incidents_deduplicated"] == 1
            and st2.skip_reason == "active_incident_exists"
            and st2.incident_id == inc1.incident_id,
            "Active incident suppresses duplicate incident on same dedup_key",
        )

        # 12. Sliding-window echo suppression on healthy /health 200 log
        echo_log = _insert_raw_log(
            service="ecommerce-demo",
            path="/health",
            status_code=200,
            response_time_ms=14.0,
            request_id="req-echo-003",
            timestamp_utc=t0 + timedelta(seconds=60),
        )
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=True, mse=0.19)):
            s_echo = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=75))
        with pipeline._SessionLocal() as s:
            st_echo = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == echo_log)
            ).scalar_one()
        _assert(
            s_echo["incidents_created"] == 0
            and st_echo.skip_reason == "sliding_window_echo"
            and st_echo.incident_id == inc1.incident_id,
            "Healthy neighbor /health suppressed as sliding_window_echo",
        )

        # 13. Post-Resolved new incident creation (without reopening Resolved incident)
        incident_store.update_incident_status(inc1.incident_id, "Resolved", "Mitigated")
        with pipeline._SessionLocal() as s:
            resolved_inc = s.execute(
                select(AiopsIncident).where(AiopsIncident.incident_id == inc1.incident_id)
            ).scalar_one()
            resolved_at = pipeline._normalize_utc_dt(resolved_inc.updated_at)

        post_res_log = _insert_raw_log(
            service="ecommerce-demo",
            path="/orders/",
            status_code=503,
            response_time_ms=4800.0,
            request_id="req-post-res-004",
            timestamp_utc=resolved_at + timedelta(seconds=10),
            ingested_at=resolved_at + timedelta(seconds=10),
        )
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=True, mse=0.31)):
            s_post = pipeline.process_pending_logs(now_utc=resolved_at + timedelta(seconds=15))
        with pipeline._SessionLocal() as s:
            inc1_after = s.execute(
                select(AiopsIncident).where(AiopsIncident.incident_id == inc1.incident_id)
            ).scalar_one()
            st_post = s.execute(
                select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == post_res_log)
            ).scalar_one()
        _assert(
            s_post["incidents_created"] == 1
            and st_post.incident_id != inc1.incident_id
            and inc1_after.status == "Resolved",
            "Post-Resolved anomaly creates new Open incident without reopening old incident",
        )

        # 14. Operation-key idempotency check
        with pipeline._SessionLocal() as s:
            dup_op = AiopsAnomalyOperation(
                operation_key=st_post.operation_key,
                anchor_log_id=post_res_log,
                service="ecommerce-demo",
                dedup_key="ecommerce-demo:/orders/",
                window_hash=st_post.window_hash,
                incident_id=st_post.incident_id,
                created_at=resolved_at,
            )
            op_dup_blocked = False
            try:
                s.add(dup_op)
                s.commit()
            except IntegrityError:
                op_dup_blocked = True
        _assert(op_dup_blocked, "UNIQUE(operation_key) blocks duplicate operation rows")
    finally:
        _restore_all_stores()


def test_real_stage_a_integration() -> None:
    print("\n[9-10 real] End-to-end integration with real Stage A evaluate_observation_window()")
    eng = _new_memory_engine()
    t0 = datetime(2026, 12, 12, 13, 30, 0, tzinfo=timezone.utc)
    try:
        _bind_all_stores(eng, activated_at_utc=t0)
        cyclic = [("/health", 200, 25.0), ("/products/", 200, 28.0), ("/debug/test-latency", 200, 135.0)]
        for i in range(10):
            ep, sc, rt = cyclic[i % len(cyclic)]
            _insert_raw_log(
                service="real-lstm-svc",
                path=ep,
                status_code=sc,
                response_time_ms=rt,
                timestamp_utc=t0 + timedelta(seconds=i * 2),
            )
        s1 = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=30))
        _assert(s1["completed"] == 1 and s1["incidents_created"] == 0, "Real LSTM classifies normal cyclic log window without incident")

        anom_lid = _insert_raw_log(
            service="real-lstm-svc",
            path="/orders/",
            status_code=500,
            response_time_ms=4800.0,
            timestamp_utc=t0 + timedelta(seconds=25),
        )
        s2 = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=35))
        with pipeline._SessionLocal() as s:
            st = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == anom_lid)).scalar_one()
        _assert(
            s2["incidents_created"] == 1 and st.is_anomaly is True and st.reconstruction_error > st.threshold,
            "Real Stage A LSTM flags 500/4800ms spike and persists incident",
        )
    finally:
        _restore_all_stores()


def test_out_of_order_reprocessing_and_history() -> None:
    print("\n[17-20] Out-of-order successor reprocessing, unchanged hash, anomaly-linked reeval & initial_incident_id")
    eng = _new_memory_engine()
    t0 = datetime.now(timezone.utc) - timedelta(seconds=200)
    try:
        _bind_all_stores(eng, activated_at_utc=t0)

        # Insert 9 logs A..I at t=0,10,20,40,50,60,70,80,90 (leaving gap at t=30 between C=20 and D=40)
        # Wait: make 9 logs total so 9th log I is `insufficient_window`, plus 10th J at t=100 is `completed`!
        offsets = [0, 10, 20, 40, 50, 60, 70, 80, 90, 100]
        log_ids: list[str] = []
        for idx, sec in enumerate(offsets):
            log_ids.append(
                _insert_raw_log(
                    log_id=f"LOG-OOO-{idx}",
                    service="ooo-svc",
                    path="/orders/" if idx == 9 else "/products/",
                    status_code=500 if idx == 9 else 200,
                    response_time_ms=4200.0 if idx == 9 else 25.0,
                    timestamp_utc=t0 + timedelta(seconds=sec),
                    ingested_at=t0 + timedelta(seconds=110),
                )
            )
        log_i_id = log_ids[8]
        log_j_id = log_ids[9]

        # Initial pass: A..I insufficient, J triggers INC-1 (Open)
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=True, mse=0.21)):
            s1 = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=120))
        _assert(s1["insufficient_window"] == 9 and s1["incidents_created"] == 1, "A..I insufficient_window, J created INC-1")

        with pipeline._SessionLocal() as s:
            st_j1 = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_j_id)).scalar_one()
            inc1_id = st_j1.incident_id

        # Resolve INC-1 cleanly before post-resolution anomaly reeval test
        incident_store.update_incident_status(inc1_id, "Resolved", "Cleared")

        # Insert late log X at t=30 (between C=20 and D=40), ingested later
        with pipeline._SessionLocal() as s:
            inc1_row = s.execute(select(AiopsIncident).where(AiopsIncident.incident_id == inc1_id)).scalar_one()
            inc1_resolved_at = pipeline._normalize_utc_dt(inc1_row.updated_at)

        late_x = _insert_raw_log(
            log_id="LOG-OOO-X",
            service="ooo-svc",
            path="/products/",
            status_code=200,
            response_time_ms=24.0,
            timestamp_utc=t0 + timedelta(seconds=30),
            ingested_at=t0 + timedelta(seconds=125),
        )

        # First run X and affected successors: I becomes completed (normal), J re-evaluates & clears on reeval while retaining INC-1!
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=False)) as mock_reeval:
            s_ooo = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=130))

        with pipeline._SessionLocal() as s:
            st_x = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == late_x)).scalar_one()
            st_i = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_i_id)).scalar_one()
            st_j2 = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_j_id)).scalar_one()
            inc1_check = s.execute(select(AiopsIncident).where(AiopsIncident.incident_id == inc1_id)).scalar_one()

        _assert(st_x.status == "insufficient_window", "Late log X evaluated cleanly at event-time position")
        _assert(s_ooo["reprocessed"] >= 2, "Affected successors flagged and reprocessed in same sweep")
        _assert(st_i.status == "completed" and st_i.reprocess_count == 1, "Previously insufficient I promoted to completed")
        _assert(
            st_j2.is_anomaly is False
            and st_j2.last_reeval_outcome == "cleared_on_reeval"
            and st_j2.initial_incident_id == inc1_id
            and st_j2.incident_id == inc1_id
            and inc1_check.status == "Resolved",
            "Cleared anomaly reeval preserves initial_incident_id, incident_id, and Resolved status",
        )

        # 18. Unchanged window_hash short-circuit skips TensorFlow
        with pipeline._SessionLocal() as s:
            st_i_db = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_i_id)).scalar_one()
            st_i_db.reprocess_requested = True
            s.commit()
        with patch.object(pipeline, "evaluate_observation_window", side_effect=AssertionError("Must not call TF on unchanged hash")):
            s_unch = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=135))
        with pipeline._SessionLocal() as s:
            st_i_after = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == log_i_id)).scalar_one()
        _assert(
            s_unch["reprocessed"] == 1 and st_i_after.last_reeval_outcome == "unchanged_hash",
            "Unchanged window_hash short-circuits without TensorFlow",
        )

        # 19 & 20. Post-Resolved reeval creating INC-2 preserves initial_incident_id == INC-1
        post_log_k = _insert_raw_log(
            log_id="LOG-OOO-K",
            service="ooo-svc",
            path="/orders/",
            status_code=500,
            response_time_ms=4100.0,
            timestamp_utc=inc1_resolved_at + timedelta(seconds=20),
            ingested_at=inc1_resolved_at + timedelta(seconds=20),
        )
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=False)):
            pipeline.process_pending_logs(now_utc=inc1_resolved_at + timedelta(seconds=25))

        # Now late log X2 arrives before K, forcing K (initially normal) to reeval as anomaly -> creates INC-2!
        _insert_raw_log(
            log_id="LOG-OOO-X2",
            service="ooo-svc",
            path="/orders/",
            status_code=500,
            response_time_ms=4900.0,
            timestamp_utc=inc1_resolved_at + timedelta(seconds=15),
            ingested_at=inc1_resolved_at + timedelta(seconds=30),
        )
        # First pre-link initial_incident_id on K to INC-1 to verify history preservation on INC-2 update
        with pipeline._SessionLocal() as s:
            st_k = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == post_log_k)).scalar_one()
            st_k.initial_incident_id = inc1_id
            st_k.incident_id = inc1_id
            s.commit()

        def _post_res_reeval_side_effect(obs_window):
            anchor_path, anchor_sc, anchor_rt = obs_window[-1]
            # LOG-OOO-X2 (4900.0 ms) evaluates normal; LOG-OOO-K (4100.0 ms) evaluates anomalous on reeval.
            if (
                anchor_path == "/orders/"
                and anchor_sc == 500
                and abs(anchor_rt - 4100.0) < 1e-6
            ):
                return _fake_result(is_anomaly=True, mse=0.41)
            return _fake_result(is_anomaly=False)

        with patch.object(
            pipeline,
            "evaluate_observation_window",
            side_effect=_post_res_reeval_side_effect,
        ):
            pipeline.process_pending_logs(now_utc=inc1_resolved_at + timedelta(seconds=35))

        with pipeline._SessionLocal() as s:
            st_k_after = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == post_log_k)).scalar_one()
            inc1_still_resolved = s.execute(select(AiopsIncident).where(AiopsIncident.incident_id == inc1_id)).scalar_one()
            inc2_new = (
                s.execute(select(AiopsIncident).where(AiopsIncident.incident_id == st_k_after.incident_id)).scalar_one()
                if st_k_after.incident_id
                else None
            )
        _assert(
            st_k_after.initial_incident_id == inc1_id
            and st_k_after.incident_id is not None
            and st_k_after.incident_id != inc1_id
            and st_k_after.last_reeval_outcome == "new_incident_created"
            and inc1_still_resolved.status == "Resolved"
            and inc2_new is not None
            and inc2_new.status == "Open",
            "Post-Resolved new incident preserves initial_incident_id while updating incident_id",
        )
    finally:
        _restore_all_stores()


def test_crash_retry_stale_and_rollback_recovery() -> None:
    print("\n[15-16, 21-24, 28-30] Crash recovery at MAX_ATTEMPTS, retries, stale TTL, rollback & config")
    eng = _new_memory_engine()
    t0 = datetime(2026, 12, 12, 15, 0, 0, tzinfo=timezone.utc)
    try:
        _bind_all_stores(eng, activated_at_utc=t0)
        _seed_normal_prefix(t0, count=9, service="crash-svc", step_sec=2)
        target_lid = _insert_raw_log(
            service="crash-svc",
            path="/payments/",
            status_code=503,
            response_time_ms=3600.0,
            timestamp_utc=t0 + timedelta(seconds=30),
        )
        retry_lid = _insert_raw_log(
            service="crash-svc",
            path="/orders/",
            status_code=500,
            response_time_ms=3200.0,
            timestamp_utc=t0 + timedelta(seconds=35),
        )
        stale_lid = _insert_raw_log(
            service="crash-svc",
            path="/users/",
            status_code=500,
            response_time_ms=3100.0,
            timestamp_utc=t0 + timedelta(seconds=40),
        )

        # Mark pre-prefix processed normally
        with patch.object(pipeline, "evaluate_observation_window", return_value=_fake_result(is_anomaly=False)):
            pipeline.process_pending_logs(limit=9, now_utc=t0 + timedelta(seconds=25))

        # 15 & 16. Simulate crash after attempt_count == MAX_ATTEMPTS (3) saved `inference_recorded`
        with pipeline._SessionLocal() as s:
            s.add(
                AiopsLogInferenceState(
                    log_id=target_lid,
                    service="crash-svc",
                    status="inference_recorded",
                    attempt_count=3,
                    persistence_attempts=0,
                    is_anomaly=True,
                    reconstruction_error=0.33,
                    threshold=_THRESHOLD,
                    top_features_json=[{"rank": 1, "feature": "response_time_ms", "reconstruction_error": 0.33, "metric_type": "reconstruction_error_contribution", "note": "stat"}],
                    window_hash="abc123windowhash",
                    dedup_key="crash-svc:/payments/",
                    operation_key="log_lstm:crashrecover001",
                    claimed_at=t0 + timedelta(seconds=30),
                    inference_completed_at=t0 + timedelta(seconds=30),
                )
            )
            # 22. Stale processing row (older than 120s TTL) with attempt_count == 3 -> failed_permanent
            s.add(
                AiopsLogInferenceState(
                    log_id=stale_lid,
                    service="crash-svc",
                    status="processing",
                    attempt_count=3,
                    claimed_at=t0 - timedelta(minutes=10),
                )
            )
            s.commit()

        # Recover WITHOUT calling TensorFlow (`evaluate_observation_window` only allowed for `retry_lid`)
        with patch.object(
            pipeline,
            "evaluate_observation_window",
            return_value=_fake_result(error_message="Simulated TF failure"),
        ) as mock_tf:
            # First run recovers `target_lid` from `inference_recorded` AND runs attempt 1 failure on `retry_lid`
            rec_sum = pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=45))

        with pipeline._SessionLocal() as s:
            target_st = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == target_lid)).scalar_one()
            stale_st = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == stale_lid)).scalar_one()
            retry_st = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == retry_lid)).scalar_one()

        _assert(
            rec_sum["persistence_recovered"] == 1
            and target_st.status == "completed"
            and target_st.incident_id is not None
            and mock_tf.call_count == 1,
            "inference_recorded at MAX_ATTEMPTS recovers incident WITHOUT re-running TensorFlow",
        )
        _assert(
            stale_st.status == "failed_permanent",
            "Stale processing claim at MAX_ATTEMPTS transitions to failed_permanent",
        )
        _assert(retry_st.status == "failed" and retry_st.attempt_count == 1, "Failed inference schedules retry with backoff")

        # 21. Exhaust remaining 2 inference retries -> failed_permanent
        with patch.object(
            pipeline,
            "evaluate_observation_window",
            return_value=_fake_result(error_message="Simulated TF failure"),
        ):
            pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=120))
            pipeline.process_pending_logs(now_utc=t0 + timedelta(seconds=300))

        with pipeline._SessionLocal() as s:
            retry_final = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == retry_lid)).scalar_one()
        _assert(
            retry_final.status == "failed_permanent" and retry_final.attempt_count == 3,
            "Inference retries stop at MAX_ATTEMPTS -> failed_permanent",
        )

        # 23 & 28. Database rollback inside Tx 4 releases lock cleanly & keeps inference_recorded
        rb_lid = _insert_raw_log(
            service="rb-svc",
            path="/orders/",
            status_code=500,
            response_time_ms=4100.0,
            timestamp_utc=t0 + timedelta(seconds=400),
        )
        with pipeline._SessionLocal() as s:
            s.add(
                AiopsLogInferenceState(
                    log_id=rb_lid,
                    service="rb-svc",
                    status="inference_recorded",
                    attempt_count=1,
                    persistence_attempts=0,
                    is_anomaly=True,
                    reconstruction_error=0.44,
                    threshold=_THRESHOLD,
                    top_features_json=[],
                    window_hash="rbhash1",
                    dedup_key="rb-svc:/orders/",
                    operation_key="log_lstm:rbop001",
                    claimed_at=t0 + timedelta(seconds=400),
                )
            )
            s.commit()

        with patch.object(pipeline, "create_incident_record", side_effect=OperationalError("stmt", {}, Exception("db down"))):
            rb_res = pipeline._persist_anomaly_outcome_tx4(
                rb_lid,
                predecessor_ids=[],
                now_utc=t0 + timedelta(seconds=405),
                config=pipeline.load_pipeline_config(),
            )
        with pipeline._SessionLocal() as s:
            rb_st = s.execute(select(AiopsLogInferenceState).where(AiopsLogInferenceState.log_id == rb_lid)).scalar_one()
            rb_ops = s.execute(select(AiopsAnomalyOperation).where(AiopsAnomalyOperation.dedup_key == "rb-svc:/orders/")).scalars().all()
        _assert(
            rb_res["outcome"] == "persistence_failed"
            and rb_st.status == "inference_recorded"
            and rb_st.persistence_attempts == 1
            and len(rb_ops) == 0,
            "Rollback leaves no partial operation and keeps inference_recorded for recovery",
        )

        # Now recover normally after rollback (proves lock was released on rollback)
        rb_ok = pipeline._persist_anomaly_outcome_tx4(
            rb_lid,
            predecessor_ids=[],
            now_utc=t0 + timedelta(seconds=430),
            config=pipeline.load_pipeline_config(),
        )
        _assert(rb_ok["outcome"] == "created" and rb_ok["created"] is True, "Lock released after rollback; next Tx 4 succeeds")

        # 24. Initial lock-row race handling (savepoint IntegrityError recovery)
        with pipeline._SessionLocal() as s:
            lock1 = pipeline._acquire_dedup_lock(s, "race-svc:/orders/", t0)
            s.commit()
        with pipeline._SessionLocal() as s:
            orig_execute = s.execute
            call_num = 0

            class _ZeroRowResult:
                rowcount = 0

            def _racing_execute(stmt, *args, **kwargs):
                nonlocal call_num
                call_num += 1
                if call_num == 1:
                    return _ZeroRowResult()
                return orig_execute(stmt, *args, **kwargs)

            with patch.object(s, "execute", side_effect=_racing_execute):
                lock2 = pipeline._acquire_dedup_lock(
                    s, "race-svc:/orders/", t0 + timedelta(seconds=1)
                )
                s.commit()
        _assert(
            lock1.dedup_key == lock2.dedup_key and lock2.id == lock1.id,
            "Lock acquisition recovers cleanly from initial lock-row IntegrityError via savepoint",
        )

        # 29. Post-commit correlation recovery
        corr_rec = pipeline._recover_pending_correlations(t0 + timedelta(seconds=440))
        _assert(corr_rec >= 1, "Pending post-commit correlations recovered on next sweep")

        # 30. Environment configuration validation
        with patch.dict(os.environ, {"AIOPS_AUTO_ANALYZE_LOGS": "false", "AIOPS_LOG_MAX_ATTEMPTS": "5"}):
            cfg = pipeline.load_pipeline_config()
            _assert(cfg.auto_analyze_ingested_logs is False and cfg.max_attempts == 5, "Valid env overrides loaded")
        bad_raised = False
        try:
            with patch.dict(os.environ, {"AIOPS_LOG_MAX_ATTEMPTS": "0"}):
                pipeline.load_pipeline_config()
        except ValueError:
            bad_raised = True
        _assert(bad_raised, "Out-of-bounds env config raises ValueError")
    finally:
        _restore_all_stores()


def test_file_backed_sqlite_concurrency_and_services() -> None:
    print("\n[25-27] File-backed WAL SQLite multi-thread concurrency, same dedup_key, & multi-service")
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "concurrency_test.db"
        eng = _new_file_wal_engine(db_file)
        t0 = datetime(2026, 12, 12, 16, 0, 0, tzinfo=timezone.utc)
        try:
            _bind_all_stores(eng, activated_at_utc=t0)

            # Seed 2 anomalous `inference_recorded` rows with SAME dedup_key & DIFFERENT operation_keys
            lid_a = _insert_raw_log(
                log_id="LOG-CONC-A",
                service="orders-service",
                path="/orders/",
                status_code=500,
                response_time_ms=4100.0,
                timestamp_utc=t0 + timedelta(seconds=10),
            )
            lid_b = _insert_raw_log(
                log_id="LOG-CONC-B",
                service="orders-service",
                path="/orders/",
                status_code=503,
                response_time_ms=4300.0,
                timestamp_utc=t0 + timedelta(seconds=12),
            )
            with pipeline._SessionLocal() as s:
                for idx, lid in enumerate((lid_a, lid_b), start=1):
                    s.add(
                        AiopsLogInferenceState(
                            log_id=lid,
                            service="orders-service",
                            status="inference_recorded",
                            attempt_count=1,
                            is_anomaly=True,
                            reconstruction_error=0.35 + idx * 0.01,
                            threshold=_THRESHOLD,
                            top_features_json=[],
                            window_hash=f"conc-hash-{idx}",
                            dedup_key="orders-service:/orders/",
                            operation_key=f"log_lstm:concurrent_{idx}",
                            claimed_at=t0 + timedelta(seconds=10 + idx),
                        )
                    )
                s.commit()

            barrier = threading.Barrier(2)
            results: list[dict] = []
            res_lock = threading.Lock()
            cfg = pipeline.load_pipeline_config()

            def _worker(target_lid: str):
                barrier.wait()
                out = pipeline._persist_anomaly_outcome_tx4(
                    target_lid,
                    predecessor_ids=[],
                    now_utc=t0 + timedelta(seconds=20),
                    config=cfg,
                )
                with res_lock:
                    results.append(out)

            th1 = threading.Thread(target=_worker, args=(lid_a,))
            th2 = threading.Thread(target=_worker, args=(lid_b,))
            th1.start()
            th2.start()
            th1.join(timeout=15)
            th2.join(timeout=15)

            created_count = sum(1 for r in results if r.get("created") is True)
            dedup_count = sum(1 for r in results if r.get("outcome") == "deduplicated")
            with pipeline._SessionLocal() as s:
                all_inc = s.execute(select(AiopsIncident)).scalars().all()

            _assert(
                created_count == 1 and dedup_count == 1 and len(all_inc) == 1,
                "Concurrent same-dedup_key operations create exactly 1 Open incident and deduplicate the 2nd",
                f"results={results}, incidents={len(all_inc)}",
            )

            # 27. Different services & endpoints create independent incidents
            other_targets = [
                ("LOG-SVC-2", "payments-service", "/orders/", "log_lstm:svc2_orders"),
                ("LOG-EP-2", "orders-service", "/payments/", "log_lstm:svc1_payments"),
            ]
            for lid, svc, path, opk in other_targets:
                _insert_raw_log(
                    log_id=lid,
                    service=svc,
                    path=path,
                    status_code=500,
                    response_time_ms=3500.0,
                    timestamp_utc=t0 + timedelta(seconds=30),
                )
                with pipeline._SessionLocal() as s:
                    s.add(
                        AiopsLogInferenceState(
                            log_id=lid,
                            service=svc,
                            status="inference_recorded",
                            attempt_count=1,
                            is_anomaly=True,
                            reconstruction_error=0.39,
                            threshold=_THRESHOLD,
                            top_features_json=[],
                            window_hash=f"hash-{lid}",
                            dedup_key=f"{svc}:{path}",
                            operation_key=opk,
                            claimed_at=t0 + timedelta(seconds=30),
                        )
                    )
                    s.commit()
                res_other = pipeline._persist_anomaly_outcome_tx4(
                    lid,
                    predecessor_ids=[],
                    now_utc=t0 + timedelta(seconds=35),
                    config=cfg,
                )
                _assert(res_other["created"] is True, f"Independent incident created for {svc}:{path}")
        finally:
            eng.dispose()
            _restore_all_stores()


def run_all_tests() -> int:
    print("=" * 68)
    print("  STAGE B2 — LOG ANOMALY PIPELINE ISOLATED TEST SUITE")
    print("=" * 68)

    test_models_checkpoint_and_filters()
    test_normal_anomaly_dedup_and_post_resolved()
    test_real_stage_a_integration()
    test_out_of_order_reprocessing_and_history()
    test_crash_retry_stale_and_rollback_recovery()
    test_file_backed_sqlite_concurrency_and_services()

    print("\n" + "=" * 68)
    total = _passed + _failed
    if _failed == 0:
        print(f"  ALL {total} TESTS PASSED ({_passed} passed, 0 failed)")
    else:
        print(f"  {_failed}/{total} TESTS FAILED: {_failed_names}")
    print("=" * 68)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
