"""
ecommerce-demo/scripts/test_stage_3_3_2_incident_api.py
=========================================================
Stage 3.3.2 isolated SQLite & ASGI integration test suite for Stage 3.3.1:
  1. GET /aiops/pipeline/status
  2. GET /aiops/incidents/summary
  3. Extended GET /aiops/incidents
  4. PATCH /aiops/incidents/{incident_id}/triage

Safety guarantees:
* Uses ONLY isolated temporary file-backed SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Installs a fail-closed SQLAlchemy `do_connect` guard on `app.database.engine`
  blocking any connection attempt to production `ecommerce_db`.
* Never modifies `.env`, ML artifacts/thresholds, or existing files.
* Restores all global store bindings, fallback buffers, detector window, and
  environment variables and removes temporary directories in `finally`.
"""

from __future__ import annotations

import asyncio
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
from urllib.parse import urlencode

from sqlalchemy import create_engine, event, func, select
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
    AiopsBase,
    AiopsIncident,
    AiopsIncidentEvent,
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

_SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE = "fake-isolated-test-only-jwt-signing-value-0001"
_env_depth = 0

_MANDATORY_ADVISORY_DISCLAIMER = (
    "Statistical signals and temporal correlations are investigation leads, "
    "not proven causal root causes."
)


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
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_3_2_")
        db_file = Path(tmpdir.name) / "stage3_3_2_isolated.db"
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


async def _asgi_request(
    method: str,
    path: str,
    *,
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    query_string: str = "",
    json_body: Any = None,
    raw_body: Optional[bytes] = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, dict[str, str]]:
    raw_headers = [(b"host", b"testserver")]
    if json_body is not None or raw_body is not None:
        raw_headers.append((b"content-type", b"application/json"))
    if headers:
        for k, v in headers.items():
            raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    if query_string:
        qs_bytes = query_string.encode("latin-1")
    elif params is not None:
        qs_bytes = urlencode(params, doseq=True).encode("latin-1")
    else:
        qs_bytes = b""

    if raw_body is not None:
        body_bytes = raw_body
    elif json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
    else:
        body_bytes = b""

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "root_path": "",
        "query_string": qs_bytes,
        "headers": raw_headers,
        "client": ("127.0.0.1", 50002),
        "server": ("testserver", 80),
    }

    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message):
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = message["status"]
            resp_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await fastapi_app(scope, receive, send)
    raw = b"".join(chunks).decode("utf-8") if chunks else ""
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = raw
    return status_code, parsed, resp_headers


async def _login_role_tokens() -> tuple[dict[str, str], str]:
    admin_u = auth.create_user("s332_admin", "Stage332 Admin", "Adm!nStage332#Pass", "ADMIN")
    auth.create_user("s332_analyst", "Stage332 Analyst", "Ana!ystStage332#Pass", "ANALYST")
    auth.create_user("s332_viewer", "Stage332 Viewer", "V!ewerStage332#Pass", "VIEWER")
    key_obj = auth.generate_api_key("s332-shipper", created_by=admin_u["user_id"])

    tokens: dict[str, str] = {}
    for role_name, uname, pw in (
        ("ADMIN", "s332_admin", "Adm!nStage332#Pass"),
        ("ANALYST", "s332_analyst", "Ana!ystStage332#Pass"),
        ("VIEWER", "s332_viewer", "V!ewerStage332#Pass"),
    ):
        st, body, _ = await _asgi_request(
            "POST",
            "/aiops/auth/login",
            json_body={"username": uname, "password": pw},
        )
        _assert(st == 200 and isinstance(body.get("access_token"), str), f"Auth login succeeds for {role_name}")
        tokens[role_name] = body["access_token"]
    return tokens, key_obj["api_key"]


def _seed_sql_incident(
    session,
    *,
    incident_id: str,
    timestamp_utc: datetime,
    severity: str,
    status: str,
    path: str,
    status_code: int = 500,
    response_time_ms: float = 1250.0,
    reconstruction_error: float = 0.095,
    threshold: float = 0.025899,
    rca_summary: Optional[str] = None,
    response_action: Optional[str] = None,
    request_id: Optional[str] = None,
) -> None:
    inc = AiopsIncident(
        incident_id=incident_id,
        timestamp_utc=timestamp_utc,
        updated_at=timestamp_utc,
        severity=severity,
        path=path,
        status_code=status_code,
        response_time_ms=response_time_ms,
        reconstruction_error=reconstruction_error,
        threshold=threshold,
        top_contributing_features=incident_store.format_top_contributing_features(
            [
                {"feature": "is_http_error", "mse": 0.06},
                {"feature": "response_time_ms", "mse": 0.03},
                {"feature": "endpoint_other", "mse": 0.005},
            ],
            top_n=3,
        ),
        status=status,
        rca_summary=rca_summary,
        response_action=response_action,
    )
    evt = AiopsIncidentEvent(
        event_id=f"EVT-{incident_id[-8:]}",
        incident_id=incident_id,
        event_type="incident_created",
        previous_status=None,
        new_status=status,
        event_timestamp=timestamp_utc,
        description=f"Seeded incident {incident_id} on {path}",
    )
    session.add(inc)
    session.flush()
    session.add(evt)
    if request_id is not None:
        session.add(
            AiopsIncidentRequest(
                incident_id=incident_id,
                request_id=request_id,
                created_at=timestamp_utc,
            )
        )


# ---------------------------------------------------------------------------
# A. Pipeline Status API Tests
# ---------------------------------------------------------------------------

def test_group_a_pipeline_status_api() -> None:
    print("\n[Group A] Pipeline Status API (GET /aiops/pipeline/status)")
    base_dt = datetime(2026, 12, 22, 9, 0, 0, tzinfo=timezone.utc)

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, ingest_key = await _login_role_tokens()

                st_unauth, _, _ = await _asgi_request("GET", "/aiops/pipeline/status")
                _assert(st_unauth == 401, "Pipeline status rejects unauthenticated request (401)")

                st_ing, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/pipeline/status",
                    headers={"X-API-Key": ingest_key},
                )
                _assert(st_ing == 401, "Pipeline status rejects INGESTOR X-API-Key (401)")

                for role_name in ("VIEWER", "ANALYST", "ADMIN"):
                    st_r, body_r, _ = await _asgi_request(
                        "GET",
                        "/aiops/pipeline/status",
                        headers={"Authorization": f"Bearer {tokens[role_name]}"},
                    )
                    _assert(
                        st_r == 200 and body_r.get("storage_available") is True,
                        f"Pipeline status allows {role_name} (200)",
                    )

                with SessionLocal() as sess:
                    cp = sess.execute(
                        select(AiopsLogPipelineCheckpoint).where(
                            AiopsLogPipelineCheckpoint.pipeline_name == pipeline.PIPELINE_NAME
                        )
                    ).scalar_one()
                    cp.activated_at_utc = base_dt
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-PIPE-332-01",
                        timestamp_utc=base_dt,
                        severity="High",
                        status="Open",
                        path="/orders/",
                    )

                    # 1 historical log BEFORE checkpoint -> excluded from unclaimed_logs
                    sess.add(
                        AiopsLog(
                            log_id="LOG-PIPE-HIST-0",
                            timestamp_utc=base_dt - timedelta(seconds=120),
                            ingested_at=base_dt - timedelta(seconds=60),
                            source="cloud_api",
                            service="orders-service",
                            severity="INFO",
                            message="Historical pre-checkpoint log",
                        )
                    )
                    # 2 unclaimed eligible logs AFTER checkpoint
                    for idx in (1, 2):
                        sess.add(
                            AiopsLog(
                                log_id=f"LOG-PIPE-UNCL-{idx}",
                                timestamp_utc=base_dt + timedelta(seconds=idx),
                                ingested_at=base_dt + timedelta(seconds=idx),
                                source="cloud_api",
                                service="orders-service",
                                severity="INFO",
                                message=f"Unclaimed log {idx}",
                            )
                        )

                    # Claimed / state rows across every persisted state category
                    state_specs = [
                        ("LOG-PIPE-ST-PROC", "processing", False, 0, "not_applicable", None),
                        ("LOG-PIPE-ST-INFER", "inference_recorded", False, 0, "pending", None),
                        ("LOG-PIPE-ST-COMPL-ELIG", "completed", True, 0, "pending", "INC-PIPE-332-01"),
                        ("LOG-PIPE-ST-COMPL-CAP", "completed", True, 3, "completed", "INC-PIPE-332-01"),
                        ("LOG-PIPE-ST-FAIL", "failed", False, 0, "not_applicable", None),
                        ("LOG-PIPE-ST-PERM", "failed_permanent", False, 0, "not_applicable", None),
                        ("LOG-PIPE-ST-SKIP", "skipped", False, 0, "not_applicable", None),
                        ("LOG-PIPE-ST-INSUFF", "insufficient_window", False, 0, "not_applicable", None),
                    ]
                    for idx, (lid, st_name, rep_req, rep_cnt, corr_st, inc_id) in enumerate(state_specs, start=1):
                        sess.add(
                            AiopsLog(
                                log_id=lid,
                                timestamp_utc=base_dt + timedelta(seconds=10 + idx),
                                ingested_at=base_dt + timedelta(seconds=10 + idx),
                                source="cloud_api",
                                service="orders-service",
                                severity="ERROR" if "FAIL" in lid else "INFO",
                                message=f"State row {lid}",
                            )
                        )
                        sess.flush()
                        sess.add(
                            AiopsLogInferenceState(
                                log_id=lid,
                                service="orders-service",
                                status=st_name,
                                reprocess_requested=rep_req,
                                reprocess_count=rep_cnt,
                                correlation_status=corr_st,
                                incident_id=inc_id,
                            )
                        )
                    sess.commit()

                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}
                st_snap, snap, _ = await _asgi_request(
                    "GET",
                    "/aiops/pipeline/status",
                    headers=viewer_hdr,
                )
                serialized_ok = True
                try:
                    json.dumps(snap)
                except (TypeError, ValueError):
                    serialized_ok = False

                _assert(st_snap == 200 and serialized_ok, "Pipeline status returns JSON-serializable 200 response")
                _assert(
                    snap.get("service") == "ecommerce-aiops"
                    and snap.get("pipeline_name") == "log_lstm_v1"
                    and snap.get("config_valid") is True
                    and snap.get("storage_available") is True
                    and snap.get("storage_mode") == "sqlite",
                    "Pipeline status returns expected top-level service/pipeline/config/storage metadata",
                    f"got={snap}",
                )
                cp_data = snap.get("checkpoint") or {}
                worker_data = snap.get("worker") or {}
                qc = snap.get("queue_counts") or {}

                _assert(
                    cp_data.get("active") is True and bool(cp_data.get("activated_at_utc")),
                    "Pipeline status exposes active checkpoint metadata",
                )
                required_worker_keys = {
                    "running",
                    "thread_alive",
                    "auto_analyze_enabled",
                    "stop_requested",
                    "wake_pending",
                    "batch_limit",
                    "max_passes_per_wakeup",
                    "passes_completed",
                    "last_run_at",
                    "last_summary",
                    "last_error",
                }
                _assert(
                    required_worker_keys.issubset(worker_data.keys())
                    and worker_data.get("thread_alive") is False
                    and worker_data.get("passes_completed") == 0,
                    "Pipeline status exposes worker health without starting worker when disabled",
                )

                expected_qc = {
                    "pending": 4,  # unclaimed(2) + processing(1) + eligible reprocess_queued(1)
                    "unclaimed_logs": 2,
                    "processing": 1,
                    "reprocess_queued": 1,
                    "inference_recorded": 1,
                    "completed": 2,
                    "failed": 1,
                    "failed_permanent": 1,
                    "skipped": 1,
                    "insufficient_window": 1,
                    "correlation_pending": 1,
                }
                _assert(
                    all(
                        isinstance(qc.get(k), int) and not isinstance(qc.get(k), bool) and qc.get(k) >= 0
                        for k in expected_qc
                    ),
                    "All 11 queue_counts fields are non-negative integers",
                )
                _assert(
                    qc == expected_qc
                    and qc["pending"] == qc["unclaimed_logs"] + qc["processing"] + qc["reprocess_queued"],
                    "Queue accounting matches unclaimed + state counts without double-counting",
                    f"got={qc} expected={expected_qc}",
                )

                # Repeated read-only checks do not alter DB or worker state
                st_snap2, snap2, _ = await _asgi_request(
                    "GET",
                    "/aiops/pipeline/status",
                    headers=viewer_hdr,
                )
                _assert(
                    st_snap2 == 200 and snap2.get("queue_counts") == expected_qc
                    and (snap2.get("worker") or {}).get("passes_completed") == 0,
                    "Repeated pipeline status polling is strictly read-only",
                )

                # Deleting checkpoint does NOT cause GET /aiops/pipeline/status to recreate it
                with SessionLocal() as sess:
                    sess.query(AiopsLogPipelineCheckpoint).delete()
                    sess.commit()

                st_nocp, snap_nocp, _ = await _asgi_request(
                    "GET",
                    "/aiops/pipeline/status",
                    headers=viewer_hdr,
                )
                with SessionLocal() as sess:
                    cp_count_after = int(
                        sess.execute(select(func.count()).select_from(AiopsLogPipelineCheckpoint)).scalar_one()
                    )
                _assert(
                    st_nocp == 200
                    and (snap_nocp.get("checkpoint") or {}).get("active") is False
                    and (snap_nocp.get("checkpoint") or {}).get("activated_at_utc") is None
                    and (snap_nocp.get("queue_counts") or {}).get("unclaimed_logs") == 0
                    and cp_count_after == 0,
                    "Missing checkpoint returns safe inactive snapshot without creating a checkpoint",
                    f"cp_count_after={cp_count_after} snap={snap_nocp}",
                )

                # Storage unavailable / OperationalError hides DSNs/secrets and preserves worker status
                with patch(
                    "app.log_anomaly_pipeline._SessionLocal",
                    side_effect=OperationalError(
                        "SELECT 1",
                        {},
                        Exception("postgresql://FAKE_TEST_USER:FAKE_TEST_PASSWORD@fake-db.invalid:5432/test_db down"),
                    ),
                ):
                    st_down, body_down, _ = await _asgi_request(
                        "GET",
                        "/aiops/pipeline/status",
                        headers=viewer_hdr,
                    )
                dumped_down = json.dumps(body_down)
                _assert(
                    st_down == 200
                    and body_down.get("storage_available") is False
                    and body_down.get("storage_mode") == "unavailable"
                    and body_down.get("queue_counts") is None
                    and isinstance(body_down.get("worker"), dict)
                    and "passes_completed" in body_down["worker"]
                    and "FAKE_TEST_PASSWORD" not in dumped_down
                    and "FAKE_TEST_USER" not in dumped_down
                    and "fake-db.invalid" not in dumped_down
                    and "postgresql://" not in dumped_down,
                    "Pipeline DB outage returns sanitized unavailable state, null queue_counts, and preserved worker info",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# B. Incident Summary API Tests
# ---------------------------------------------------------------------------

def test_group_b_incident_summary_api() -> None:
    print("\n[Group B] Incident Summary API (GET /aiops/incidents/summary)")
    base_dt = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            # Verify uninitialized store read-only behavior BEFORE lifespan init
            st_pre_auth = await _asgi_request("GET", "/aiops/incidents/summary")
            _assert(st_pre_auth[0] == 401, "Incident summary requires auth before lifespan initialization")

            with _isolated_env_vars({"AIOPS_AUTH_ENABLED": "false"}):
                st_uninit, body_uninit, _ = await _asgi_request("GET", "/aiops/incidents/summary")
                _assert(
                    st_uninit == 200
                    and incident_store._tables_initialized is False
                    and body_uninit.get("storage_mode") == "memory_fallback"
                    and body_uninit.get("total_incidents") == 0,
                    "Summary on uninitialized store stays read-only and does not create tables",
                )

            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, _ = await _login_role_tokens()
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                # Empty store response (with all zero-seeded status and severity buckets)
                st_emp, emp_body, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/summary",
                    headers=viewer_hdr,
                )
                _assert(
                    st_emp == 200
                    and emp_body.get("total_incidents") == 0
                    and emp_body.get("triaged_count") == 0
                    and emp_body.get("status_counts") == {"Open": 0, "Acknowledged": 0, "Resolved": 0}
                    and emp_body.get("severity_counts") == {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
                    and emp_body.get("storage_mode") == "postgresql",
                    "Empty summary returns zeroed counts and all seeded status/severity keys",
                    f"got={emp_body}",
                )

                # Seed 4 identical records into SQLite AND fallback deque for parity checks
                fixtures = [
                    dict(
                        incident_id="INC-SUM-001",
                        timestamp_utc=base_dt + timedelta(seconds=10),
                        severity="Critical",
                        status="Open",
                        path="/orders/",
                        rca_summary="Database pool exhaustion suspected",
                        response_action=None,
                        request_id="req-sum-alpha-1",
                    ),
                    dict(
                        incident_id="INC-SUM-002",
                        timestamp_utc=base_dt + timedelta(seconds=30),
                        severity="High",
                        status="Acknowledged",
                        path="/payments/",
                        rca_summary=None,
                        response_action="Failover gateway enabled",
                        request_id="req-sum-beta-2",
                    ),
                    dict(
                        incident_id="INC-SUM-003",
                        timestamp_utc=base_dt + timedelta(seconds=60),
                        severity="Medium",
                        status="Resolved",
                        path="/products/",
                        rca_summary="Cache cold start",
                        response_action="Warmed cache",
                        request_id=None,
                    ),
                    dict(
                        incident_id="INC-SUM-004",
                        timestamp_utc=base_dt + timedelta(seconds=90),
                        severity="High",
                        status="Open",
                        path="/orders/checkout",
                        rca_summary="   ",
                        response_action=None,
                        request_id="req-sum-gamma-4",
                    ),
                ]
                with SessionLocal() as sess:
                    for fx in fixtures:
                        _seed_sql_incident(sess, **fx)
                    sess.commit()

                with incident_store._fallback_lock:
                    incident_store._fallback_history.clear()
                    for fx in fixtures:
                        rec = incident_store.create_incident_record(
                            path=fx["path"],
                            status_code=500,
                            response_time_ms=1250.0,
                            reconstruction_error=0.095,
                            threshold=0.025899,
                            severity=fx["severity"],
                            request_id=fx["request_id"],
                        )
                        rec["incident_id"] = fx["incident_id"]
                        rec["timestamp_utc"] = fx["timestamp_utc"].isoformat()
                        rec["updated_at"] = fx["timestamp_utc"].isoformat()
                        rec["status"] = fx["status"]
                        rec["rca_summary"] = fx["rca_summary"]
                        rec["response_action"] = fx["response_action"]
                        incident_store._fallback_history.append(rec)

                parity_cases: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
                    (
                        "unfiltered",
                        {},
                        {
                            "total": 4,
                            "triaged": 3,
                            "status": {"Open": 2, "Acknowledged": 1, "Resolved": 1},
                            "severity": {"Low": 0, "Medium": 1, "High": 2, "Critical": 1},
                        },
                    ),
                    (
                        "status_open",
                        {"status": "Open"},
                        {
                            "total": 2,
                            "triaged": 1,
                            "status": {"Open": 2, "Acknowledged": 0, "Resolved": 0},
                            "severity": {"Low": 0, "Medium": 0, "High": 1, "Critical": 1},
                        },
                    ),
                    (
                        "severity_high",
                        {"severity": "High"},
                        {
                            "total": 2,
                            "triaged": 1,
                            "status": {"Open": 1, "Acknowledged": 1, "Resolved": 0},
                            "severity": {"Low": 0, "Medium": 0, "High": 2, "Critical": 0},
                        },
                    ),
                    (
                        "time_window_with_offset",
                        {
                            "start_time": "2026-12-22T15:30:20+05:30",  # == 10:00:20 UTC
                            "end_time": (base_dt + timedelta(seconds=70)).isoformat(),
                        },
                        {
                            "total": 2,
                            "triaged": 2,
                            "status": {"Open": 0, "Acknowledged": 1, "Resolved": 1},
                            "severity": {"Low": 0, "Medium": 1, "High": 1, "Critical": 0},
                        },
                    ),
                    (
                        "keyword_request_id",
                        {"q": "req-sum-beta"},
                        {
                            "total": 1,
                            "triaged": 1,
                            "status": {"Open": 0, "Acknowledged": 1, "Resolved": 0},
                            "severity": {"Low": 0, "Medium": 0, "High": 1, "Critical": 0},
                        },
                    ),
                ]

                for label, params, exp in parity_cases:
                    st_sql, sum_sql, _ = await _asgi_request(
                        "GET", "/aiops/incidents/summary", params=params, headers=viewer_hdr
                    )
                    with patch(
                        "app.incident_store._SessionLocal",
                        side_effect=OperationalError("stmt", {}, Exception("db down")),
                    ):
                        st_fb, sum_fb, _ = await _asgi_request(
                            "GET", "/aiops/incidents/summary", params=params, headers=viewer_hdr
                        )
                    _assert(
                        st_sql == 200
                        and st_fb == 200
                        and sum_sql.get("storage_mode") == "postgresql"
                        and sum_fb.get("storage_mode") == "memory_fallback"
                        and sum_sql.get("total_incidents") == exp["total"]
                        and sum_sql.get("triaged_count") == exp["triaged"]
                        and sum_sql.get("status_counts") == exp["status"]
                        and sum_sql.get("severity_counts") == exp["severity"]
                        and sum_sql.get("total_incidents") == sum_fb.get("total_incidents")
                        and sum_sql.get("triaged_count") == sum_fb.get("triaged_count")
                        and sum_sql.get("status_counts") == sum_fb.get("status_counts")
                        and sum_sql.get("severity_counts") == sum_fb.get("severity_counts"),
                        f"Summary SQL vs fallback parity ({label})",
                        f"sql={sum_sql} fb={sum_fb}",
                    )

                # Invalid filter rejection
                for bad_label, params, exp_status in (
                    ("bad_status", {"status": "Bogus"}, 400),
                    ("bad_severity", {"severity": "Extreme"}, 400),
                    ("bad_timestamp", {"start_time": "not-a-timestamp"}, 400),
                    (
                        "inverted_range",
                        {
                            "start_time": (base_dt + timedelta(seconds=100)).isoformat(),
                            "end_time": base_dt.isoformat(),
                        },
                        400,
                    ),
                    ("oversized_q", {"q": "x" * 257}, 422),
                ):
                    st_bad, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents/summary", params=params, headers=viewer_hdr
                    )
                    _assert(st_bad == exp_status, f"Summary rejects {bad_label} with {exp_status}")

                st_nul, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents/summary", query_string="q=bad%00query", headers=viewer_hdr
                )
                _assert(st_nul == 400, "Summary rejects NUL byte in q (400)")

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# C. Incident Listing API Tests
# ---------------------------------------------------------------------------

def test_group_c_incident_listing_api() -> None:
    print("\n[Group C] Extended Incident Listing API (GET /aiops/incidents)")
    base_dt = datetime(2026, 12, 22, 11, 0, 0, tzinfo=timezone.utc)

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, _ = await _login_role_tokens()
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                # Deterministic ordering with identical timestamp_utc + request_id presence/absence + LIKE wildcards
                specs = [
                    ("INC-LIST-001", base_dt, "Low", "Open", "/health", None, "100% cache_ok", None),
                    ("INC-LIST-002", base_dt + timedelta(seconds=10), "Medium", "Acknowledged", "/products/", "req-list-002", None, None),
                    ("INC-LIST-003", base_dt + timedelta(seconds=10), "High", "Open", "/orders/", "req-list-003", "Timeout_50% error", None),
                    ("INC-LIST-004", base_dt + timedelta(seconds=20), "Critical", "Resolved", "/payments/", None, None, "Restarted gateway"),
                    ("INC-LIST-005", base_dt + timedelta(seconds=30), "High", "Open", "/orders/pay", "req-list-005", None, None),
                ]
                with SessionLocal() as sess:
                    for iid, ts, sev, st_val, pth, rid, rca, act in specs:
                        _seed_sql_incident(
                            sess,
                            incident_id=iid,
                            timestamp_utc=ts,
                            severity=sev,
                            status=st_val,
                            path=pth,
                            rca_summary=rca,
                            response_action=act,
                            request_id=rid,
                        )
                    sess.commit()

                # Default call compatibility
                st_def, def_body, _ = await _asgi_request("GET", "/aiops/incidents", headers=viewer_hdr)
                legacy_keys = {
                    "service",
                    "incident_count",
                    "total_count",
                    "limit",
                    "offset",
                    "has_more",
                    "max_limit",
                    "max_offset",
                    "max_capacity",
                    "storage_mode",
                    "filters",
                    "explanation_disclaimer",
                    "incidents",
                }
                _assert(
                    st_def == 200
                    and legacy_keys.issubset(def_body.keys())
                    and def_body.get("incident_count") == 5
                    and def_body.get("total_count") == 5
                    and def_body.get("has_more") is False
                    and def_body.get("max_capacity") == 100
                    and def_body.get("max_offset") == 10000,
                    "Default GET /aiops/incidents preserves legacy envelope + new pagination metadata",
                )

                # Identical timestamp deterministic tie-breaking (id DESC -> INC-LIST-003 before INC-LIST-002)
                ordered_ids = [item["incident_id"] for item in def_body["incidents"]]
                _assert(
                    ordered_ids == ["INC-LIST-005", "INC-LIST-004", "INC-LIST-003", "INC-LIST-002", "INC-LIST-001"],
                    "Incidents ordered deterministically by timestamp_utc DESC, id DESC",
                    f"got={ordered_ids}",
                )

                # request_id serialized on SQL incidents (both present and None)
                req_by_id = {item["incident_id"]: item.get("request_id") for item in def_body["incidents"]}
                has_key_all = all("request_id" in item for item in def_body["incidents"])
                _assert(
                    has_key_all
                    and req_by_id["INC-LIST-003"] == "req-list-003"
                    and req_by_id["INC-LIST-004"] is None,
                    "All serialized incidents include request_id (string when mapped, None when unmapped)",
                    f"req_by_id={req_by_id}",
                )

                # Pagination + has_more across pages
                st_p1, p1, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"limit": 2, "offset": 0}, headers=viewer_hdr
                )
                st_p2, p2, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"limit": 2, "offset": 2}, headers=viewer_hdr
                )
                st_p3, p3, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"limit": 2, "offset": 4}, headers=viewer_hdr
                )
                _assert(
                    st_p1 == 200 and st_p2 == 200 and st_p3 == 200
                    and [x["incident_id"] for x in p1["incidents"]] == ["INC-LIST-005", "INC-LIST-004"]
                    and p1["has_more"] is True
                    and [x["incident_id"] for x in p2["incidents"]] == ["INC-LIST-003", "INC-LIST-002"]
                    and p2["has_more"] is True
                    and [x["incident_id"] for x in p3["incidents"]] == ["INC-LIST-001"]
                    and p3["has_more"] is False,
                    "Paginated pages report accurate slices and has_more flags",
                )

                # Boundary offset=10000 allowed, out-of-range rejected with 422
                st_max_off, max_off_body, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"limit": 1, "offset": 10000}, headers=viewer_hdr
                )
                _assert(
                    st_max_off == 200 and max_off_body["incidents"] == [] and max_off_body["has_more"] is False,
                    "Boundary offset=10000 and empty page succeed cleanly",
                )
                for bad_p_label, params in (
                    ("limit=0", {"limit": 0}),
                    ("limit=101", {"limit": 101}),
                    ("offset=-1", {"offset": -1}),
                    ("offset=10001", {"offset": 10001}),
                    ("q>256", {"q": "a" * 257}),
                ):
                    st_bp, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents", params=params, headers=viewer_hdr
                    )
                    _assert(st_bp == 422, f"Listing rejects {bad_p_label} (422)")

                # Filtering: status, severity, time-range, q by incident_id & request_id, LIKE escaping, SQLi safety
                st_qid, qid_body, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"q": "INC-LIST-002"}, headers=viewer_hdr
                )
                st_qreq, qreq_body, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"q": "req-list-003"}, headers=viewer_hdr
                )
                st_qesc, qesc_body, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"q": "_50%"}, headers=viewer_hdr
                )
                st_sqli, sqli_body, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"q": "' OR 1=1 --"}, headers=viewer_hdr
                )
                st_combo, combo_body, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents",
                    params={
                        "status": "Open",
                        "severity": "High",
                        "start_time": (base_dt + timedelta(seconds=10)).isoformat(),
                        "end_time": (base_dt + timedelta(seconds=25)).isoformat(),
                    },
                    headers=viewer_hdr,
                )
                _assert(
                    st_qid == 200 and len(qid_body["incidents"]) == 1
                    and qid_body["incidents"][0]["incident_id"] == "INC-LIST-002",
                    "Search q filters by incident_id",
                )
                _assert(
                    st_qreq == 200 and len(qreq_body["incidents"]) == 1
                    and qreq_body["incidents"][0]["incident_id"] == "INC-LIST-003",
                    "Search q filters by associated request_id without duplicate rows",
                )
                _assert(
                    st_qesc == 200 and len(qesc_body["incidents"]) == 1
                    and qesc_body["incidents"][0]["incident_id"] == "INC-LIST-003",
                    "Search q escapes LIKE wildcards (% and _)",
                )
                _assert(
                    st_sqli == 200 and sqli_body["total_count"] == 0,
                    "SQLi string in q is handled literally with zero matches",
                )
                _assert(
                    st_combo == 200 and len(combo_body["incidents"]) == 1
                    and combo_body["incidents"][0]["incident_id"] == "INC-LIST-003",
                    "Combined status + severity + start_time/end_time filtering works",
                )

                # Invalid query filters
                st_bad_dt, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents", params={"start_time": "invalid-date"}, headers=viewer_hdr
                )
                st_inv_range, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents",
                    params={
                        "start_time": (base_dt + timedelta(seconds=50)).isoformat(),
                        "end_time": base_dt.isoformat(),
                    },
                    headers=viewer_hdr,
                )
                st_nul, _, _ = await _asgi_request(
                    "GET", "/aiops/incidents", query_string="q=test%00nul", headers=viewer_hdr
                )
                _assert(st_bad_dt == 400 and st_inv_range == 400 and st_nul == 400, "Invalid date/range/NUL rejected (400)")

                # Memory-fallback request_id preservation
                fb_rec = incident_store.create_incident_record(
                    path="/fallback-check",
                    status_code=502,
                    response_time_ms=890.0,
                    reconstruction_error=0.12,
                    threshold=0.025899,
                    request_id="req-fb-only-9",
                )
                with incident_store._fallback_lock:
                    incident_store._fallback_history.append(fb_rec)
                with patch(
                    "app.incident_store._SessionLocal",
                    side_effect=OperationalError("stmt", {}, Exception("db down")),
                ):
                    st_fb, body_fb, _ = await _asgi_request(
                        "GET", "/aiops/incidents", params={"q": "req-fb-only-9"}, headers=viewer_hdr
                    )
                _assert(
                    st_fb == 200
                    and body_fb.get("storage_mode") == "memory_fallback"
                    and len(body_fb.get("incidents", [])) == 1
                    and body_fb["incidents"][0].get("request_id") == "req-fb-only-9",
                    "memory_fallback query preserves request_id and matches q filter",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# D. Incident Triage API & Advisory Guidance Tests
# ---------------------------------------------------------------------------

def test_group_d_incident_triage_api() -> None:
    print("\n[Group D] Incident Triage API (PATCH /aiops/incidents/{incident_id}/triage)")
    base_dt = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, ingest_key = await _login_role_tokens()
                admin_hdr = {"Authorization": f"Bearer {tokens['ADMIN']}"}
                analyst_hdr = {"Authorization": f"Bearer {tokens['ANALYST']}"}
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                with SessionLocal() as sess:
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TRIAGE-001",
                        timestamp_utc=base_dt,
                        severity="Critical",
                        status="Open",
                        path="/orders/",
                        request_id="req-triage-001",
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TRIAGE-ACK",
                        timestamp_utc=base_dt + timedelta(seconds=5),
                        severity="High",
                        status="Acknowledged",
                        path="/payments/",
                        request_id="req-triage-002",
                    )
                    # Seed a persisted correlated log for advisory guidance check
                    sess.add(
                        AiopsLog(
                            log_id="LOG-TRIAGE-LINK-1",
                            timestamp_utc=base_dt,
                            ingested_at=base_dt,
                            source="cloud_api",
                            service="payments-service",
                            severity="ERROR",
                            request_id="req-triage-001",
                            path="/payments/",
                            status_code=503,
                            response_time_ms=1450.0,
                            error_type="PaymentGatewayTimeout",
                            message="Payment gateway timed out",
                        )
                    )
                    sess.flush()
                    sess.add(
                        AiopsIncidentLogLink(
                            incident_id="INC-TRIAGE-001",
                            log_id="LOG-TRIAGE-LINK-1",
                            correlation_type="exact_request_id",
                            correlation_score=1.0,
                            created_at=base_dt,
                        )
                    )
                    sess.commit()

                # Unauthenticated / API key / VIEWER RBAC denials
                st_unauth, _, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={"rca_summary": "Unauthorized"},
                )
                st_ing, _, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={"rca_summary": "Ingestor"},
                    headers={"X-API-Key": ingest_key},
                )
                st_viewer, _, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={"rca_summary": "Viewer attempt"},
                    headers=viewer_hdr,
                )
                _assert(
                    st_unauth == 401 and st_ing == 401 and st_viewer == 403,
                    "Triage PATCH enforces 401 unauth/API-key and 403 VIEWER denial",
                )

                # ANALYST updates ONLY rca_summary (response_action omitted -> stays None) + secret redaction check
                st_a1, body_a1, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={
                        "rca_summary": "Payment downstream timeout; Authorization: Bearer fake_test_bearer_token_001",
                        "operator_note": "Initial triage note password=fake_test_password_001",
                    },
                    headers=analyst_hdr,
                )
                inc_a1 = body_a1.get("incident") or {}
                _assert(
                    st_a1 == 200
                    and inc_a1.get("status") == "Open"
                    and isinstance(inc_a1.get("rca_summary"), str)
                    and "Payment downstream timeout" in inc_a1["rca_summary"]
                    and "fake_test_bearer_token_001" not in inc_a1["rca_summary"]
                    and inc_a1.get("response_action") is None
                    and inc_a1.get("request_id") == "req-triage-001",
                    "ANALYST updates rca_summary only, preserves status=Open, redacts secrets",
                )

                # ADMIN updates ONLY response_action (rca_summary omitted -> MUST remain preserved!)
                st_ad2, body_ad2, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={"response_action": "Enabled circuit breaker fallback"},
                    headers=admin_hdr,
                )
                inc_ad2 = body_ad2.get("incident") or {}
                _assert(
                    st_ad2 == 200
                    and inc_ad2.get("status") == "Open"
                    and isinstance(inc_ad2.get("rca_summary"), str)
                    and "Payment downstream timeout" in inc_ad2["rca_summary"]
                    and inc_ad2.get("response_action") == "Enabled circuit breaker fallback",
                    "Omitted rca_summary stays intact when response_action is updated",
                )

                # Explicit null clears ONLY response_action while preserving rca_summary
                st_clr_null, body_clr_null, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={"response_action": None},
                    headers=admin_hdr,
                )
                inc_clr_null = body_clr_null.get("incident") or {}
                _assert(
                    st_clr_null == 200
                    and inc_clr_null.get("response_action") is None
                    and isinstance(inc_clr_null.get("rca_summary"), str)
                    and "Payment downstream timeout" in inc_clr_null["rca_summary"],
                    "Explicit null clears only response_action and preserves rca_summary",
                )

                # Whitespace clears ONLY rca_summary after both fields are set together
                st_both, body_both, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={
                        "rca_summary": "Combined RCA",
                        "response_action": "Combined Action",
                    },
                    headers=analyst_hdr,
                )
                st_clr_ws, body_clr_ws, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/triage",
                    json_body={"rca_summary": "   "},
                    headers=analyst_hdr,
                )
                inc_clr_ws = body_clr_ws.get("incident") or {}
                _assert(
                    st_both == 200
                    and st_clr_ws == 200
                    and inc_clr_ws.get("rca_summary") is None
                    and inc_clr_ws.get("response_action") == "Combined Action",
                    "Updating both fields works and whitespace clears only targeted field",
                )

                # Acknowledged status remains preserved, explicit empty string clears targeted field
                st_ack, body_ack, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-ACK/triage",
                    json_body={"rca_summary": "Ack incident RCA"},
                    headers=admin_hdr,
                )
                st_ack_set, _, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-ACK/triage",
                    json_body={"response_action": "Temporary mitigation"},
                    headers=admin_hdr,
                )
                st_ack_emp, body_ack_emp, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-ACK/triage",
                    json_body={"response_action": ""},
                    headers=admin_hdr,
                )
                inc_ack_emp = body_ack_emp.get("incident") or {}
                _assert(
                    st_ack == 200 and (body_ack.get("incident") or {}).get("status") == "Acknowledged",
                    "Triage preserves Acknowledged status",
                )
                _assert(
                    st_ack_set == 200
                    and st_ack_emp == 200
                    and inc_ack_emp.get("response_action") is None
                    and inc_ack_emp.get("rca_summary") == "Ack incident RCA",
                    "Explicit empty string clears only response_action and preserves rca_summary",
                )

                with SessionLocal() as sess:
                    triage_evts = (
                        sess.execute(
                            select(AiopsIncidentEvent)
                            .where(
                                AiopsIncidentEvent.incident_id == "INC-TRIAGE-001",
                                AiopsIncidentEvent.event_type == "triage_updated",
                            )
                            .order_by(AiopsIncidentEvent.id.asc())
                        )
                        .scalars()
                        .all()
                    )
                    db_inc = sess.execute(
                        select(AiopsIncident).where(AiopsIncident.incident_id == "INC-TRIAGE-001")
                    ).scalar_one()

                _assert(
                    len(triage_evts) == 5
                    and all(
                        e.previous_status == "Open" and e.new_status == "Open"
                        for e in triage_evts
                    )
                    and triage_evts[0].actor_role == "ANALYST"
                    and triage_evts[1].actor_role == "ADMIN"
                    and "fake_test_password_001" not in (triage_evts[0].description or "")
                    and db_inc.rca_summary is None
                    and db_inc.response_action == "Combined Action",
                    "DB persistence and triage_updated audit events match trusted actors and sanitized descriptions",
                )

                # Normal status lifecycle transition still works after triage updates
                st_res, body_res, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-001/status",
                    json_body={"status": "Resolved", "description": "Mitigated"},
                    headers=admin_hdr,
                )
                _assert(
                    st_res == 200
                    and (body_res.get("incident") or {}).get("status") == "Resolved"
                    and (body_res.get("incident") or {}).get("response_action") == "Combined Action",
                    "Status lifecycle transitions remain intact and preserve saved triage notes",
                )

                # Advisory guidance checks on detail endpoint (deterministic, non-causal, does not overwrite triage fields)
                st_det1, det1, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-TRIAGE-001", headers=viewer_hdr
                )
                st_det2, det2, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-TRIAGE-001", headers=viewer_hdr
                )
                adv1 = (det1.get("incident") or {}).get("advisory_guidance") or {}
                adv2 = (det2.get("incident") or {}).get("advisory_guidance") or {}
                _assert(
                    st_det1 == 200
                    and st_det2 == 200
                    and adv1 == adv2
                    and adv1.get("advisory_only") is True
                    and adv1.get("deterministic") is True
                    and adv1.get("is_causal_proof") is False
                    and _MANDATORY_ADVISORY_DISCLAIMER in str(adv1.get("disclaimer", ""))
                    and (det1.get("incident") or {}).get("rca_summary") is None,
                    "Advisory guidance is deterministic, non-causal, and never overwrites rca_summary",
                )

                # Validation / negative error paths
                for bad_label, path_id, body_payload, exp_code in (
                    ("empty_object", "INC-TRIAGE-001", {}, 422),
                    ("operator_note_only", "INC-TRIAGE-001", {"operator_note": "only note"}, 422),
                    ("unknown_field_spoof", "INC-TRIAGE-001", {"rca_summary": "ok", "actor_role": "ADMIN"}, 422),
                    ("wrong_type_int", "INC-TRIAGE-001", {"rca_summary": 123}, 422),
                    ("oversized_rca", "INC-TRIAGE-001", {"rca_summary": "x" * 2001}, 422),
                    ("oversized_action", "INC-TRIAGE-001", {"response_action": "y" * 2001}, 422),
                    ("oversized_note", "INC-TRIAGE-001", {"rca_summary": "ok", "operator_note": "z" * 501}, 422),
                    ("nul_byte_rca", "INC-TRIAGE-001", {"rca_summary": "bad\x00rca"}, 400),
                    ("nul_byte_note", "INC-TRIAGE-001", {"rca_summary": "ok", "operator_note": "bad\x00note"}, 400),
                    ("invalid_incident_id", "bad id!", {"rca_summary": "ok"}, 400),
                    ("missing_incident_id", "INC-DOESNOTEXIST9", {"rca_summary": "ok"}, 404),
                ):
                    st_v, _, _ = await _asgi_request(
                        "PATCH",
                        f"/aiops/incidents/{path_id}/triage",
                        json_body=body_payload,
                        headers=admin_hdr,
                    )
                    _assert(st_v == exp_code, f"Triage PATCH rejects {bad_label} with {exp_code}")

                # Boundary 2000-char payload passes
                st_2k, _, _ = await _asgi_request(
                    "PATCH",
                    "/aiops/incidents/INC-TRIAGE-ACK/triage",
                    json_body={"rca_summary": "r" * 2000, "response_action": "a" * 2000},
                    headers=admin_hdr,
                )
                _assert(st_2k == 200, "Triage PATCH accepts exact 2000-character max fields")

                # Database outage fails closed with 503 and zero partial writes or orphan events
                with SessionLocal() as sess:
                    evt_before = int(
                        sess.execute(select(func.count()).select_from(AiopsIncidentEvent)).scalar_one()
                    )
                with patch(
                    "app.incident_store._SessionLocal",
                    side_effect=OperationalError(
                        "UPDATE",
                        {},
                        Exception("postgresql://FAKE_TEST_USER:FAKE_TEST_PASSWORD@fake-db.invalid:5432/test_db outage"),
                    ),
                ):
                    st_dbdown, body_dbdown, _ = await _asgi_request(
                        "PATCH",
                        "/aiops/incidents/INC-TRIAGE-001/triage",
                        json_body={"rca_summary": "Should rollback"},
                        headers=admin_hdr,
                    )
                with SessionLocal() as sess:
                    evt_after = int(
                        sess.execute(select(func.count()).select_from(AiopsIncidentEvent)).scalar_one()
                    )
                    post_inc = sess.execute(
                        select(AiopsIncident).where(AiopsIncident.incident_id == "INC-TRIAGE-001")
                    ).scalar_one()
                dumped_dbdown = json.dumps(body_dbdown)
                _assert(
                    st_dbdown == 503
                    and "FAKE_TEST_PASSWORD" not in dumped_dbdown
                    and "FAKE_TEST_USER" not in dumped_dbdown
                    and "fake-db.invalid" not in dumped_dbdown
                    and "postgresql://" not in dumped_dbdown
                    and evt_before == evt_after
                    and post_inc.rca_summary is None,
                    "Triage DB outage returns 503 safely with zero partial updates or orphan events",
                )

        asyncio.run(_run())


def main() -> int:
    print("=== Stage 3.3.2 Isolated Incident & Pipeline API Verification ===")
    test_group_a_pipeline_status_api()
    test_group_b_incident_summary_api()
    test_group_c_incident_listing_api()
    test_group_d_incident_triage_api()

    print(f"\nSummary: {_passed} passed, {_failed} failed")
    if _failed_names:
        print("Failed assertions:")
        for item in _failed_names:
            print(f"  - {item}")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
