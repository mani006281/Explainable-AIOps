"""
ecommerce-demo/scripts/test_log_monitoring_stage3.py
===================================================
Stage 3.2.2 isolated runtime verification suite for Stage 3.2.1
Advanced Log Monitoring (filtering, multi-severity, summary endpoint,
SQL vs memory-fallback parity, NUL/SQLi hardening, RBAC, and data isolation).

Safety:
* Uses ONLY isolated temporary SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Installs a fail-closed SQLAlchemy do_connect guard blocking any connection
  to production `app.database.engine` (`ecommerce_db`).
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
from typing import Any
from unittest.mock import patch
from urllib.parse import urlencode

import jwt
from sqlalchemy import create_engine, event, inspect, select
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
from app.incident_models import AiopsIncident, AiopsLog, AiopsUser
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []

_TEST_SECRET = "stage-3-2-2-log-monitoring-isolated-test-secret-32+"
_env_depth = 0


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
def _isolated_env_vars(overrides: dict[str, str | None]):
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
    """Bind all four AIOps stores to a temporary WAL SQLite DB and block default_engine."""
    tmpdir = None
    engine = None

    saved_auth_state = None
    saved_inc_state = None
    saved_log_state = None
    saved_pipe_state = None
    saved_inc_fb = None
    saved_log_fb = None
    saved_det_window = None
    saved_main_latest = None

    def _block_default_pg_connect(*_args, **_kwargs):
        raise AssertionError("Fail-closed guard: attempted connection to app.database.engine")

    event.listen(app_db.engine, "do_connect", _block_default_pg_connect)
    try:
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_2_2_")
        db_file = Path(tmpdir.name) / "stage3_2_2_isolated.db"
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

        auth.configure_auth_store(engine)
        incident_store.configure_incident_store(engine)
        log_ingestion.configure_log_store(engine)
        pipeline.configure_pipeline_store(engine)

        incident_store.clear_incident_history()
        log_ingestion.clear_log_fallback()
        anomaly_detection.reset_window()
        app_main._latest_detection_result = None

        yield engine, tmpdir.name
    finally:
        if event.contains(app_db.engine, "do_connect", _block_default_pg_connect):
            event.remove(app_db.engine, "do_connect", _block_default_pg_connect)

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
            app_main._latest_detection_result = saved_main_latest
        finally:
            if engine is not None:
                engine.dispose()
            if tmpdir is not None:
                tmpdir.cleanup()


async def _asgi_request(
    method: str,
    path: str,
    *,
    params: list[tuple[str, Any]] | dict[str, Any] | None = None,
    query_string: str = "",
    json_body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, dict[str, str]]:
    raw_headers = [(b"host", b"testserver")]
    if json_body is not None:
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

    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": qs_bytes,
        "headers": raw_headers,
        "client": ("127.0.0.1", 50001),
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


def _build_fixture_specs(base_dt: datetime) -> list[dict[str, Any]]:
    return [
        dict(
            message="Debug token warmup diagnostic",
            service="auth-service",
            severity="DEBUG",
            source="worker_node",
            event="cache_warmup",
            request_id="req-322-01",
            method="GET",
            path="/health",
            status_code=200,
            response_time_ms=8.5,
            error_type=None,
            timestamp_utc=base_dt + timedelta(seconds=10),
        ),
        dict(
            message="Redirected legacy catalog route",
            service="catalog-service",
            severity="INFO",
            source="edge_proxy",
            event="http_redirect",
            request_id="req-322-02",
            method="GET",
            path="/catalog/old",
            status_code=302,
            response_time_ms=19.0,
            error_type=None,
            timestamp_utc=base_dt + timedelta(seconds=20),
        ),
        dict(
            message="Order payload validation failed for item quantity",
            service="orders-service",
            severity="WARNING",
            source="cloud_api",
            event="validation_warning",
            request_id="req-322-03",
            method="POST",
            path="/orders/",
            status_code=400,
            response_time_ms=120.0,
            error_type="ValidationError",
            timestamp_utc=base_dt + timedelta(seconds=30),
        ),
        dict(
            message="Order resource not found during lookup",
            service="orders-service",
            severity="WARNING",
            source="cloud_api",
            event="order_lookup",
            request_id="req-322-04",
            method="GET",
            path="/orders/999",
            status_code=404,
            response_time_ms=42.0,
            error_type="NotFoundError",
            timestamp_utc=base_dt + timedelta(seconds=40),
        ),
        dict(
            message="Payment gateway timeout while charging card",
            service="payments-service",
            severity="ERROR",
            source="cloud_api",
            event="payment_charge",
            request_id="req-322-05",
            method="POST",
            path="/payments/",
            status_code=504,
            response_time_ms=2500.0,
            error_type="TimeoutError",
            timestamp_utc=base_dt + timedelta(seconds=50),
        ),
        dict(
            message="Database connection pool exhausted during checkout",
            service="orders-service",
            severity="ERROR",
            source="cloud_api",
            event="db_pool_exhausted",
            request_id="req-322-06",
            method="POST",
            path="/orders/",
            status_code=500,
            response_time_ms=3100.0,
            error_type="TimeoutError",
            timestamp_utc=base_dt + timedelta(seconds=60),
        ),
        dict(
            message="Primary payment cluster unavailable",
            service="payments-service",
            severity="CRITICAL",
            source="worker_node",
            event="cluster_down",
            request_id="req-322-07",
            method="DELETE",
            path="/payments/session",
            status_code=503,
            response_time_ms=4800.0,
            error_type="ConnectionError",
            timestamp_utc=base_dt + timedelta(seconds=70),
        ),
        dict(
            message="Background heartbeat completed without HTTP status",
            service="telemetry-worker",
            severity="INFO",
            source="worker_node",
            event="heartbeat",
            request_id="req-322-08",
            method=None,
            path=None,
            status_code=None,
            response_time_ms=None,
            error_type=None,
            timestamp_utc=base_dt + timedelta(seconds=80),
        ),
        dict(
            message="Slow product inventory PATCH latency spike",
            service="inventory-service",
            severity="WARNING",
            source="cloud_api",
            event="inventory_sync",
            request_id="req-322-09",
            method="PATCH",
            path="/products/42",
            status_code=200,
            response_time_ms=1450.0,
            error_type=None,
            timestamp_utc=base_dt + timedelta(seconds=90),
        ),
        dict(
            message="Secret leakage probe bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSJ9.sig1234",
            service="auth-service",
            severity="CRITICAL",
            source="cloud_api",
            event="token_alert",
            request_id="req-322-10",
            method="PUT",
            path="/aiops/auth/check",
            status_code=429,
            response_time_ms=65.0,
            error_type="RateLimitError",
            timestamp_utc=base_dt + timedelta(seconds=100),
        ),
    ]


def _compute_expected_summary(
    records: list[dict[str, Any]],
    *,
    service_limit: int = 20,
) -> dict[str, Any]:
    sev_counts = {sev: 0 for sev in log_ingestion.VALID_LOG_SEVERITIES}
    c4xx = 0
    c5xx = 0
    svc_map: dict[str, dict[str, int]] = {}
    for rec in records:
        sev = rec["severity"]
        if sev in sev_counts:
            sev_counts[sev] += 1
        sc = rec.get("status_code")
        if isinstance(sc, int) and not isinstance(sc, bool):
            if 400 <= sc <= 499:
                c4xx += 1
            elif 500 <= sc <= 599:
                c5xx += 1
        svc = rec["service"]
        entry = svc_map.setdefault(svc, {"count": 0, "error_count": 0})
        entry["count"] += 1
        if sev in ("ERROR", "CRITICAL"):
            entry["error_count"] += 1

    ordered = sorted(
        ({"service": k, **v} for k, v in svc_map.items()),
        key=lambda x: (-x["count"], x["service"]),
    )
    return {
        "total_logs": len(records),
        "severity_counts": sev_counts,
        "http_4xx_count": c4xx,
        "http_5xx_count": c5xx,
        "distinct_services": len(ordered),
        "service_limit": service_limit,
        "services": ordered[:service_limit],
    }


def _seed_parity_fallback_copies(specs: list[dict[str, Any]], sql_rows: list[dict[str, Any]]) -> None:
    """Populate _log_fallback with equivalent records (same timestamps/fields) for parity tests."""
    log_ingestion.clear_log_fallback()
    with patch(
        "app.log_ingestion._SessionLocal",
        side_effect=OperationalError("stmt", {}, Exception("simulated outage")),
    ):
        for spec in specs:
            log_ingestion.insert_log_record(**spec)

    # Align log_ids/ingested_at with SQL rows so fallback sorting/serialization matches identically.
    with log_ingestion._fallback_lock:
        for fb_rec, sql_rec in zip(log_ingestion._log_fallback, sql_rows):
            fb_rec["log_id"] = sql_rec["log_id"]
            fb_rec["ingested_at"] = sql_rec["ingested_at"]


def test_filtering_and_summary_sql() -> None:
    print("\n[1] Stage 3.2.2 Filtering, Multi-Severity, Summary & Data Isolation (SQL)")
    base_dt = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
    specs = _build_fixture_specs(base_dt)

    with _isolated_app_environment() as (engine, tmpdir_path), _isolated_env_vars(
        {"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTO_ANALYZE_LOGS": "false", "APP_ENV": "development"}
    ):
        _assert(
            log_ingestion._active_engine is not app_db.engine
            and Path(engine.url.database).resolve().parent == Path(tmpdir_path).resolve(),
            "Isolated SQLite WAL engine bound and separated from default PostgreSQL engine",
        )

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                # Empty database summary
                st_emp, res_emp, _ = await _asgi_request("GET", "/aiops/logs/summary")
                _assert(
                    st_emp == 200
                    and res_emp["total_logs"] == 0
                    and res_emp["http_4xx_count"] == 0
                    and res_emp["http_5xx_count"] == 0
                    and res_emp["distinct_services"] == 0
                    and res_emp["services"] == []
                    and res_emp["severity_counts"]
                    == {"DEBUG": 0, "INFO": 0, "WARNING": 0, "ERROR": 0, "CRITICAL": 0},
                    "Empty DB summary returns zeroed schema across all canonical severities",
                )

                # Seed isolated non-log records to verify data isolation after monitoring calls
                auth.init_auth_store()
                admin_user = auth.create_user("iso_admin", "Iso Admin", "IsoAdminPass!2026", "ADMIN")
                iso_inc = incident_store.record_incident(
                    path="/orders/",
                    status_code=500,
                    response_time_ms=2100.0,
                    reconstruction_error=0.35,
                    threshold=0.025899,
                    per_feature_errors=[{"feature": "response_time_ms", "mse": 0.3}],
                    request_id="req-322-inc",
                )

                seeded = [log_ingestion.insert_log_record(**spec) for spec in specs]
                _assert(
                    len(seeded) == 10
                    and "[REDACTED_JWT]" in seeded[9]["message"]
                    and "sig1234" not in seeded[9]["message"],
                    "Seeded 10 fixture logs with pre-persistence JWT redaction verified",
                )

                # Preserve single severity=ERROR behavior
                st_s1, res_s1, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"severity": "ERROR"}
                )
                _assert(
                    st_s1 == 200
                    and res_s1["total_count"] == 2
                    and all(r["severity"] == "ERROR" for r in res_s1["logs"]),
                    "Preserved single severity=ERROR filtering returns exact ERROR logs",
                )

                # Multi-severity: comma-separated & repeatable query parameters + union with severity
                st_ms1, res_ms1, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"severities": "ERROR,CRITICAL"}
                )
                st_ms2, res_ms2, _ = await _asgi_request(
                    "GET",
                    "/aiops/logs",
                    params=[("severities", "ERROR"), ("severities", "CRITICAL"), ("severities", "ERROR")],
                )
                st_ms3, res_ms3, _ = await _asgi_request(
                    "GET",
                    "/aiops/logs",
                    params={"severity": "DEBUG", "severities": "CRITICAL,ERROR"},
                )
                _assert(
                    st_ms1 == 200
                    and st_ms2 == 200
                    and res_ms1["total_count"] == 4
                    and res_ms2["total_count"] == 4
                    and [r["log_id"] for r in res_ms1["logs"]]
                    == [r["log_id"] for r in res_ms2["logs"]]
                    and st_ms3 == 200
                    and res_ms3["total_count"] == 5
                    and {r["severity"] for r in res_ms3["logs"]} == {"DEBUG", "ERROR", "CRITICAL"},
                    "Multi-severity works cleanly for comma-separated, repeatable, and unioned params",
                )

                # New individual filters
                st_sc, res_sc, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"status_code": 504}
                )
                st_sclass, res_sclass, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"status_class": "4XX"}
                )
                st_sclass5, res_sclass5, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"status_class": "5xx"}
                )
                st_err, res_err, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"error_type": "TimeoutError"}
                )
                st_src, res_src, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"source": "worker_node"}
                )
                st_mth, res_mth, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"method": "post"}
                )
                st_lat, res_lat, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"min_response_time_ms": 1500.0}
                )
                _assert(
                    st_sc == 200 and res_sc["total_count"] == 1
                    and st_sclass == 200 and res_sclass["total_count"] == 3
                    and st_sclass5 == 200 and res_sclass5["total_count"] == 3
                    and st_err == 200 and res_err["total_count"] == 2
                    and st_src == 200 and res_src["total_count"] == 3
                    and st_mth == 200 and res_mth["total_count"] == 3
                    and st_lat == 200 and res_lat["total_count"] == 3
                    and all(r["response_time_ms"] is not None and r["response_time_ms"] >= 1500.0 for r in res_lat["logs"]),
                    "All new filters (status_code, status_class, error_type, source, method, min_response_time_ms) return exact subsets",
                )

                # Combined simultaneous filters + sorting + pagination
                st_combo, res_combo, _ = await _asgi_request(
                    "GET",
                    "/aiops/logs",
                    params={
                        "severities": "WARNING,ERROR",
                        "service": "orders-service",
                        "method": "POST",
                        "error_type": "TimeoutError",
                        "min_response_time_ms": 2000,
                        "status_class": "5xx",
                        "sort_by": "response_time_ms",
                        "sort_order": "desc",
                        "limit": 1,
                        "offset": 0,
                    },
                )
                _assert(
                    st_combo == 200
                    and res_combo["total_count"] == 1
                    and res_combo["log_count"] == 1
                    and res_combo["logs"][0]["request_id"] == "req-322-06",
                    "Combined simultaneous Stage 3.2.1 filters narrow cleanly with sorting and pagination",
                )

                # Summary accuracy vs independent fixture calculation + bounded service_limit
                expected_all = _compute_expected_summary(specs, service_limit=20)
                st_sum, res_sum, _ = await _asgi_request("GET", "/aiops/logs/summary")
                _assert(
                    st_sum == 200
                    and res_sum["total_logs"] == expected_all["total_logs"]
                    and res_sum["severity_counts"] == expected_all["severity_counts"]
                    and res_sum["http_4xx_count"] == expected_all["http_4xx_count"]
                    and res_sum["http_5xx_count"] == expected_all["http_5xx_count"]
                    and res_sum["distinct_services"] == expected_all["distinct_services"]
                    and res_sum["services"] == expected_all["services"],
                    "GET /aiops/logs/summary matches independently computed expectations exactly",
                )

                st_lim, res_lim, _ = await _asgi_request(
                    "GET", "/aiops/logs/summary", params={"service_limit": 2}
                )
                _assert(
                    st_lim == 200
                    and len(res_lim["services"]) == 2
                    and res_lim["distinct_services"] == 6
                    and res_lim["service_limit"] == 2
                    and res_lim["services"][0]["service"] == "orders-service"
                    and res_lim["services"][0]["count"] == 3
                    and res_lim["services"][0]["error_count"] == 1,
                    "GET /aiops/logs/summary bounds returned services while reporting full distinct_services count",
                )

                # Time-range + service + multi-severity filtered summary
                st_sum_f, res_sum_f, _ = await _asgi_request(
                    "GET",
                    "/aiops/logs/summary",
                    params={
                        "start_time": (base_dt + timedelta(seconds=30)).isoformat(),
                        "end_time": (base_dt + timedelta(seconds=70)).isoformat(),
                        "severities": "ERROR,CRITICAL",
                    },
                )
                expected_slice = _compute_expected_summary(specs[4:7], service_limit=20)
                _assert(
                    st_sum_f == 200
                    and res_sum_f["total_logs"] == expected_slice["total_logs"]
                    and res_sum_f["severity_counts"] == expected_slice["severity_counts"]
                    and res_sum_f["http_5xx_count"] == expected_slice["http_5xx_count"]
                    and res_sum_f["services"] == expected_slice["services"],
                    "Filtered GET /aiops/logs/summary matches time-range + severities subset expectations",
                )

                # Data isolation verification: user & incident rows completely unmodified
                with sessionmaker(bind=engine)() as sess:
                    user_check = sess.execute(
                        select(AiopsUser).where(AiopsUser.user_id == admin_user["user_id"])
                    ).scalar_one_or_none()
                    inc_check = sess.execute(
                        select(AiopsIncident).where(AiopsIncident.incident_id == iso_inc["incident_id"])
                    ).scalar_one_or_none()
                    log_total = len(sess.execute(select(AiopsLog)).scalars().all())
                _assert(
                    user_check is not None
                    and user_check.username == "iso_admin"
                    and inc_check is not None
                    and inc_check.status == "Open"
                    and log_total == 10,
                    "Stage 3.2.2 read/summary tests leave unrelated user, incident, and log rows intact",
                )

        asyncio.run(_run())


def test_sql_and_fallback_parity() -> None:
    print("\n[2] SQL vs. Memory Fallback Behavioral Parity Matrix")
    base_dt = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
    specs = _build_fixture_specs(base_dt)

    with _isolated_app_environment(), _isolated_env_vars(
        {"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTO_ANALYZE_LOGS": "false"}
    ):
        log_ingestion.init_log_store()
        sql_seeded = [log_ingestion.insert_log_record(**spec) for spec in specs]
        _seed_parity_fallback_copies(specs, sql_seeded)

        search_cases: list[tuple[str, dict[str, Any]]] = [
            ("default_unfiltered", {}),
            ("single_severity", {"severity": "ERROR"}),
            ("multi_severity", {"severities": ["WARNING", "CRITICAL"]}),
            ("status_code_504", {"status_code": 504}),
            ("status_class_4xx", {"status_class": "4xx"}),
            ("status_class_5xx", {"status_class": "5xx"}),
            ("error_type_timeout", {"error_type": "TimeoutError"}),
            ("source_worker", {"source": "worker_node"}),
            ("method_post", {"method": "POST"}),
            ("min_latency_1000", {"min_response_time_ms": 1000.0}),
            ("time_window_combo", {
                "start_time": (base_dt + timedelta(seconds=20)).isoformat(),
                "end_time": (base_dt + timedelta(seconds=80)).isoformat(),
                "severities": "WARNING,ERROR",
                "q": "order",
            }),
            ("sort_status_asc_nulls_last", {"sort_by": "status_code", "sort_order": "asc"}),
            ("sort_latency_desc_nulls_last", {"sort_by": "response_time_ms", "sort_order": "desc"}),
            ("sort_severity_desc", {"sort_by": "severity", "sort_order": "desc"}),
            ("sort_service_asc", {"sort_by": "service", "sort_order": "asc"}),
            ("paginated_slice", {"limit": 3, "offset": 4}),
            ("empty_filter", {"service": "nonexistent-svc"}),
        ]

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                for label, params in search_cases:
                    st_sql, res_sql, _ = await _asgi_request("GET", "/aiops/logs", params=params)
                    with patch(
                        "app.log_ingestion._SessionLocal",
                        side_effect=OperationalError("stmt", {}, Exception("postgresql://u:pw@host/db outage")),
                    ):
                        st_fb, res_fb, _ = await _asgi_request("GET", "/aiops/logs", params=params)

                    sql_ids = [r["log_id"] for r in res_sql["logs"]]
                    fb_ids = [r["log_id"] for r in res_fb["logs"]]
                    _assert(
                        st_sql == 200
                        and st_fb == 200
                        and res_sql["storage_mode"] == "sqlite"
                        and res_fb["storage_mode"] == "memory_fallback"
                        and res_sql["total_count"] == res_fb["total_count"]
                        and res_sql["log_count"] == res_fb["log_count"]
                        and res_sql["has_more"] == res_fb["has_more"]
                        and sql_ids == fb_ids,
                        f"Search SQL vs fallback parity ({label})",
                        f"sql={sql_ids} vs fb={fb_ids}",
                    )

                summary_cases: list[tuple[str, dict[str, Any]]] = [
                    ("all_records", {}),
                    ("bounded_service_limit", {"service_limit": 2}),
                    ("service_orders", {"service": "orders-service"}),
                    ("multi_severity", {"severities": "ERROR,CRITICAL"}),
                    ("time_slice", {
                        "start_time": (base_dt + timedelta(seconds=30)).isoformat(),
                        "end_time": (base_dt + timedelta(seconds=70)).isoformat(),
                    }),
                    ("empty_slice", {"service": "missing-svc"}),
                ]
                for label, params in summary_cases:
                    st_sql, sum_sql, _ = await _asgi_request("GET", "/aiops/logs/summary", params=params)
                    with patch(
                        "app.log_ingestion._SessionLocal",
                        side_effect=OperationalError("stmt", {}, Exception("postgresql://u:pw@host/db outage")),
                    ):
                        st_fb, sum_fb, _ = await _asgi_request("GET", "/aiops/logs/summary", params=params)

                    comparable_keys = (
                        "total_logs",
                        "severity_counts",
                        "http_4xx_count",
                        "http_5xx_count",
                        "distinct_services",
                        "service_limit",
                        "services",
                    )
                    _assert(
                        st_sql == 200
                        and st_fb == 200
                        and sum_sql["storage_mode"] == "sqlite"
                        and sum_fb["storage_mode"] == "memory_fallback"
                        and all(sum_sql[k] == sum_fb[k] for k in comparable_keys),
                        f"Summary SQL vs fallback parity ({label})",
                    )

                # Empty fallback buffer parity
                log_ingestion.clear_log_fallback()
                with patch(
                    "app.log_ingestion._SessionLocal",
                    side_effect=OperationalError("stmt", {}, Exception("db down")),
                ):
                    st_emp, sum_emp, _ = await _asgi_request("GET", "/aiops/logs/summary")
                    _assert(
                        st_emp == 200
                        and sum_emp["storage_mode"] == "memory_fallback"
                        and sum_emp["total_logs"] == 0
                        and sum_emp["services"] == [],
                        "Empty memory_fallback returns zeroed summary safely",
                    )

        asyncio.run(_run())


def test_auth_rbac_and_lstm_isolation() -> None:
    print("\n[3] Authentication, RBAC Matrix, Expired/Revoked JWTs & LSTM Isolation")
    base_dt = datetime(2026, 12, 20, 14, 0, 0, tzinfo=timezone.utc)
    with _isolated_app_environment(), _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _TEST_SECRET,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                admin_u = auth.create_user("mon_admin", "Mon Admin", "AdminStage3!2026", "ADMIN")
                auth.create_user("mon_analyst", "Mon Analyst", "AnalystStage3!2026", "ANALYST")
                auth.create_user("mon_viewer", "Mon Viewer", "ViewerStage3!2026", "VIEWER")
                ing_key_obj = auth.generate_api_key("stage3-shipper", created_by=admin_u["user_id"])
                log_ingestion.insert_log_record(
                    message="RBAC visibility log",
                    service="orders-service",
                    severity="ERROR",
                    status_code=500,
                    timestamp_utc=base_dt,
                )

                tokens: dict[str, str] = {}
                for role_name, uname, pw in (
                    ("ADMIN", "mon_admin", "AdminStage3!2026"),
                    ("ANALYST", "mon_analyst", "AnalystStage3!2026"),
                    ("VIEWER", "mon_viewer", "ViewerStage3!2026"),
                ):
                    st_l, body_l, _ = await _asgi_request(
                        "POST",
                        "/aiops/auth/login",
                        json_body={"username": uname, "password": pw},
                    )
                    _assert(st_l == 200, f"Login succeeds for {role_name}")
                    tokens[role_name] = body_l["access_token"]

                # All dashboard roles allowed on filtered /aiops/logs and /aiops/logs/summary
                for role_name in ("VIEWER", "ANALYST", "ADMIN"):
                    hdr = {"Authorization": f"Bearer {tokens[role_name]}"}
                    st_q, _, _ = await _asgi_request(
                        "GET",
                        "/aiops/logs",
                        params={"severities": "ERROR,CRITICAL", "status_class": "5xx"},
                        headers=hdr,
                    )
                    st_s, _, _ = await _asgi_request("GET", "/aiops/logs/summary", headers=hdr)
                    _assert(
                        st_q == 200 and st_s == 200,
                        f"{role_name} authorized on Stage 3.2.1 /aiops/logs and /aiops/logs/summary",
                    )

                # Unauthenticated, malformed JWT, expired JWT, INGESTOR API key, and revoked token rejected (401)
                past_ts = int((datetime.now(timezone.utc) - timedelta(minutes=10)).timestamp())
                expired_jwt = jwt.encode(
                    {
                        "sub": admin_u["user_id"],
                        "username": "mon_admin",
                        "role": "ADMIN",
                        "tv": 1,
                        "iss": auth.JWT_ISSUER,
                        "aud": auth.JWT_AUDIENCE,
                        "iat": past_ts - 60,
                        "exp": past_ts,
                    },
                    _TEST_SECRET,
                    algorithm=auth.JWT_ALGORITHM,
                )

                bad_auth_cases = [
                    ("unauthenticated", {}),
                    ("malformed_jwt", {"Authorization": "Bearer not.a.jwt"}),
                    ("expired_jwt", {"Authorization": f"Bearer {expired_jwt}"}),
                    ("ingestor_api_key", {"X-API-Key": ing_key_obj["api_key"]}),
                ]
                for label, hdrs in bad_auth_cases:
                    st_q, _, _ = await _asgi_request("GET", "/aiops/logs", headers=hdrs)
                    st_s, _, _ = await _asgi_request("GET", "/aiops/logs/summary", headers=hdrs)
                    _assert(
                        st_q == 401 and st_s == 401,
                        f"Direct /aiops/logs & /summary reject {label} with 401",
                    )

                # Logout revokes existing JWT immediately for /aiops/logs/summary too
                st_out, _, _ = await _asgi_request(
                    "POST",
                    "/aiops/auth/logout",
                    headers={"Authorization": f"Bearer {tokens['VIEWER']}"},
                )
                st_rev, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/logs/summary",
                    headers={"Authorization": f"Bearer {tokens['VIEWER']}"},
                )
                _assert(
                    st_out == 200 and st_rev == 401,
                    "Revoked JWT after logout returns 401 on /aiops/logs/summary",
                )

                # LSTM rolling window must stay empty across all monitoring calls
                with anomaly_detection._window_lock:
                    _assert(
                        len(anomaly_detection._window) == 0,
                        "/aiops/logs and /aiops/logs/summary calls excluded from LSTM rolling window",
                    )

        asyncio.run(_run())


def test_negative_validation_and_security_hardening() -> None:
    print("\n[4] Negative Inputs, NUL-Byte Hardening, Pagination Bounds & SQLi Resistance")
    with _isolated_app_environment() as (engine, _), _isolated_env_vars(
        {"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTO_ANALYZE_LOGS": "false"}
    ):
        log_ingestion.init_log_store()
        seeded = [log_ingestion.insert_log_record(**spec) for spec in _build_fixture_specs(datetime(2026, 12, 20, 16, 0, tzinfo=timezone.utc))]
        initial_count = len(seeded)

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                # NUL byte rejections (raw query string with %00)
                nul_targets = [
                    "/aiops/logs?q=abc%00def",
                    "/aiops/logs?severity=INFO%00",
                    "/aiops/logs?severities=INFO%00,ERROR",
                    "/aiops/logs?service=orders%00",
                    "/aiops/logs?endpoint=/orders%00",
                    "/aiops/logs?error_type=Err%00",
                    "/aiops/logs?source=src%00",
                    "/aiops/logs?method=GET%00",
                    "/aiops/logs?status_class=5xx%00",
                    "/aiops/logs?request_id=req%001",
                    "/aiops/logs?start_time=2026-12-20T00:00:00Z%00",
                    "/aiops/logs?sort_by=timestamp_utc%00",
                    "/aiops/logs/summary?service=orders%00",
                    "/aiops/logs/summary?severities=ERROR%00",
                ]
                for target in nul_targets:
                    path, qs = target.split("?", 1)
                    st_n, body_n, _ = await _asgi_request("GET", path, query_string=qs)
                    _assert(
                        st_n == 400 and "\x00" not in json.dumps(body_n),
                        f"NUL-byte query rejected cleanly (400): {target}",
                        f"got {st_n} {body_n}",
                    )

                # Invalid parameters -> 400 vs 422
                bad_400_cases = [
                    ("/aiops/logs", {"severities": "ERROR,NOT_A_LEVEL"}, "invalid token in severities"),
                    ("/aiops/logs", {"severities": "ERROR,"}, "trailing empty token in severities"),
                    ("/aiops/logs", {"status_class": "1xx"}, "unsupported status_class 1xx"),
                    ("/aiops/logs", {"status_class": "9xx"}, "unsupported status_class 9xx"),
                    ("/aiops/logs", {"method": "GET DROP TABLE"}, "malformed HTTP method"),
                    ("/aiops/logs", {"request_id": "bad id!"}, "malformed request_id"),
                    ("/aiops/logs", {"start_time": "invalid-iso"}, "malformed start_time"),
                    (
                        "/aiops/logs",
                        {
                            "start_time": "2026-12-20T18:00:00Z",
                            "end_time": "2026-12-20T17:00:00Z",
                        },
                        "inverted date range on /aiops/logs",
                    ),
                    ("/aiops/logs/summary", {"severity": "BOGUS"}, "invalid severity on summary"),
                    ("/aiops/logs/summary", {"severities": "ERROR,BOGUS"}, "invalid severities on summary"),
                    (
                        "/aiops/logs/summary",
                        {
                            "start_time": "2026-12-20T18:00:00Z",
                            "end_time": "2026-12-20T17:00:00Z",
                        },
                        "inverted date range on summary",
                    ),
                ]
                for path, params, label in bad_400_cases:
                    st_b, _, _ = await _asgi_request("GET", path, params=params)
                    _assert(st_b == 400, f"400 returned for {label}", f"got {st_b}")

                bad_422_cases = [
                    ("/aiops/logs", {"status_code": 99}, "status_code < 100"),
                    ("/aiops/logs", {"status_code": 600}, "status_code > 599"),
                    ("/aiops/logs", {"min_response_time_ms": -0.5}, "negative min_response_time_ms"),
                    ("/aiops/logs", {"limit": 0}, "limit=0"),
                    ("/aiops/logs", {"limit": 201}, "limit=201"),
                    ("/aiops/logs", {"offset": -1}, "offset=-1"),
                    ("/aiops/logs", {"offset": 10001}, "offset=10001"),
                    ("/aiops/logs/summary", {"service_limit": 0}, "service_limit=0"),
                    ("/aiops/logs/summary", {"service_limit": 51}, "service_limit=51"),
                ]
                for path, params, label in bad_422_cases:
                    st_b, _, _ = await _asgi_request("GET", path, params=params)
                    _assert(st_b == 422, f"422 returned for {label}", f"got {st_b}")

                # NaN/Inf direct service-level validation check
                nan_rejected = False
                try:
                    log_ingestion.query_logs(min_response_time_ms=float("nan"))
                except ValueError:
                    nan_rejected = True
                inf_rejected = False
                try:
                    log_ingestion.query_logs(min_response_time_ms=float("inf"))
                except ValueError:
                    inf_rejected = True
                _assert(
                    nan_rejected and inf_rejected,
                    "Direct query_logs rejects NaN and Inf min_response_time_ms",
                )

                # SQL injection resistance across all new text parameters
                sqli_payloads = [
                    "' OR '1'='1",
                    "'; DROP TABLE aiops_logs; --",
                    "\" UNION SELECT * FROM aiops_users --",
                ]
                for sqli in sqli_payloads:
                    for field in ("q", "service", "endpoint", "error_type", "source"):
                        probe = (
                            "\" UNION SELECT 1,2 --"
                            if field == "source" and len(sqli) > 32
                            else sqli
                        )
                        st_s, res_s, _ = await _asgi_request(
                            "GET", "/aiops/logs", params={field: probe}
                        )
                        _assert(
                            st_s == 200 and res_s["total_count"] == 0,
                            f"SQLi in {field} treated safely as literal bound param ({probe[:15]!r})",
                        )
                    st_sm, res_sm, _ = await _asgi_request(
                        "GET", "/aiops/logs/summary", params={"service": sqli}
                    )
                    _assert(
                        st_sm == 200 and res_sm["total_logs"] == 0,
                        f"SQLi in summary service treated safely ({sqli[:15]!r})",
                    )

                oversized_source_payload = "\" UNION SELECT * FROM aiops_users --"
                st_src_oversized, _, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"source": oversized_source_payload}
                )
                _assert(
                    st_src_oversized == 422,
                    "Oversized SQLi payload (>32 chars) in source rejected with 422",
                    f"got {st_src_oversized}",
                )

                with sessionmaker(bind=engine)() as sess:
                    count_after = len(sess.execute(select(AiopsLog)).scalars().all())
                _assert(
                    "aiops_logs" in set(inspect(engine).get_table_names())
                    and count_after == initial_count,
                    "aiops_logs table and rows remain intact after negative & SQLi probes",
                )

        asyncio.run(_run())


def test_large_dataset_scale_and_boundaries() -> None:
    print("\n[5] Synthetic Large Dataset (300 logs) Aggregation & Pagination Boundaries")
    base_dt = datetime(2026, 12, 20, 8, 0, 0, tzinfo=timezone.utc)
    services = [f"svc-{i:02d}" for i in range(30)]
    severities = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

    with _isolated_app_environment(), _isolated_env_vars(
        {"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTO_ANALYZE_LOGS": "false"}
    ):
        log_ingestion.init_log_store()
        entries = [
            {
                "timestamp_utc": (base_dt + timedelta(seconds=i)).isoformat(),
                "source": "load_sim",
                "service": services[i % len(services)],
                "severity": severities[i % len(severities)],
                "method": "GET" if i % 2 == 0 else "POST",
                "path": "/orders/" if i % 3 == 0 else "/products/",
                "status_code": 500 if (i % 5 == 3) else (404 if i % 5 == 2 else 200),
                "response_time_ms": float((i % 10) * 150),
                "request_id": f"req-bulk-{i // 3:03d}",
                "message": f"Bulk log entry index={i}",
            }
            for i in range(100)
        ]
        # Ingest 3 batches of 100 = 300 logs across 30 distinct services
        for batch_num in range(3):
            shifted = [
                {
                    **item,
                    "timestamp_utc": (
                        base_dt + timedelta(seconds=batch_num * 100 + idx)
                    ).isoformat(),
                    "message": f"Bulk batch={batch_num} idx={idx}",
                }
                for idx, item in enumerate(entries)
            ]
            res_ingest = log_ingestion.ingest_log_batch(shifted)
            if res_ingest["persisted"] != 100:
                _assert(False, f"Bulk batch {batch_num} persisted 100 logs", str(res_ingest))
                return

        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                st_sum, res_sum, _ = await _asgi_request(
                    "GET", "/aiops/logs/summary", params={"service_limit": 20}
                )
                _assert(
                    st_sum == 200
                    and res_sum["total_logs"] == 300
                    and res_sum["distinct_services"] == 30
                    and len(res_sum["services"]) == 20
                    and res_sum["http_5xx_count"] == 60
                    and res_sum["http_4xx_count"] == 60,
                    "300-log summary aggregates accurately and caps services at service_limit=20",
                )

                st_max, res_max, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"limit": 200, "offset": 0}
                )
                st_tail, res_tail, _ = await _asgi_request(
                    "GET", "/aiops/logs", params={"limit": 200, "offset": 200}
                )
                _assert(
                    st_max == 200
                    and res_max["log_count"] == 200
                    and res_max["has_more"] is True
                    and st_tail == 200
                    and res_tail["log_count"] == 100
                    and res_tail["has_more"] is False,
                    "Max page size (200) + offset pagination traverses 300 logs without duplicates or gaps",
                )

        asyncio.run(_run())


def run_all_tests() -> int:
    print("=" * 72)
    print("  STAGE 3.2.2 - LOG MONITORING & SUMMARY ISOLATED VERIFICATION TESTS")
    print("=" * 72)

    test_filtering_and_summary_sql()
    test_sql_and_fallback_parity()
    test_auth_rbac_and_lstm_isolation()
    test_negative_validation_and_security_hardening()
    test_large_dataset_scale_and_boundaries()

    print("\n" + "=" * 72)
    total = _passed + _failed
    if _failed == 0:
        print(f"  ALL {total} TESTS PASSED ({_passed} passed, 0 failed)")
    else:
        print(f"  {_failed}/{total} TESTS FAILED: {_failed_names}")
    print("=" * 72)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
