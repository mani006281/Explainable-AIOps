"""
ecommerce-demo/scripts/test_stage_3_3_3c_incident_analytics.py
==================================================================
Stage 3.3.3C.2 isolated WAL SQLite & ASGI verification suite for
incident analytics (`app.incident_store.get_incident_analytics` and
`GET /aiops/incidents/analytics`).

Safety guarantees:
* Uses ONLY isolated temporary file-backed SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Installs a fail-closed SQLAlchemy `do_connect` guard on `app.database.engine`
  blocking any connection attempt to the real PostgreSQL database.
* Uses exclusively synthetic test credentials and dummy DSN strings.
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

from sqlalchemy import create_engine, event, text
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
    AiopsIncidentEvent,
    AiopsIncidentLogLink,
    AiopsIncidentRequest,
    AiopsLog,
)
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []

_SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE = "fake-isolated-test-only-stage333c-jwt-value-01"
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
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_3_3c_")
        db_file = Path(tmpdir.name) / "stage3_3_3c_isolated.db"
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
        "root_path": "",
        "query_string": qs_bytes,
        "headers": raw_headers,
        "client": ("127.0.0.1", 50003),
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
    admin_u = auth.create_user("s333c_admin", "Stage333c Admin", "FakeTestAdm!nStage333c#01", "ADMIN")
    auth.create_user("s333c_analyst", "Stage333c Analyst", "FakeTestAna!ystStage333c#01", "ANALYST")
    auth.create_user("s333c_viewer", "Stage333c Viewer", "FakeTestV!ewerStage333c#01", "VIEWER")
    key_obj = auth.generate_api_key("s333c-shipper", created_by=admin_u["user_id"])

    tokens: dict[str, str] = {}
    for role_name, uname, pw in (
        ("ADMIN", "s333c_admin", "FakeTestAdm!nStage333c#01"),
        ("ANALYST", "s333c_analyst", "FakeTestAna!ystStage333c#01"),
        ("VIEWER", "s333c_viewer", "FakeTestV!ewerStage333c#01"),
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
    updated_at: Optional[datetime] = None,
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
    extra_events: Optional[list[dict[str, Any]]] = None,
) -> None:
    effective_updated = updated_at or timestamp_utc
    inc = AiopsIncident(
        incident_id=incident_id,
        timestamp_utc=timestamp_utc,
        updated_at=effective_updated,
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
    session.add(inc)
    session.flush()

    session.add(
        AiopsIncidentEvent(
            event_id=f"EVT-{incident_id[-8:]}-00",
            incident_id=incident_id,
            event_type="incident_created",
            previous_status=None,
            new_status="Open",
            event_timestamp=timestamp_utc,
            description=f"Seeded incident {incident_id} on {path}",
        )
    )
    for idx, evt in enumerate(extra_events or [], start=1):
        session.add(
            AiopsIncidentEvent(
                event_id=f"EVT-{incident_id[-8:]}-{idx:02d}",
                incident_id=incident_id,
                event_type=evt["event_type"],
                previous_status=evt.get("previous_status"),
                new_status=evt["new_status"],
                event_timestamp=evt["event_timestamp"],
                description=evt.get("description"),
                actor_id=evt.get("actor_id"),
                actor_role=evt.get("actor_role"),
            )
        )
    if request_id is not None:
        session.add(
            AiopsIncidentRequest(
                incident_id=incident_id,
                request_id=request_id,
                created_at=timestamp_utc,
            )
        )


# ---------------------------------------------------------------------------
# A & J. Empty Data, Response Shape, Route Order & Access Control
# ---------------------------------------------------------------------------

def test_group_a_and_j_empty_structure_route_order_and_rbac() -> None:
    print("\n[Groups A & J] Empty Response, Route Ordering & RBAC")

    route_paths = [getattr(r, "path", None) for r in app_main.app.routes]
    analytics_idx = route_paths.index("/aiops/incidents/analytics")
    detail_idx = route_paths.index("/aiops/incidents/{incident_id}")
    _assert(
        analytics_idx < detail_idx,
        "GET /aiops/incidents/analytics is registered before /aiops/incidents/{incident_id}",
        f"analytics_idx={analytics_idx}, detail_idx={detail_idx}",
    )

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        async def _run_auth_enabled():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, ingest_key = await _login_role_tokens()

                st_unauth, _, _ = await _asgi_request("GET", "/aiops/incidents/analytics")
                st_ing, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    headers={"X-API-Key": ingest_key},
                )
                _assert(
                    st_unauth == 401 and st_ing == 401,
                    "Analytics endpoint rejects unauthenticated requests and INGESTOR API key (401)",
                )

                for role_name in ("VIEWER", "ANALYST", "ADMIN"):
                    st_role, body_role, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/analytics",
                        headers={"Authorization": f"Bearer {tokens[role_name]}"},
                    )
                    _assert(
                        st_role == 200 and isinstance(body_role, dict) and "overview" in body_role,
                        f"Analytics endpoint permits {role_name} role (200)",
                    )

                st_empty, empty_body, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    headers={"Authorization": f"Bearer {tokens['VIEWER']}"},
                )
                required_top = {
                    "service",
                    "storage_mode",
                    "partial_coverage",
                    "fallback_capacity",
                    "granularity",
                    "endpoint_limit",
                    "filters",
                    "overview",
                    "trends",
                    "endpoints",
                    "resolution",
                    "aging",
                }
                ov = empty_body.get("overview") or {}
                res = empty_body.get("resolution") or {}
                ag = empty_body.get("aging") or {}
                _assert(
                    st_empty == 200
                    and required_top.issubset(empty_body.keys())
                    and empty_body.get("service") == "ecommerce-aiops"
                    and empty_body.get("partial_coverage") is False
                    and empty_body.get("fallback_capacity") is None
                    and empty_body.get("granularity") in ("hour", "day")
                    and empty_body.get("endpoint_limit") == 10,
                    "Empty analytics response exposes expected top-level structure and metadata",
                    f"got={empty_body}",
                )
                _assert(
                    ov.get("total_incidents") == 0
                    and ov.get("open_incidents") == 0
                    and ov.get("acknowledged_incidents") == 0
                    and ov.get("resolved_incidents") == 0
                    and ov.get("critical_high_incidents") == 0
                    and ov.get("triaged_incidents") == 0
                    and ov.get("status_counts") == {"Open": 0, "Acknowledged": 0, "Resolved": 0}
                    and ov.get("severity_counts") == {"Low": 0, "Medium": 0, "High": 0, "Critical": 0},
                    "Empty overview returns zero counts and seeded status/severity dictionaries",
                )
                _assert(
                    empty_body.get("trends") == []
                    and empty_body.get("endpoints") == []
                    and res.get("available") is True
                    and res.get("resolved_total") == 0
                    and res.get("measured_resolved_count") == 0
                    and res.get("unmeasured_resolved_count") == 0
                    and res.get("avg_resolution_seconds") is None
                    and res.get("median_resolution_seconds") is None
                    and ag.get("unresolved_total") == 0
                    and ag.get("oldest_open_age_seconds") is None
                    and ag.get("under_1h") == 0
                    and ag.get("h1_to_24h") == 0
                    and ag.get("d1_to_7d") == 0
                    and ag.get("over_7d") == 0,
                    "Empty trends, endpoints, resolution, and aging return zero/empty/null defaults",
                )

        asyncio.run(_run_auth_enabled())

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "false",
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        async def _run_auth_disabled():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                st_open, open_body, _ = await _asgi_request("GET", "/aiops/incidents/analytics")
                _assert(
                    st_open == 200 and (open_body.get("overview") or {}).get("total_incidents") == 0,
                    "Analytics endpoint allows unauthenticated access when AIOPS_AUTH_ENABLED=false in dev",
                )

        asyncio.run(_run_auth_disabled())


# ---------------------------------------------------------------------------
# B & C. Overview Aggregation & Filtering
# ---------------------------------------------------------------------------

def test_group_b_and_c_overview_and_filtering() -> None:
    print("\n[Groups B & C] Overview Aggregation & Filtering")
    base_dt = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)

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
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                with SessionLocal() as sess:
                    # 1: Critical, Open, triaged via rca_summary, multiple events (no double counting!)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AN-001",
                        timestamp_utc=base_dt,
                        severity="Critical",
                        status="Open",
                        path="/orders/",
                        rca_summary="100% DB_pool timeout",
                        request_id="req-an-001",
                        extra_events=[
                            {
                                "event_type": "triage_updated",
                                "previous_status": "Open",
                                "new_status": "Open",
                                "event_timestamp": base_dt + timedelta(seconds=15),
                                "description": "Added RCA note",
                            },
                            {
                                "event_type": "triage_updated",
                                "previous_status": "Open",
                                "new_status": "Open",
                                "event_timestamp": base_dt + timedelta(seconds=45),
                                "description": "Updated RCA note",
                            },
                        ],
                    )
                    # 2: High, Acknowledged, triaged via response_action
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AN-002",
                        timestamp_utc=base_dt + timedelta(minutes=30),
                        severity="High",
                        status="Acknowledged",
                        path="/orders/checkout",
                        response_action="Rate limiter enabled",
                        request_id="req-an-002",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Acknowledged",
                                "event_timestamp": base_dt + timedelta(minutes=32),
                            }
                        ],
                    )
                    # 3: Medium, Resolved, untriaged (whitespace-only rca_summary)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AN-003",
                        timestamp_utc=base_dt + timedelta(hours=1),
                        severity="Medium",
                        status="Resolved",
                        path="/orders/",
                        rca_summary="   ",
                        request_id="req-an-003",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(hours=1, minutes=2),
                            }
                        ],
                    )
                    # 4: Low, Open, untriaged
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AN-004",
                        timestamp_utc=base_dt + timedelta(hours=2),
                        severity="Low",
                        status="Open",
                        path="/payments/",
                        request_id="req-an-004",
                    )
                    # 5: High, Resolved, triaged via both
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AN-005",
                        timestamp_utc=base_dt + timedelta(hours=3),
                        severity="High",
                        status="Resolved",
                        path="/products/",
                        rca_summary="Cache miss burst",
                        response_action="Warmed cache",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(hours=3, minutes=5),
                            }
                        ],
                    )
                    sess.commit()

                st_all, body_all, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                st_sum, body_sum, _ = await _asgi_request(
                    "GET", "/aiops/incidents/summary", headers=hdr
                )
                ov = body_all.get("overview") or {}
                _assert(
                    st_all == 200
                    and st_sum == 200
                    and ov.get("total_incidents") == 5
                    and ov.get("open_incidents") == 2
                    and ov.get("acknowledged_incidents") == 1
                    and ov.get("resolved_incidents") == 2
                    and ov.get("critical_high_incidents") == 3
                    and ov.get("triaged_incidents") == 3
                    and ov.get("status_counts") == body_sum.get("status_counts")
                    and ov.get("severity_counts") == body_sum.get("severity_counts")
                    and ov.get("triaged_incidents") == body_sum.get("triaged_count"),
                    "Overview aggregates exact unique incident counts matching /incidents/summary without event double-counting",
                    f"ov={ov} sum={body_sum}",
                )

                # Status filter
                st_st, body_st, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", params={"status": "Open"}, headers=hdr
                )
                _assert(
                    st_st == 200
                    and (body_st.get("overview") or {}).get("total_incidents") == 2
                    and (body_st.get("resolution") or {}).get("resolved_total") == 0
                    and (body_st.get("resolution") or {}).get("avg_resolution_seconds") is None,
                    "Status filter isolates Open incidents and clears resolved stats",
                )

                # Severity filter
                st_sev, body_sev, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", params={"severity": "High"}, headers=hdr
                )
                _assert(
                    st_sev == 200
                    and (body_sev.get("overview") or {}).get("total_incidents") == 2
                    and (body_sev.get("overview") or {}).get("critical_high_incidents") == 2,
                    "Severity filter isolates High severity incidents",
                )

                # Exact path filter (/orders/ must NOT match /orders/checkout)
                st_path, body_path, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", params={"path": "/orders/"}, headers=hdr
                )
                _assert(
                    st_path == 200
                    and (body_path.get("filters") or {}).get("path") == "/orders/"
                    and (body_path.get("overview") or {}).get("total_incidents") == 2
                    and [e["path"] for e in body_path.get("endpoints", [])] == ["/orders/"],
                    "Exact path filter matches '/orders/' without matching '/orders/checkout'",
                    f"got={body_path}",
                )

                # Keyword search q (request_id + escaped LIKE wildcards)
                st_qreq, body_qreq, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", params={"q": "req-an-002"}, headers=hdr
                )
                st_qesc, body_qesc, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", params={"q": "100% DB_"}, headers=hdr
                )
                _assert(
                    st_qreq == 200
                    and (body_qreq.get("overview") or {}).get("total_incidents") == 1
                    and st_qesc == 200
                    and (body_qesc.get("overview") or {}).get("total_incidents") == 1,
                    "Keyword filter q matches associated request_id and escapes LIKE %/_ wildcards",
                )

                # Inclusive UTC + timezone-offset start_time & end_time boundaries + combined filter
                # INC-AN-002 == 10:30:00Z == 16:00:00+05:30; INC-AN-003 == 11:00:00Z
                st_rng, body_rng, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={
                        "start_time": "2026-12-20T16:00:00+05:30",
                        "end_time": (base_dt + timedelta(hours=1)).isoformat(),
                    },
                    headers=hdr,
                )
                _assert(
                    st_rng == 200
                    and (body_rng.get("overview") or {}).get("total_incidents") == 2,
                    "Time range filter honors timezone offsets and inclusive start_time/end_time boundaries",
                    f"got={body_rng.get('overview')}",
                )

                st_combo, body_combo, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={
                        "status": "Open",
                        "severity": "Critical",
                        "path": "/orders/",
                        "start_time": base_dt.isoformat(),
                        "end_time": (base_dt + timedelta(hours=2)).isoformat(),
                        "q": "DB_pool",
                    },
                    headers=hdr,
                )
                _assert(
                    st_combo == 200
                    and (body_combo.get("overview") or {}).get("total_incidents") == 1,
                    "Combined status + severity + path + time range + q filters compose accurately",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# D. Trend Analytics
# ---------------------------------------------------------------------------

def test_group_d_trend_analytics() -> None:
    print("\n[Group D] Trend Analytics (Hourly, Daily, Auto & Bounded Buckets)")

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
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                with SessionLocal() as sess:
                    # Hour 09:00 on Dec 15 (2 incidents) + Hour 10:00 on Dec 15 (1 incident)
                    # Plus Dec 16, 17, 19, 21 (spanning >72h total)
                    specs = [
                        ("INC-TR-01", datetime(2026, 12, 15, 9, 15, 0, tzinfo=timezone.utc), "Critical", "Open"),
                        ("INC-TR-02", datetime(2026, 12, 15, 9, 45, 0, tzinfo=timezone.utc), "High", "Resolved"),
                        ("INC-TR-03", datetime(2026, 12, 15, 10, 5, 0, tzinfo=timezone.utc), "Low", "Acknowledged"),
                        ("INC-TR-04", datetime(2026, 12, 16, 14, 0, 0, tzinfo=timezone.utc), "Medium", "Open"),
                        ("INC-TR-05", datetime(2026, 12, 17, 8, 30, 0, tzinfo=timezone.utc), "High", "Open"),
                        ("INC-TR-06", datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc), "Critical", "Resolved"),
                        ("INC-TR-07", datetime(2026, 12, 21, 16, 20, 0, tzinfo=timezone.utc), "Medium", "Open"),
                    ]
                    for iid, ts, sev, st_val in specs:
                        _seed_sql_incident(
                            sess,
                            incident_id=iid,
                            timestamp_utc=ts,
                            severity=sev,
                            status=st_val,
                            path="/orders/",
                        )
                    sess.commit()

                # Explicit hourly on Dec 15
                st_hr, body_hr, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={
                        "start_time": "2026-12-15T00:00:00Z",
                        "end_time": "2026-12-15T23:59:59Z",
                        "granularity": "hour",
                    },
                    headers=hdr,
                )
                tr_hr = body_hr.get("trends") or []
                _assert(
                    st_hr == 200
                    and body_hr.get("granularity") == "hour"
                    and len(tr_hr) == 2
                    and tr_hr[0]["bucket_utc"] == "2026-12-15T09:00:00+00:00"
                    and tr_hr[0]["total"] == 2
                    and tr_hr[0]["severity_counts"]["Critical"] == 1
                    and tr_hr[0]["severity_counts"]["High"] == 1
                    and tr_hr[0]["status_counts"]["Open"] == 1
                    and tr_hr[0]["status_counts"]["Resolved"] == 1
                    and tr_hr[1]["bucket_utc"] == "2026-12-15T10:00:00+00:00"
                    and tr_hr[1]["total"] == 1,
                    "Hourly bucketing groups UTC hours and severity/status breakdowns cleanly",
                    f"got={tr_hr}",
                )

                # Auto granularity <= 72h picks hour; > 72h picks day
                st_auto_hr, body_auto_hr, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={
                        "start_time": "2026-12-15T00:00:00Z",
                        "end_time": "2026-12-17T23:59:59Z",
                        "granularity": "auto",
                    },
                    headers=hdr,
                )
                st_auto_day, body_auto_day, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={"granularity": "auto"},
                    headers=hdr,
                )
                tr_day = body_auto_day.get("trends") or []
                _assert(
                    st_auto_hr == 200
                    and body_auto_hr.get("granularity") == "hour"
                    and st_auto_day == 200
                    and body_auto_day.get("granularity") == "day"
                    and len(tr_day) == 5
                    and [b["bucket_utc"] for b in tr_day] == [
                        "2026-12-15T00:00:00+00:00",
                        "2026-12-16T00:00:00+00:00",
                        "2026-12-17T00:00:00+00:00",
                        "2026-12-19T00:00:00+00:00",
                        "2026-12-21T00:00:00+00:00",
                    ]
                    and tr_day[0]["total"] == 3,
                    "Auto granularity chooses hour <=72h and day >72h with sorted UTC daily buckets",
                    f"auto_hr={body_auto_hr.get('granularity')} tr_day={tr_day}",
                )

                # Empty window within populated DB
                st_emp_win, body_emp_win, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={
                        "start_time": "2026-01-01T00:00:00Z",
                        "end_time": "2026-01-02T00:00:00Z",
                    },
                    headers=hdr,
                )
                _assert(
                    st_emp_win == 200
                    and (body_emp_win.get("overview") or {}).get("total_incidents") == 0
                    and body_emp_win.get("trends") == [],
                    "Empty historical time window returns zero overview and empty trends list",
                )

                # Bounded trend buckets & partial_coverage metadata (MAX_TREND_BUCKETS=3 over 5 days -> bounded recent 3 days)
                with patch.object(incident_store, "MAX_TREND_BUCKETS", 3):
                    st_bnd, body_bnd, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/analytics",
                        params={"granularity": "day"},
                        headers=hdr,
                    )
                bnd_buckets = [b["bucket_utc"] for b in body_bnd.get("trends", [])]
                _assert(
                    st_bnd == 200
                    and body_bnd.get("partial_coverage") is True
                    and len(bnd_buckets) <= 3
                    and bnd_buckets == sorted(bnd_buckets)
                    and "2026-12-21T00:00:00+00:00" in bnd_buckets
                    and "2026-12-15T00:00:00+00:00" not in bnd_buckets
                    and (body_bnd.get("overview") or {}).get("total_incidents") == 7,
                    "Bounded trend window caps bucket count, keeps newest chronological buckets, and sets partial_coverage=True",
                    f"got={body_bnd.get('partial_coverage')} buckets={bnd_buckets}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# E. Endpoint Analytics
# ---------------------------------------------------------------------------

def test_group_e_endpoint_analytics() -> None:
    print("\n[Group E] Endpoint Analytics (Grouping, Tie-Breaking & Limits)")
    base_dt = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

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
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                with SessionLocal() as sess:
                    # /orders/: 3 total (2 Open, 1 Resolved; Critical=1, High=1, Low=1)
                    # /auth/: 2 total (2 Open; Medium=2)
                    # /alpha/: 2 total (1 Open, 1 Acknowledged; High=2)
                    # /zeta/: 2 total (1 Open, 1 Resolved; Low=2)
                    # (/auth/ beats /alpha/ & /zeta/ on open_count; /alpha/ beats /zeta/ alphabetically)
                    rows = [
                        ("INC-EP-01", "/orders/", "Critical", "Open"),
                        ("INC-EP-02", "/orders/", "High", "Open"),
                        ("INC-EP-03", "/orders/", "Low", "Resolved"),
                        ("INC-EP-04", "/auth/", "Medium", "Open"),
                        ("INC-EP-05", "/auth/", "Medium", "Open"),
                        ("INC-EP-06", "/alpha/", "High", "Open"),
                        ("INC-EP-07", "/alpha/", "High", "Acknowledged"),
                        ("INC-EP-08", "/zeta/", "Low", "Open"),
                        ("INC-EP-09", "/zeta/", "Low", "Resolved"),
                    ]
                    for idx, (iid, pth, sev, st_val) in enumerate(rows):
                        _seed_sql_incident(
                            sess,
                            incident_id=iid,
                            timestamp_utc=base_dt + timedelta(seconds=idx),
                            severity=sev,
                            status=st_val,
                            path=pth,
                        )

                    # Add log + correlation link + anomaly operation to ensure service fields do NOT duplicate or override path grouping
                    sess.add(
                        AiopsLog(
                            log_id="LOG-EP-001",
                            timestamp_utc=base_dt,
                            ingested_at=base_dt,
                            source="cloud_api",
                            service="orders-service",
                            severity="ERROR",
                            path="/orders/",
                            message="Order error log",
                        )
                    )
                    sess.flush()
                    sess.add(
                        AiopsIncidentLogLink(
                            incident_id="INC-EP-01",
                            log_id="LOG-EP-001",
                            correlation_type="endpoint_time_window",
                            correlation_score=0.85,
                            created_at=base_dt,
                        )
                    )
                    sess.add(
                        AiopsAnomalyOperation(
                            operation_key="op-ep-01",
                            anchor_log_id="LOG-EP-001",
                            service="orders-service",
                            dedup_key="orders-service:/orders/",
                            window_hash="hash-ep-01",
                            incident_id="INC-EP-01",
                            created_at=base_dt,
                        )
                    )
                    sess.commit()

                st_all, body_all, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                eps = body_all.get("endpoints") or []
                _assert(
                    st_all == 200
                    and [e["path"] for e in eps] == ["/orders/", "/auth/", "/alpha/", "/zeta/"]
                    and eps[0] == {
                        "path": "/orders/",
                        "total": 3,
                        "open_count": 2,
                        "severity_counts": {"Low": 1, "Medium": 0, "High": 1, "Critical": 1},
                    }
                    and eps[1]["open_count"] == 2
                    and eps[2]["open_count"] == 1,
                    "Endpoints group strictly by AiopsIncident.path with deterministic total/open_count/path ordering",
                    f"got={eps}",
                )

                # endpoint_limit boundary tests
                st_lim2, body_lim2, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={"endpoint_limit": 2},
                    headers=hdr,
                )
                st_lim50, body_lim50, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={"endpoint_limit": 50},
                    headers=hdr,
                )
                _assert(
                    st_lim2 == 200
                    and body_lim2.get("endpoint_limit") == 2
                    and [e["path"] for e in body_lim2.get("endpoints", [])] == ["/orders/", "/auth/"]
                    and st_lim50 == 200
                    and body_lim50.get("endpoint_limit") == 50
                    and len(body_lim50.get("endpoints", [])) == 4,
                    "endpoint_limit honors bounds 1..50 and returns deterministic top-N endpoints",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# F. Resolution Analytics (Lifecycle-Verified TTR)
# ---------------------------------------------------------------------------

def test_group_f_resolution_analytics() -> None:
    print("\n[Group F] Resolution Analytics (Lifecycle Events Only & Sampling Limit)")
    base_dt = datetime(2026, 12, 20, 15, 0, 0, tzinfo=timezone.utc)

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
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                with SessionLocal() as sess:
                    # 1: Valid TTR = 120s (earliest status_changed->Resolved at +120s),
                    #    despite duplicate Resolved at +900s AND post-resolution triage_updated bumping updated_at to +3600s!
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TTR-001",
                        timestamp_utc=base_dt,
                        updated_at=base_dt + timedelta(hours=1),
                        severity="High",
                        status="Resolved",
                        path="/orders/",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Acknowledged",
                                "event_timestamp": base_dt + timedelta(seconds=30),
                            },
                            {
                                "event_type": "status_changed",
                                "previous_status": "Acknowledged",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(seconds=120),
                            },
                            {
                                "event_type": "status_changed",
                                "previous_status": "Resolved",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(seconds=900),
                            },
                            {
                                "event_type": "triage_updated",
                                "previous_status": "Resolved",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(hours=1),
                                "description": "Post-resolution RCA refinement",
                            },
                        ],
                    )
                    # 2: Valid TTR = 60s (timestamp_utc newer than 001)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TTR-002",
                        timestamp_utc=base_dt + timedelta(minutes=10),
                        updated_at=base_dt + timedelta(minutes=11),
                        severity="Medium",
                        status="Resolved",
                        path="/orders/",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(minutes=11),
                            }
                        ],
                    )
                    # 3: Valid TTR = 300s (newest timestamp_utc)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TTR-003",
                        timestamp_utc=base_dt + timedelta(minutes=20),
                        updated_at=base_dt + timedelta(minutes=25),
                        severity="Critical",
                        status="Resolved",
                        path="/payments/",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt + timedelta(minutes=25),
                            }
                        ],
                    )
                    # 4: Resolved status WITHOUT any status_changed->Resolved event (must stay unmeasured!)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TTR-UNM",
                        timestamp_utc=base_dt + timedelta(minutes=30),
                        updated_at=base_dt + timedelta(minutes=50),
                        severity="Low",
                        status="Resolved",
                        path="/products/",
                    )
                    # 5: Resolved with negative duration (-10s, placed oldest so newest sampling picks valid rows) -> excluded from measured durations
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TTR-NEG",
                        timestamp_utc=base_dt - timedelta(minutes=10),
                        updated_at=base_dt - timedelta(minutes=10),
                        severity="Low",
                        status="Resolved",
                        path="/products/",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": base_dt - timedelta(minutes=10) - timedelta(seconds=10),
                            }
                        ],
                    )
                    # 6: Open incident whose updated_at changed via triage (excluded from resolved)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-TTR-OPEN",
                        timestamp_utc=base_dt + timedelta(minutes=50),
                        updated_at=base_dt + timedelta(hours=2),
                        severity="High",
                        status="Open",
                        path="/orders/",
                    )
                    sess.commit()

                # Durations: [60.0, 120.0, 300.0] -> avg = 160.0, median = 120.0
                st_res, body_res, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                res_obj = body_res.get("resolution") or {}
                _assert(
                    st_res == 200
                    and body_res.get("partial_coverage") is False
                    and res_obj.get("available") is True
                    and res_obj.get("resolved_total") == 5
                    and res_obj.get("measured_resolved_count") == 3
                    and res_obj.get("unmeasured_resolved_count") == 2
                    and res_obj.get("avg_resolution_seconds") == 160.0
                    and res_obj.get("median_resolution_seconds") == 120.0,
                    "TTR uses earliest status_changed->Resolved event only, ignores updated_at/duplicates/negative/missing",
                    f"got={res_obj}",
                )

                # Missing-only filter (only INC-TTR-UNM & INC-TTR-NEG match /products/)
                st_unm, body_unm, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={"path": "/products/"},
                    headers=hdr,
                )
                unm_res = body_unm.get("resolution") or {}
                _assert(
                    st_unm == 200
                    and unm_res.get("resolved_total") == 2
                    and unm_res.get("measured_resolved_count") == 0
                    and unm_res.get("unmeasured_resolved_count") == 2
                    and unm_res.get("avg_resolution_seconds") is None
                    and unm_res.get("median_resolution_seconds") is None,
                    "Resolved rows lacking valid positive transition duration return null avg/median instead of 0",
                    f"got={unm_res}",
                )

                # Explicit TTR sampling limit check: newest 2 measured (INC-TTR-003=300s, INC-TTR-002=60s -> avg=180.0, median=180.0)
                with patch.object(incident_store, "MAX_TTR_MEASUREMENT_SAMPLES", 2):
                    st_samp, body_samp, _ = await _asgi_request(
                        "GET", "/aiops/incidents/analytics", headers=hdr
                    )
                samp_res = body_samp.get("resolution") or {}
                _assert(
                    st_samp == 200
                    and body_samp.get("partial_coverage") is True
                    and samp_res.get("resolved_total") == 5
                    and samp_res.get("measured_resolved_count") == 2
                    and samp_res.get("unmeasured_resolved_count") == 3
                    and samp_res.get("avg_resolution_seconds") == 180.0
                    and samp_res.get("median_resolution_seconds") == 180.0,
                    "TTR sampling limit caps sample size, flags partial_coverage=True, and computes sampled avg/median",
                    f"got={body_samp.get('partial_coverage')} res={samp_res}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# G. Incident Aging
# ---------------------------------------------------------------------------

def test_group_g_incident_aging() -> None:
    print("\n[Group G] Open & Acknowledged Incident Aging")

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
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                anchor_now = datetime.now(timezone.utc)
                with SessionLocal() as sess:
                    # 1: < 1h (Open, 15m old)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AGE-U1H",
                        timestamp_utc=anchor_now - timedelta(minutes=15),
                        severity="Medium",
                        status="Open",
                        path="/orders/",
                    )
                    # 2: 1h to 24h (Acknowledged, 6h old)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AGE-6H",
                        timestamp_utc=anchor_now - timedelta(hours=6),
                        severity="High",
                        status="Acknowledged",
                        path="/orders/",
                    )
                    # 3: 1d to 7d (Open, 3d old)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AGE-3D",
                        timestamp_utc=anchor_now - timedelta(days=3),
                        severity="Low",
                        status="Open",
                        path="/payments/",
                    )
                    # 4: > 7d (Acknowledged, 14d old -> oldest unresolved!)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AGE-14D",
                        timestamp_utc=anchor_now - timedelta(days=14),
                        severity="Critical",
                        status="Acknowledged",
                        path="/auth/",
                    )
                    # 5: 30d old Resolved (MUST be excluded from unresolved aging & oldest_open_age_seconds)
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-AGE-RES",
                        timestamp_utc=anchor_now - timedelta(days=30),
                        severity="Critical",
                        status="Resolved",
                        path="/auth/",
                    )
                    sess.commit()

                st_ag, body_ag, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                ag = body_ag.get("aging") or {}
                oldest = ag.get("oldest_open_age_seconds")
                expected_14d = 14 * 86400
                _assert(
                    st_ag == 200
                    and ag.get("unresolved_total") == 4
                    and ag.get("under_1h") == 1
                    and ag.get("h1_to_24h") == 1
                    and ag.get("d1_to_7d") == 1
                    and ag.get("over_7d") == 1
                    and isinstance(oldest, (int, float))
                    and (expected_14d - 5) <= oldest <= (expected_14d + 120),
                    "Aging includes Open/Acknowledged, excludes Resolved, and computes exact buckets and oldest age",
                    f"got={ag}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# H. Memory Fallback Behavior
# ---------------------------------------------------------------------------

def test_group_h_memory_fallback() -> None:
    print("\n[Group H] Memory Fallback Analytics Parity & Unavailability")

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, _ = await _login_role_tokens()
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                anchor_now = datetime.now(timezone.utc)
                fb_specs = [
                    (
                        "INC-FB-01",
                        anchor_now - timedelta(minutes=20),
                        "/orders/",
                        "Critical",
                        "Open",
                        "DB pool saturated",
                        None,
                    ),
                    (
                        "INC-FB-02",
                        anchor_now - timedelta(hours=4),
                        "/payments/",
                        "High",
                        "Acknowledged",
                        None,
                        "Failover triggered",
                    ),
                    (
                        "INC-FB-03",
                        anchor_now - timedelta(days=2),
                        "/orders/",
                        "Low",
                        "Resolved",
                        None,
                        None,
                    ),
                ]
                with incident_store._fallback_lock:
                    incident_store._fallback_history.clear()
                    for iid, ts, pth, sev, st_val, rca, act in fb_specs:
                        rec = incident_store.create_incident_record(
                            path=pth,
                            status_code=500,
                            response_time_ms=1100.0,
                            reconstruction_error=0.14,
                            threshold=0.025899,
                            severity=sev,
                            request_id=f"req-{iid.lower()}",
                        )
                        rec["incident_id"] = iid
                        rec["timestamp_utc"] = ts.isoformat()
                        rec["updated_at"] = ts.isoformat()
                        rec["status"] = st_val
                        rec["rca_summary"] = rca
                        rec["response_action"] = act
                        incident_store._fallback_history.append(rec)

                with patch(
                    "app.incident_store._SessionLocal",
                    side_effect=OperationalError(
                        "SELECT",
                        {},
                        Exception("postgresql://FAKE_TEST_USER:FAKE_TEST_PASSWORD@fake-db.invalid:5432/test_db down"),
                    ),
                ):
                    st_fb, body_fb, _ = await _asgi_request(
                        "GET", "/aiops/incidents/analytics", headers=hdr
                    )
                    st_fb_f, body_fb_f, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/analytics",
                        params={"path": "/orders/", "severity": "Critical"},
                        headers=hdr,
                    )

                dumped_fb = json.dumps(body_fb)
                ov_fb = body_fb.get("overview") or {}
                res_fb = body_fb.get("resolution") or {}
                ag_fb = body_fb.get("aging") or {}
                eps_fb = body_fb.get("endpoints") or []

                _assert(
                    st_fb == 200
                    and body_fb.get("storage_mode") == "memory_fallback"
                    and body_fb.get("partial_coverage") is True
                    and body_fb.get("fallback_capacity") == incident_store.MAX_INCIDENTS
                    and "FAKE_TEST_PASSWORD" not in dumped_fb
                    and "FAKE_TEST_USER" not in dumped_fb
                    and "fake-db.invalid" not in dumped_fb
                    and "postgresql://" not in dumped_fb,
                    "Memory fallback reports partial_coverage, fallback_capacity=100, and hides synthetic DSNs",
                    f"got={body_fb}",
                )
                _assert(
                    ov_fb.get("total_incidents") == 3
                    and ov_fb.get("critical_high_incidents") == 2
                    and ov_fb.get("triaged_incidents") == 2
                    and eps_fb[0]["path"] == "/orders/"
                    and eps_fb[0]["total"] == 2
                    and res_fb.get("available") is False
                    and res_fb.get("resolved_total") == 1
                    and res_fb.get("measured_resolved_count") == 0
                    and res_fb.get("avg_resolution_seconds") is None
                    and res_fb.get("median_resolution_seconds") is None
                    and ag_fb.get("unresolved_total") == 2
                    and ag_fb.get("under_1h") == 1
                    and ag_fb.get("h1_to_24h") == 1,
                    "Memory fallback computes overview/endpoints/aging parity and marks TTR unavailable (null)",
                    f"ov={ov_fb} res={res_fb} ag={ag_fb}",
                )
                _assert(
                    st_fb_f == 200
                    and (body_fb_f.get("overview") or {}).get("total_incidents") == 1
                    and len(body_fb_f.get("trends") or []) == 1,
                    "Memory fallback applies path and severity filters consistently across sections",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# I. Validation & Negative Input Handling
# ---------------------------------------------------------------------------

def test_group_i_validation() -> None:
    print("\n[Group I] Analytics Parameter Validation & NUL Rejection")

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, _ = await _login_role_tokens()
                hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}

                bad_param_cases = [
                    ("invalid_status", {"status": "Bogus"}, 400),
                    ("invalid_severity", {"severity": "Extreme"}, 400),
                    ("oversized_path", {"path": "/" + ("x" * 255)}, 422),
                    ("oversized_q", {"q": "y" * 257}, 422),
                    ("bad_start_time", {"start_time": "not-an-iso-timestamp"}, 400),
                    ("bad_end_time", {"end_time": "2026-99-99"}, 400),
                    (
                        "reversed_range",
                        {
                            "start_time": "2026-12-20T12:00:00Z",
                            "end_time": "2026-12-20T11:00:00Z",
                        },
                        400,
                    ),
                    ("unsupported_granularity", {"granularity": "week"}, 400),
                    (
                        "hourly_range_gt_31_days",
                        {
                            "start_time": "2026-11-01T00:00:00Z",
                            "end_time": "2026-12-05T00:00:00Z",
                            "granularity": "hour",
                        },
                        400,
                    ),
                    ("endpoint_limit_0", {"endpoint_limit": 0}, 422),
                    ("endpoint_limit_51", {"endpoint_limit": 51}, 422),
                    ("endpoint_limit_negative", {"endpoint_limit": -5}, 422),
                ]
                for label, params, exp_status in bad_param_cases:
                    st_bad, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents/analytics", params=params, headers=hdr
                    )
                    _assert(
                        st_bad == exp_status,
                        f"Rejects {label} with HTTP {exp_status}",
                        f"got={st_bad}",
                    )

                nul_queries = [
                    ("nul_status", "status=Open%00"),
                    ("nul_severity", "severity=High%00"),
                    ("nul_path", "path=%2Forders%00"),
                    ("nul_q", "q=bad%00query"),
                    ("nul_start_time", "start_time=2026-12-20T00%3A00%3A00Z%00"),
                    ("nul_end_time", "end_time=2026-12-21T00%3A00%3A00Z%00"),
                    ("nul_granularity", "granularity=day%00"),
                ]
                for label, qs in nul_queries:
                    st_nul, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents/analytics", query_string=qs, headers=hdr
                    )
                    _assert(st_nul == 400, f"Rejects {label} with HTTP 400", f"got={st_nul}")

                # Direct service-level type/bounds guards (bool endpoint_limit, oversized path)
                for bad_label, fn in (
                    ("bool_endpoint_limit", lambda: incident_store.get_incident_analytics(endpoint_limit=True)),  # type: ignore[arg-type]
                    ("non_str_path", lambda: incident_store.get_incident_analytics(path=123)),  # type: ignore[arg-type]
                    ("oversized_service_path", lambda: incident_store.get_incident_analytics(path="/" + ("p" * 255))),
                ):
                    raised = False
                    try:
                        fn()
                    except ValueError:
                        raised = True
                    _assert(raised, f"Service validation raises ValueError for {bad_label}")

                # M2: Corrupted SQLite timestamp_utc and event_timestamp degrade cleanly in GET /aiops/incidents/analytics
                SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
                now_ts = datetime.now(timezone.utc)
                with SessionLocal() as sess:
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-CORR-OK1",
                        timestamp_utc=now_ts - timedelta(minutes=25),
                        severity="High",
                        status="Open",
                        path="/orders/",
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-CORR-OK2",
                        timestamp_utc=now_ts - timedelta(minutes=20),
                        updated_at=now_ts - timedelta(minutes=5),
                        severity="Critical",
                        status="Resolved",
                        path="/orders/",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": now_ts - timedelta(minutes=5),
                                "description": "Valid resolution event",
                            }
                        ],
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-CORR-BADEV",
                        timestamp_utc=now_ts - timedelta(minutes=15),
                        updated_at=now_ts - timedelta(minutes=2),
                        severity="Medium",
                        status="Resolved",
                        path="/checkout/",
                        extra_events=[
                            {
                                "event_type": "status_changed",
                                "previous_status": "Open",
                                "new_status": "Resolved",
                                "event_timestamp": now_ts - timedelta(minutes=2),
                                "description": "Corrupt resolution event ts",
                            }
                        ],
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-CORR-BADTS",
                        timestamp_utc=now_ts - timedelta(minutes=10),
                        severity="High",
                        status="Open",
                        path="/payments/",
                    )
                    sess.flush()
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE incident_id = 'INC-ANA-CORR-BADTS'"
                        )
                    )
                    sess.execute(
                        text(
                            "UPDATE aiops_incident_events SET event_timestamp = '0000-invalid-event-ts' "
                            "WHERE incident_id = 'INC-ANA-CORR-BADEV' AND new_status = 'Resolved'"
                        )
                    )
                    sess.commit()

                st_ana_cor, body_ana_cor, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                ov_cor = body_ana_cor.get("overview") or {}
                res_cor = body_ana_cor.get("resolution") or {}
                ag_cor = body_ana_cor.get("aging") or {}
                _assert(
                    st_ana_cor == 200
                    and st_ana_cor not in (400, 500)
                    and ov_cor.get("total_incidents") == 4
                    and res_cor.get("resolved_total") == 2
                    and res_cor.get("measured_resolved_count") == 1
                    and ag_cor.get("unresolved_total") == 2
                    and isinstance(ag_cor.get("oldest_open_age_seconds"), (int, float))
                    and 1400.0 <= float(ag_cor["oldest_open_age_seconds"]) <= 1700.0,
                    "GET /aiops/incidents/analytics degrades cleanly on corrupted SQLite timestamp_utc and event_timestamp rows",
                    f"status={st_ana_cor} ov={ov_cor} res={res_cor} ag={ag_cor}",
                )

                # When all unresolved incidents have malformed timestamps, oldest_open_age_seconds is None
                with SessionLocal() as sess:
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-ALLBAD-1",
                        timestamp_utc=now_ts - timedelta(minutes=12),
                        severity="High",
                        status="Open",
                        path="/only-corrupt/",
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-ALLBAD-2",
                        timestamp_utc=now_ts - timedelta(minutes=8),
                        severity="Medium",
                        status="Acknowledged",
                        path="/only-corrupt/",
                    )
                    sess.flush()
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-a' "
                            "WHERE incident_id = 'INC-ANA-ALLBAD-1'"
                        )
                    )
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '1111-invalid-b' "
                            "WHERE incident_id = 'INC-ANA-ALLBAD-2'"
                        )
                    )
                    sess.commit()

                st_allbad, body_allbad, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={"path": "/only-corrupt/"},
                    headers=hdr,
                )
                ag_allbad = body_allbad.get("aging") or {}
                _assert(
                    st_allbad == 200
                    and (body_allbad.get("overview") or {}).get("total_incidents") == 2
                    and ag_allbad.get("unresolved_total") == 2
                    and ag_allbad.get("oldest_open_age_seconds") is None,
                    "GET /aiops/incidents/analytics returns oldest_open_age_seconds=None when all unresolved timestamps are malformed",
                    f"status={st_allbad} body={body_allbad}",
                )

                # Scanning past > MAX_TTR_MEASUREMENT_SAMPLES malformed rows still finds valid unresolved timestamp
                bulk_bad_count = incident_store.MAX_TTR_MEASUREMENT_SAMPLES + 5
                with SessionLocal() as sess:
                    sess.bulk_insert_mappings(
                        AiopsIncident,
                        [
                            {
                                "incident_id": f"INC-ANA-BULKBAD-{i:05d}",
                                "timestamp_utc": now_ts - timedelta(minutes=5),
                                "updated_at": now_ts - timedelta(minutes=5),
                                "severity": "Medium",
                                "path": "/many-corrupt/",
                                "status_code": 500,
                                "response_time_ms": 1200.0,
                                "reconstruction_error": 0.08,
                                "threshold": 0.025899,
                                "top_contributing_features": [],
                                "status": "Open",
                            }
                            for i in range(bulk_bad_count)
                        ],
                    )
                    sess.flush()
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-bulk' "
                            "WHERE path = '/many-corrupt/'"
                        )
                    )
                    _seed_sql_incident(
                        sess,
                        incident_id="INC-ANA-BULK-VALID",
                        timestamp_utc=now_ts - timedelta(minutes=30),
                        severity="High",
                        status="Open",
                        path="/many-corrupt/",
                    )
                    sess.commit()

                st_many, body_many, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/analytics",
                    params={"path": "/many-corrupt/"},
                    headers=hdr,
                )
                ag_many = body_many.get("aging") or {}
                _assert(
                    st_many == 200
                    and (body_many.get("overview") or {}).get("total_incidents") == bulk_bad_count + 1
                    and ag_many.get("unresolved_total") == bulk_bad_count + 1
                    and isinstance(ag_many.get("oldest_open_age_seconds"), (int, float))
                    and 1700.0 <= float(ag_many["oldest_open_age_seconds"]) <= 1900.0,
                    "GET /aiops/incidents/analytics scans beyond MAX_TTR_MEASUREMENT_SAMPLES malformed rows to find valid oldest unresolved age",
                    f"status={st_many} total={(body_many.get('overview') or {}).get('total_incidents')} ag={ag_many}",
                )

        asyncio.run(_run())


def main() -> int:
    print("=== Stage 3.3.3C.2 Isolated Incident Analytics Verification ===")
    test_group_a_and_j_empty_structure_route_order_and_rbac()
    test_group_b_and_c_overview_and_filtering()
    test_group_d_trend_analytics()
    test_group_e_endpoint_analytics()
    test_group_f_resolution_analytics()
    test_group_g_incident_aging()
    test_group_h_memory_fallback()
    test_group_i_validation()

    print(f"\nSummary: {_passed} passed, {_failed} failed")
    if _failed_names:
        print("Failed assertions:")
        for item in _failed_names:
            print(f"  - {item}")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
