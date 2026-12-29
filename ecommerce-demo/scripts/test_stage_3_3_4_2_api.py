"""
ecommerce-demo/scripts/test_stage_3_3_4_2_api.py
================================================
Stage 3.3.4.2C isolated WAL SQLite & ASGI API verification suite for
`GET /aiops/incidents/patterns` (`app.main.aiops_incident_patterns`).

Safety guarantees:
* Uses ONLY isolated temporary file-backed SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Installs a fail-closed SQLAlchemy `do_connect` guard on `app.database.engine`
  blocking any connection attempt to the real PostgreSQL database.
* Uses exclusively synthetic test credentials and dummy secret values.
* Restores all global store bindings, fallback buffers, detector window, and
  environment state and removes temporary directories in `finally`.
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

_SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE = "fake-isolated-test-only-stage3342api-jwt-01"
_env_depth = 0
_FIXED_NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)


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
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_3_4_2_api_")
        db_file = Path(tmpdir.name) / "stage3_3_4_2_api_isolated.db"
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
        "client": ("127.0.0.1", 50005),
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
    admin_u = auth.create_user("s3342_admin", "Stage3342 Admin", "FakeAdm!nStage3342#Pass", "ADMIN")
    auth.create_user("s3342_analyst", "Stage3342 Analyst", "FakeAna!ystStage3342#Pass", "ANALYST")
    auth.create_user("s3342_viewer", "Stage3342 Viewer", "FakeV!ewerStage3342#Pass", "VIEWER")
    key_obj = auth.generate_api_key("s3342-shipper", created_by=admin_u["user_id"])

    tokens: dict[str, str] = {}
    for role_name, uname, pw in (
        ("ADMIN", "s3342_admin", "FakeAdm!nStage3342#Pass"),
        ("ANALYST", "s3342_analyst", "FakeAna!ystStage3342#Pass"),
        ("VIEWER", "s3342_viewer", "FakeV!ewerStage3342#Pass"),
    ):
        st, body, _ = await _asgi_request(
            "POST",
            "/aiops/auth/login",
            json_body={"username": uname, "password": pw},
        )
        _assert(
            st == 200 and isinstance(body.get("access_token"), str),
            f"Auth login succeeds for {role_name}",
        )
        tokens[role_name] = body["access_token"]
    return tokens, key_obj["api_key"]


def _seed_incident_with_telemetry(
    session,
    *,
    incident_id: str,
    timestamp_utc: datetime,
    path: str = "/orders/",
    status_code: int = 500,
    severity: str = "High",
    status: str = "Open",
    service: str = "orders-service",
    rca_summary: Optional[str] = None,
    response_action: Optional[str] = None,
    request_id: Optional[str] = None,
    log_message: str = "Synthetic failure log",
) -> None:
    inc = AiopsIncident(
        incident_id=incident_id,
        timestamp_utc=timestamp_utc,
        updated_at=timestamp_utc,
        severity=severity,
        path=path,
        status_code=status_code,
        response_time_ms=1350.0,
        reconstruction_error=0.09,
        threshold=0.025,
        top_contributing_features=[
            {"rank": 1, "feature": "status_code", "reconstruction_error": 0.06},
            {"rank": 2, "feature": "response_time_ms", "reconstruction_error": 0.03},
        ],
        status=status,
        rca_summary=rca_summary,
        response_action=response_action,
    )
    evt = AiopsIncidentEvent(
        event_id=f"EVT-{incident_id[-10:]}",
        incident_id=incident_id,
        event_type="incident_created",
        previous_status=None,
        new_status=status,
        event_timestamp=timestamp_utc,
        description=f"Seeded {incident_id}",
    )
    log_id = f"LOG-{incident_id[-10:]}"
    log_row = AiopsLog(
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
        response_time_ms=1350.0,
        error_type="UpstreamError",
        message=log_message,
        context=None,
    )
    session.add_all([inc, log_row])
    session.flush()
    session.add(evt)
    session.add(
        AiopsIncidentLogLink(
            incident_id=incident_id,
            log_id=log_id,
            correlation_type="exact_request_id",
            correlation_score=1.0,
            created_at=timestamp_utc,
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
# Group A: Route Registration & Ordering
# ---------------------------------------------------------------------------

def test_group_a_route_registration() -> None:
    print("\n[Group A] Route Registration & Path Ordering")

    route_entries = [
        (getattr(r, "path", None), set(getattr(r, "methods", None) or set()))
        for r in app_main.app.routes
    ]
    route_paths = [p for p, _ in route_entries]

    has_patterns_get = ("/aiops/incidents/patterns" in route_paths) and any(
        p == "/aiops/incidents/patterns" and "GET" in methods
        for p, methods in route_entries
    )
    has_analytics = "/aiops/incidents/analytics" in route_paths
    has_detail = "/aiops/incidents/{incident_id}" in route_paths

    patterns_idx = route_paths.index("/aiops/incidents/patterns") if has_patterns_get else -1
    analytics_idx = route_paths.index("/aiops/incidents/analytics") if has_analytics else -1
    detail_idx = route_paths.index("/aiops/incidents/{incident_id}") if has_detail else -1

    _assert(
        has_patterns_get
        and has_analytics
        and has_detail
        and patterns_idx != analytics_idx
        and patterns_idx < detail_idx
        and analytics_idx < detail_idx,
        "GET /aiops/incidents/patterns registered before /{incident_id} and distinct from /analytics",
        f"patterns_idx={patterns_idx} analytics_idx={analytics_idx} detail_idx={detail_idx}",
    )

    with _isolated_app_environment(), _isolated_env_vars(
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
                viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}
                st, body, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", headers=viewer_hdr
                )
                _assert(
                    st == 200
                    and isinstance(body, dict)
                    and "patterns" in body
                    and "incident" not in body,
                    "GET /aiops/incidents/patterns dispatches to pattern endpoint (not detail route)",
                    f"status={st} keys={list(body.keys()) if isinstance(body, dict) else body}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group B: Authentication & RBAC
# ---------------------------------------------------------------------------

def test_group_b_authentication_and_rbac() -> None:
    print("\n[Group B] Authentication & Role-Based Access Control")

    with _isolated_app_environment(), _isolated_env_vars(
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

                st_unauth, _, _ = await _asgi_request("GET", "/aiops/incidents/patterns")
                st_ing_hdr, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/patterns",
                    headers={"X-API-Key": ingest_key},
                )
                st_ing_bearer, _, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/patterns",
                    headers={"Authorization": f"Bearer {ingest_key}"},
                )
                _assert(
                    st_unauth == 401 and st_ing_hdr == 401 and st_ing_bearer == 401,
                    "Rejects unauthenticated requests and INGESTOR API key headers with 401",
                    f"unauth={st_unauth} x_api_key={st_ing_hdr} bearer_key={st_ing_bearer}",
                )

                for role_name in ("VIEWER", "ANALYST", "ADMIN"):
                    st_role, body_role, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/patterns",
                        headers={"Authorization": f"Bearer {tokens[role_name]}"},
                    )
                    _assert(
                        st_role == 200
                        and isinstance(body_role, dict)
                        and body_role.get("service") == "ecommerce-aiops"
                        and "patterns" in body_role,
                        f"Permits authenticated {role_name} read access (200)",
                        f"status={st_role}",
                    )

        asyncio.run(_run_auth_enabled())

    with _isolated_app_environment(), _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "false",
            "AIOPS_AUTH_SECRET": None,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        async def _run_auth_disabled():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                st_disabled, body_disabled, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns"
                )
                _assert(
                    st_disabled == 200
                    and isinstance(body_disabled, dict)
                    and body_disabled.get("service") == "ecommerce-aiops"
                    and "patterns" in body_disabled,
                    "When AIOPS_AUTH_ENABLED=false in development, unauthenticated read returns 200 (legacy parity)",
                    f"status={st_disabled} body={body_disabled}",
                )

        asyncio.run(_run_auth_disabled())


# ---------------------------------------------------------------------------
# Group C: Query Parameters, Bounds Validation & Optional Filters
# ---------------------------------------------------------------------------

def test_group_c_query_parameters_and_validation() -> None:
    print("\n[Group C] Query Parameters, Boundaries & Validation")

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

                # Defaults check
                st_def, body_def, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", headers=hdr
                )
                _assert(
                    st_def == 200
                    and (body_def.get("window") or {}).get("window_days") == 7
                    and (body_def.get("parameters") or {}).get("pattern_limit") == 10
                    and (body_def.get("parameters") or {}).get("min_occurrences") == 2,
                    "Defaults resolve to window_days=7, limit=10 (pattern_limit=10), min_occurrences=2",
                    f"window={body_def.get('window')} params={body_def.get('parameters')}",
                )

                # Accepted inclusive boundary values
                accepted_cases = [
                    ("window_days_1", {"window_days": 1}, "window", "window_days", 1),
                    ("window_days_90", {"window_days": 90}, "window", "window_days", 90),
                    ("limit_1", {"limit": 1}, "parameters", "pattern_limit", 1),
                    ("limit_50", {"limit": 50}, "parameters", "pattern_limit", 50),
                    ("min_occ_1", {"min_occurrences": 1}, "parameters", "min_occurrences", 1),
                    ("min_occ_20", {"min_occurrences": 20}, "parameters", "min_occurrences", 20),
                ]
                for label, params, section, key, expected_val in accepted_cases:
                    st_ok, body_ok, _ = await _asgi_request(
                        "GET", "/aiops/incidents/patterns", params=params, headers=hdr
                    )
                    actual_val = (body_ok.get(section) or {}).get(key)
                    _assert(
                        st_ok == 200 and actual_val == expected_val,
                        f"Accepts boundary {label} -> {key}={expected_val}",
                        f"status={st_ok} actual={actual_val}",
                    )

                # Out-of-range, non-integer, and max-length rejections -> HTTP 422
                invalid_422_cases = [
                    ("window_days_below_min", {"window_days": 0}),
                    ("window_days_negative", {"window_days": -2}),
                    ("window_days_above_max", {"window_days": 91}),
                    ("window_days_non_int", {"window_days": "seven"}),
                    ("limit_below_min", {"limit": 0}),
                    ("limit_negative", {"limit": -1}),
                    ("limit_above_max", {"limit": 51}),
                    ("limit_non_int", {"limit": "ten"}),
                    ("min_occurrences_below_min", {"min_occurrences": 0}),
                    ("min_occurrences_negative", {"min_occurrences": -3}),
                    ("min_occurrences_above_max", {"min_occurrences": 21}),
                    ("min_occurrences_non_int", {"min_occurrences": "two"}),
                    ("path_exceeds_max_length", {"path": "/" + ("x" * 255)}),
                    ("q_exceeds_max_length", {"q": "k" * 257}),
                    ("start_time_exceeds_max_length", {"start_time": "2026-12-20T00:00:00Z" + ("0" * 50)}),
                    ("end_time_exceeds_max_length", {"end_time": "2026-12-20T00:00:00Z" + ("0" * 50)}),
                ]
                for label, params in invalid_422_cases:
                    st_422, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents/patterns", params=params, headers=hdr
                    )
                    _assert(
                        st_422 == 422,
                        f"Rejects {label} with HTTP 422",
                        f"got={st_422}",
                    )

                # Real filter behavior (status, severity, path, start_time, end_time, q)
                now_ts = datetime.now(timezone.utc)
                t_a = now_ts - timedelta(hours=3)
                t_b = now_ts - timedelta(hours=2)
                t_out = now_ts - timedelta(days=5)
                with SessionLocal() as sess:
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-FLT-A1",
                        timestamp_utc=t_a,
                        path="/orders/",
                        severity="Critical",
                        status="Open",
                        rca_summary="gateway_timeout marker_match",
                    )
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-FLT-A2",
                        timestamp_utc=t_b,
                        path="/orders/",
                        severity="Critical",
                        status="Open",
                        rca_summary="gateway_timeout marker_match",
                    )
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-FLT-B1",
                        timestamp_utc=t_b,
                        path="/checkout/",
                        severity="Low",
                        status="Resolved",
                        rca_summary="unrelated note",
                    )
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-FLT-OUT1",
                        timestamp_utc=t_out,
                        path="/orders/",
                        severity="Critical",
                        status="Open",
                        rca_summary="gateway_timeout marker_match",
                    )
                    sess.commit()

                flt_params = {
                    "status": "Open",
                    "severity": "Critical",
                    "path": "/orders/",
                    "start_time": (now_ts - timedelta(hours=6)).isoformat(),
                    "end_time": now_ts.isoformat(),
                    "q": "marker_match",
                }
                st_flt, body_flt, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", params=flt_params, headers=hdr
                )
                patterns_flt = body_flt.get("patterns") or []
                applied = body_flt.get("filters") or {}
                _assert(
                    st_flt == 200
                    and applied.get("status") == "Open"
                    and applied.get("severity") == "Critical"
                    and applied.get("path") == "/orders/"
                    and applied.get("q") == "marker_match"
                    and len(patterns_flt) == 1
                    and patterns_flt[0]["occurrence_count"] == 2
                    and (body_flt.get("summary") or {}).get("total_matching_incidents") == 2,
                    "Optional filters (status, severity, path, start_time, end_time, q) narrow SQL pattern query",
                    f"status={st_flt} filters={applied} summary={body_flt.get('summary')}",
                )

                # Invalid domain filter inputs -> HTTP 400
                for bad_label, qs in (
                    ("invalid_status", "status=Bogus"),
                    ("invalid_severity", "severity=Extreme"),
                    ("bad_start_time", "start_time=not-a-timestamp"),
                    ("nul_status", "status=Open%00"),
                    ("nul_path", "path=%2Forders%00"),
                    ("nul_q", "q=bad%00text"),
                ):
                    st_bad, _, _ = await _asgi_request(
                        "GET", "/aiops/incidents/patterns", query_string=qs, headers=hdr
                    )
                    _assert(
                        st_bad == 400,
                        f"Rejects {bad_label} with HTTP 400",
                        f"got={st_bad}",
                    )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group D: Delegation, Forwarding, Metadata Preservation & Non-Leakage
# ---------------------------------------------------------------------------

def test_group_d_delegation_and_security() -> None:
    print("\n[Group D] Backend Delegation, Metadata Preservation & Secret Non-Leakage")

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
                hdr = {"Authorization": f"Bearer {tokens['ANALYST']}"}

                captured_calls: list[dict[str, Any]] = []
                sentinel_payload = {
                    "service": "ecommerce-aiops",
                    "storage_mode": "sqlite",
                    "partial_coverage": False,
                    "fallback_capacity": None,
                    "service_attribution_available": True,
                    "advisory_disclaimer": incident_store.ADVISORY_DISCLAIMER,
                    "window": {
                        "window_days": 14,
                        "current_start_utc": "2026-12-06T00:00:00+00:00",
                        "current_end_utc": "2026-12-20T00:00:00+00:00",
                        "previous_start_utc": "2026-11-22T00:00:00+00:00",
                        "previous_end_utc": "2026-12-06T00:00:00+00:00",
                    },
                    "filters": {"status": "Open", "severity": "High", "path": "/orders/", "q": "db"},
                    "parameters": {"pattern_limit": 25, "min_occurrences": 3},
                    "summary": {"total_matching_incidents": 3, "unattributed_service_incidents": 0},
                    "period_comparison": {"current_count": 3, "previous_count": 1, "delta_pct": 200.0},
                    "patterns": [{"pattern_id": "PAT-SENTINEL01", "occurrence_count": 3}],
                    "service_patterns": [{"service": "orders-service", "incident_count": 3}],
                    "feature_drivers": [{"feature": "status_code", "primary_count": 3}],
                }

                def _spy_get_patterns(**kwargs):
                    captured_calls.append(dict(kwargs))
                    return copy.deepcopy(sentinel_payload)

                with patch("app.main.get_incident_patterns", side_effect=_spy_get_patterns):
                    st_def, _body_def, _ = await _asgi_request(
                        "GET", "/aiops/incidents/patterns", headers=hdr
                    )
                    st_full, body_full, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/patterns",
                        params={
                            "window_days": 14,
                            "limit": 25,
                            "min_occurrences": 3,
                            "status": "Open",
                            "severity": "High",
                            "path": "/orders/",
                            "start_time": "2026-12-06T00:00:00Z",
                            "end_time": "2026-12-20T00:00:00Z",
                            "q": "db",
                        },
                        headers=hdr,
                    )

                _assert(
                    st_def == 200
                    and len(captured_calls) == 2
                    and captured_calls[0]
                    == {
                        "window_days": 7,
                        "start_time": None,
                        "end_time": None,
                        "status": None,
                        "severity": None,
                        "path": None,
                        "q": None,
                        "pattern_limit": 10,
                        "min_occurrences": 2,
                    },
                    "Forwards default parameters and maps limit -> pattern_limit=10 to get_incident_patterns()",
                    f"call0={captured_calls[0] if captured_calls else None}",
                )
                _assert(
                    st_full == 200
                    and captured_calls[1]
                    == {
                        "window_days": 14,
                        "start_time": "2026-12-06T00:00:00Z",
                        "end_time": "2026-12-20T00:00:00Z",
                        "status": "Open",
                        "severity": "High",
                        "path": "/orders/",
                        "q": "db",
                        "pattern_limit": 25,
                        "min_occurrences": 3,
                    }
                    and body_full == sentinel_payload,
                    "Forwards all filters and preserves complete response dictionary without dropping metadata",
                    f"call1={captured_calls[1] if len(captured_calls) > 1 else None}",
                )

                # Unmocked end-to-end check verifying sensitive fields are never exposed over HTTP
                secret_rca = "FAKE_SECRET_RCA_SUMMARY_DO_NOT_LEAK"
                secret_action = "FAKE_SECRET_ACTION_ROTATE_TOKEN"
                secret_log = "FAKE_SECRET_LOG postgresql://FAKE_USER:FAKE_PW@fake.invalid:5432/db"
                secret_req = "req-secret-api-7788"
                now_ts = datetime.now(timezone.utc)
                with SessionLocal() as sess:
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-APISEC-01",
                        timestamp_utc=now_ts - timedelta(minutes=20),
                        path="/sec-api/",
                        rca_summary=secret_rca,
                        response_action=secret_action,
                        request_id=secret_req,
                        log_message=secret_log,
                    )
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-APISEC-02",
                        timestamp_utc=now_ts - timedelta(minutes=10),
                        path="/sec-api/",
                        rca_summary=secret_rca,
                        response_action=secret_action,
                        request_id="req-secret-api-7789",
                        log_message=secret_log,
                    )
                    sess.commit()

                st_e2e, body_e2e, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", headers=hdr
                )
                dumped_e2e = json.dumps(body_e2e)
                expected_top_keys = {
                    "service",
                    "storage_mode",
                    "partial_coverage",
                    "fallback_capacity",
                    "service_attribution_available",
                    "advisory_disclaimer",
                    "window",
                    "filters",
                    "parameters",
                    "summary",
                    "period_comparison",
                    "patterns",
                    "service_patterns",
                    "feature_drivers",
                }
                pats_e2e = body_e2e.get("patterns") or []
                supp_e2e = pats_e2e[0].get("supporting_incidents") if pats_e2e else []
                _assert(
                    st_e2e == 200
                    and expected_top_keys.issubset(body_e2e.keys())
                    and len(supp_e2e) == 2
                    and all(
                        set(item.keys()) == {"incident_id", "timestamp_utc", "severity", "status"}
                        for item in supp_e2e
                    )
                    and secret_rca not in dumped_e2e
                    and secret_action not in dumped_e2e
                    and secret_log not in dumped_e2e
                    and "FAKE_PW" not in dumped_e2e
                    and secret_req not in dumped_e2e,
                    "End-to-end HTTP response preserves metadata and leaks zero sensitive RCA, action, log, or request_id fields",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group E: Error Mapping (400 / 503)
# ---------------------------------------------------------------------------

def test_group_e_error_mapping() -> None:
    print("\n[Group E] Domain & Database Error Mapping")

    with _isolated_app_environment(), _isolated_env_vars(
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

                error_cases = [
                    (
                        "InvalidIncidentStatusError",
                        incident_store.InvalidIncidentStatusError("Invalid status 'Bogus'."),
                        400,
                    ),
                    (
                        "ValueError",
                        ValueError("start_time cannot be in the future."),
                        400,
                    ),
                    (
                        "IncidentDatabaseError",
                        incident_store.IncidentDatabaseError("Persistent incident store is unavailable."),
                        503,
                    ),
                ]
                for label, exc_obj, expected_code in error_cases:
                    with patch("app.main.get_incident_patterns", side_effect=exc_obj):
                        st_err, body_err, _ = await _asgi_request(
                            "GET", "/aiops/incidents/patterns", headers=hdr
                        )
                    _assert(
                        st_err == expected_code
                        and isinstance(body_err, dict)
                        and str(exc_obj) in str(body_err.get("detail", "")),
                        f"Maps {label} -> HTTP {expected_code}",
                        f"status={st_err} body={body_err}",
                    )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group F: Existing Endpoint Compatibility
# ---------------------------------------------------------------------------

def test_group_f_compatibility() -> None:
    print("\n[Group F] Compatibility with Analytics, Summary, List & Detail Endpoints")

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
                hdr = {"Authorization": f"Bearer {tokens['ADMIN']}"}

                now_ts = datetime.now(timezone.utc)
                with SessionLocal() as sess:
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-COMP-001",
                        timestamp_utc=now_ts - timedelta(minutes=15),
                        path="/orders/",
                    )
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-COMP-002",
                        timestamp_utc=now_ts - timedelta(minutes=5),
                        path="/orders/",
                    )
                    sess.commit()

                st_pat, body_pat, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", headers=hdr
                )
                st_ana, body_ana, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                st_sum, body_sum, _ = await _asgi_request(
                    "GET", "/aiops/incidents/summary", headers=hdr
                )
                st_lst, body_lst, _ = await _asgi_request(
                    "GET", "/aiops/incidents", headers=hdr
                )
                st_det, body_det, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-COMP-001", headers=hdr
                )
                st_miss, body_miss, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-MISSING-999", headers=hdr
                )

                _assert(
                    st_pat == 200
                    and len(body_pat.get("patterns") or []) == 1
                    and st_ana == 200
                    and (body_ana.get("overview") or {}).get("total_incidents") == 2
                    and st_sum == 200
                    and body_sum.get("total_incidents") == 2
                    and st_lst == 200
                    and len(body_lst.get("incidents") or []) == 2
                    and st_det == 200
                    and (body_det.get("incident") or {}).get("incident_id") == "INC-COMP-001"
                    and st_miss == 404
                    and "not found" in str(body_miss.get("detail", "")).lower(),
                    "Patterns route coexists cleanly with analytics, summary, list, and /{incident_id} detail/404 routes",
                    f"statuses={(st_pat, st_ana, st_sum, st_lst, st_det, st_miss)}",
                )

                # M2: Corrupted SQLite timestamp strings do not raise ORM ValueError in /patterns
                with SessionLocal() as sess:
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-COMP-CORRUPT-1",
                        timestamp_utc=now_ts - timedelta(minutes=8),
                        path="/orders/",
                    )
                    _seed_incident_with_telemetry(
                        sess,
                        incident_id="INC-COMP-CORRUPT-2",
                        timestamp_utc=now_ts - timedelta(minutes=6),
                        path="/orders/",
                    )
                    sess.flush()
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '2026-12-25T11:55:00-corrupt-ts' "
                            "WHERE incident_id = 'INC-COMP-CORRUPT-1'"
                        )
                    )
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE incident_id = 'INC-COMP-CORRUPT-2'"
                        )
                    )
                    sess.commit()

                st_pat_cor, body_pat_cor, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", headers=hdr
                )
                dumped_pat_cor = json.dumps(body_pat_cor)
                patterns_cor = body_pat_cor.get("patterns") or []
                _assert(
                    st_pat_cor == 200
                    and len(patterns_cor) == 1
                    and patterns_cor[0].get("occurrence_count") == 2
                    and "INC-COMP-CORRUPT-1" not in dumped_pat_cor
                    and "INC-COMP-CORRUPT-2" not in dumped_pat_cor,
                    "GET /aiops/incidents/patterns degrades cleanly when SQLite rows contain corrupted timestamps",
                    f"status={st_pat_cor} patterns={patterns_cor}",
                )

        asyncio.run(_run())


def main() -> int:
    print("=== Explainable-AIOps Stage 3.3.4.2C Isolated Pattern API Tests ===")
    test_group_a_route_registration()
    test_group_b_authentication_and_rbac()
    test_group_c_query_parameters_and_validation()
    test_group_d_delegation_and_security()
    test_group_e_error_mapping()
    test_group_f_compatibility()

    print(f"\n=== Summary: {_passed} passed, {_failed} failed ===")
    if _failed > 0:
        print("Failed assertions:")
        for item in _failed_names:
            print(f"  - {item}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
