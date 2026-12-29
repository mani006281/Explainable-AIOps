"""
ecommerce-demo/scripts/test_stage_3_3_5_investigation_api.py
===========================================================
Stage 3.3.5B isolated WAL SQLite & ASGI API verification suite for
`GET /aiops/incidents/{incident_id}/investigation`
(`app.main.aiops_incident_investigation`).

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

from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool
from sqlalchemy.orm import sessionmaker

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
    AiopsAdminAuditEvent,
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

_SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE = "fake-isolated-test-only-stage335api-jwt-01"
_env_depth = 0
_ALLOWED_SIBLING_KEYS = {
    "incident_id",
    "timestamp_utc",
    "path",
    "status_code",
    "severity",
    "status",
    "primary_feature",
    "relationship_type",
    "correlation_score",
    "is_heuristic",
    "confidence_label",
    "shared_signals",
}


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
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage3_3_5_api_")
        db_file = Path(tmpdir.name) / "stage3_3_5_api_isolated.db"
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
        "client": ("127.0.0.1", 50006),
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
    admin_u = auth.create_user("s335_admin", "Stage335 Admin", "FakeAdm!nStage335#Pass", "ADMIN")
    auth.create_user("s335_analyst", "Stage335 Analyst", "FakeAna!ystStage335#Pass", "ANALYST")
    auth.create_user("s335_viewer", "Stage335 Viewer", "FakeV!ewerStage335#Pass", "VIEWER")
    key_obj = auth.generate_api_key("s335-shipper", created_by=admin_u["user_id"])

    tokens: dict[str, str] = {}
    for role_name, uname, pw in (
        ("ADMIN", "s335_admin", "FakeAdm!nStage335#Pass"),
        ("ANALYST", "s335_analyst", "FakeAna!ystStage335#Pass"),
        ("VIEWER", "s335_viewer", "FakeV!ewerStage335#Pass"),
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


def _seed_incident(
    session,
    *,
    incident_id: str,
    timestamp_utc: datetime,
    path: str = "/orders/",
    status_code: int = 500,
    severity: str = "High",
    status: str = "Open",
    response_time_ms: float = 1420.0,
    reconstruction_error: float = 0.088,
    threshold: float = 0.022,
    rca_summary: Optional[str] = None,
    response_action: Optional[str] = None,
    request_id: Optional[str] = None,
    event_desc: Optional[str] = None,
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
        top_contributing_features=[
            {"rank": 1, "feature": "status_code", "reconstruction_error": 0.055},
            {"rank": 2, "feature": "response_time_ms", "reconstruction_error": 0.033},
        ],
        status=status,
        rca_summary=rca_summary,
        response_action=response_action,
    )
    evt = AiopsIncidentEvent(
        event_id=f"EVT-{incident_id[-12:]}",
        incident_id=incident_id,
        event_type="incident_created",
        previous_status=None,
        new_status=status,
        event_timestamp=timestamp_utc,
        description=event_desc or f"Seeded {incident_id}",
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


def _seed_log_and_optional_link(
    session,
    *,
    log_id: str,
    timestamp_utc: datetime,
    service: str,
    path: str = "/orders/",
    status_code: int = 500,
    severity: str = "ERROR",
    message: str = "Upstream dependency timeout",
    request_id: Optional[str] = None,
    link_incident_id: Optional[str] = None,
    correlation_type: str = "exact_request_id",
    correlation_score: float = 1.0,
) -> None:
    session.add(
        AiopsLog(
            log_id=log_id,
            timestamp_utc=timestamp_utc,
            ingested_at=timestamp_utc,
            source="cloud_api",
            service=service,
            severity=severity,
            event="http_error",
            request_id=request_id,
            method="POST",
            path=path,
            status_code=status_code,
            response_time_ms=980.0,
            error_type="UpstreamError",
            message=message,
            context=None,
        )
    )
    session.flush()
    if link_incident_id is not None:
        session.add(
            AiopsIncidentLogLink(
                incident_id=link_incident_id,
                log_id=log_id,
                correlation_type=correlation_type,
                correlation_score=correlation_score,
                created_at=timestamp_utc,
            )
        )


def _snapshot_table_counts(session) -> dict[str, int]:
    return {
        "incidents": int(session.execute(select(func.count()).select_from(AiopsIncident)).scalar_one()),
        "events": int(session.execute(select(func.count()).select_from(AiopsIncidentEvent)).scalar_one()),
        "links": int(session.execute(select(func.count()).select_from(AiopsIncidentLogLink)).scalar_one()),
        "requests": int(session.execute(select(func.count()).select_from(AiopsIncidentRequest)).scalar_one()),
        "logs": int(session.execute(select(func.count()).select_from(AiopsLog)).scalar_one()),
        "audit": int(session.execute(select(func.count()).select_from(AiopsAdminAuditEvent)).scalar_one()),
    }


# ---------------------------------------------------------------------------
# Group A: Route Registration & Coexistence
# ---------------------------------------------------------------------------

def test_group_a_route_registration_and_coexistence() -> None:
    print("\n[Group A] Route Registration & Existing Incident Route Coexistence")

    route_entries = [
        (getattr(r, "path", None), set(getattr(r, "methods", None) or set()))
        for r in app_main.app.routes
    ]
    has_investigation_get = any(
        p == "/aiops/incidents/{incident_id}/investigation" and "GET" in methods
        for p, methods in route_entries
    )
    _assert(
        has_investigation_get,
        "GET /aiops/incidents/{incident_id}/investigation registered on FastAPI app",
    )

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
                    _seed_incident(
                        sess,
                        incident_id="INC-COEX-01",
                        timestamp_utc=now_ts - timedelta(minutes=8),
                        path="/orders/",
                    )
                    _seed_incident(
                        sess,
                        incident_id="INC-COEX-02",
                        timestamp_utc=now_ts - timedelta(minutes=5),
                        path="/orders/",
                    )
                    sess.commit()

                st_inv, body_inv, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-COEX-01/investigation", headers=hdr
                )
                st_det, body_det, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-COEX-01", headers=hdr
                )
                st_logs, body_logs, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-COEX-01/logs", headers=hdr
                )
                st_lst, body_lst, _ = await _asgi_request(
                    "GET", "/aiops/incidents", headers=hdr
                )
                st_sum, body_sum, _ = await _asgi_request(
                    "GET", "/aiops/incidents/summary", headers=hdr
                )
                st_ana, body_ana, _ = await _asgi_request(
                    "GET", "/aiops/incidents/analytics", headers=hdr
                )
                st_pat, body_pat, _ = await _asgi_request(
                    "GET", "/aiops/incidents/patterns", headers=hdr
                )

                _assert(
                    st_inv == 200
                    and "investigation_summary" in body_inv
                    and "incident" not in body_inv
                    and st_det == 200
                    and "incident" in body_det
                    and st_logs == 200
                    and "correlated_logs" in body_logs
                    and st_lst == 200
                    and len(body_lst.get("incidents") or []) == 2
                    and st_sum == 200
                    and body_sum.get("total_incidents") == 2
                    and st_ana == 200
                    and (body_ana.get("overview") or {}).get("total_incidents") == 2
                    and st_pat == 200
                    and len(body_pat.get("patterns") or []) == 1,
                    "Investigation endpoint coexists cleanly with all existing /aiops/incidents routes",
                    f"statuses={(st_inv, st_det, st_logs, st_lst, st_sum, st_ana, st_pat)}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group B: Authentication & Role-Based Access Control
# ---------------------------------------------------------------------------

def test_group_b_authentication_and_rbac() -> None:
    print("\n[Group B] Authentication & Role-Based Access Control")

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _SYNTHETIC_ISOLATED_TEST_JWT_SIGNING_VALUE,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run_auth_enabled():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                tokens, ingest_key = await _login_role_tokens()
                now_ts = datetime.now(timezone.utc)
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-AUTH-01",
                        timestamp_utc=now_ts - timedelta(minutes=4),
                    )
                    sess.commit()

                url = "/aiops/incidents/INC-AUTH-01/investigation"
                st_unauth, _, _ = await _asgi_request("GET", url)
                st_ing_hdr, _, _ = await _asgi_request(
                    "GET", url, headers={"X-API-Key": ingest_key}
                )
                st_ing_bearer, _, _ = await _asgi_request(
                    "GET", url, headers={"Authorization": f"Bearer {ingest_key}"}
                )
                _assert(
                    st_unauth == 401 and st_ing_hdr == 401 and st_ing_bearer == 401,
                    "Rejects unauthenticated requests and INGESTOR API keys with HTTP 401",
                    f"unauth={st_unauth} x_api_key={st_ing_hdr} bearer={st_ing_bearer}",
                )

                for role_name in ("VIEWER", "ANALYST", "ADMIN"):
                    st_role, body_role, _ = await _asgi_request(
                        "GET", url, headers={"Authorization": f"Bearer {tokens[role_name]}"}
                    )
                    _assert(
                        st_role == 200
                        and body_role.get("service") == "ecommerce-aiops"
                        and (body_role.get("target_incident") or {}).get("incident_id") == "INC-AUTH-01",
                        f"Permits authenticated {role_name} read access (200)",
                        f"status={st_role}",
                    )

        asyncio.run(_run_auth_enabled())

    with _isolated_app_environment() as engine, _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "false",
            "AIOPS_AUTH_SECRET": None,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
            "APP_ENV": "development",
        }
    ):
        SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

        async def _run_auth_disabled():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-AUTH-DEV",
                        timestamp_utc=datetime.now(timezone.utc) - timedelta(minutes=3),
                    )
                    sess.commit()

                st_dis, body_dis, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-AUTH-DEV/investigation"
                )
                _assert(
                    st_dis == 200
                    and (body_dis.get("target_incident") or {}).get("incident_id") == "INC-AUTH-DEV",
                    "Allows local development unauthenticated read when AIOPS_AUTH_ENABLED=false",
                    f"status={st_dis}",
                )

        asyncio.run(_run_auth_disabled())


# ---------------------------------------------------------------------------
# Group C: Query Parameters, Bounds Validation & Error Mapping
# ---------------------------------------------------------------------------

def test_group_c_parameters_validation_and_errors() -> None:
    print("\n[Group C] Query Parameters, Validation & Error Mapping")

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
                    _seed_incident(
                        sess,
                        incident_id="INC-PARAM-01",
                        timestamp_utc=datetime.now(timezone.utc) - timedelta(minutes=5),
                    )
                    sess.commit()

                base_url = "/aiops/incidents/INC-PARAM-01/investigation"

                # Default query parameters
                st_def, body_def, _ = await _asgi_request("GET", base_url, headers=hdr)
                win_def = body_def.get("window") or {}
                _assert(
                    st_def == 200
                    and win_def.get("window_minutes") == 30
                    and win_def.get("related_limit") == 10
                    and win_def.get("timeline_limit") == 50,
                    "Default query parameters resolve to window_minutes=30, related_limit=10, timeline_limit=50",
                    f"window={win_def}",
                )

                # Custom and boundary parameters
                custom_cases = [
                    ("custom_mix", {"window_minutes": 45, "related_limit": 5, "timeline_limit": 25}, (45, 5, 25)),
                    ("min_bounds", {"window_minutes": 1, "related_limit": 1, "timeline_limit": 1}, (1, 1, 1)),
                    ("max_bounds", {"window_minutes": 1440, "related_limit": 20, "timeline_limit": 100}, (1440, 20, 100)),
                ]
                for label, params, expected in custom_cases:
                    st_ok, body_ok, _ = await _asgi_request("GET", base_url, params=params, headers=hdr)
                    w = body_ok.get("window") or {}
                    actual = (w.get("window_minutes"), w.get("related_limit"), w.get("timeline_limit"))
                    _assert(
                        st_ok == 200 and actual == expected,
                        f"Accepts {label}: {expected}",
                        f"status={st_ok} actual={actual}",
                    )

                # FastAPI query validation -> HTTP 422
                invalid_422 = [
                    ("window_0", {"window_minutes": 0}),
                    ("window_neg", {"window_minutes": -5}),
                    ("window_1441", {"window_minutes": 1441}),
                    ("window_str", {"window_minutes": "thirty"}),
                    ("related_0", {"related_limit": 0}),
                    ("related_neg", {"related_limit": -1}),
                    ("related_21", {"related_limit": 21}),
                    ("related_str", {"related_limit": "ten"}),
                    ("timeline_0", {"timeline_limit": 0}),
                    ("timeline_neg", {"timeline_limit": -2}),
                    ("timeline_101", {"timeline_limit": 101}),
                    ("timeline_str", {"timeline_limit": "fifty"}),
                ]
                for label, params in invalid_422:
                    st_422, _, _ = await _asgi_request("GET", base_url, params=params, headers=hdr)
                    _assert(
                        st_422 == 422,
                        f"Rejects out-of-range/non-int query param {label} with HTTP 422",
                        f"got={st_422}",
                    )

                # Invalid incident ID -> HTTP 400
                invalid_ids = [
                    "ab",
                    "bad!id",
                    "A" * 65,
                    "INC%00BAD",
                    "INC\x00BAD",
                ]
                for bad_id in invalid_ids:
                    st_400, body_400, _ = await _asgi_request(
                        "GET", f"/aiops/incidents/{bad_id}/investigation", headers=hdr
                    )
                    label_id = repr(bad_id) if "\x00" in bad_id else bad_id
                    _assert(
                        st_400 == 400 and "incident_id" in str(body_400.get("detail", "")).lower(),
                        f"Rejects invalid incident_id {label_id} with HTTP 400",
                        f"status={st_400} body={body_400}",
                    )

                # ValueError from backend validation -> HTTP 400
                with patch(
                    "app.main.get_incident_investigation",
                    side_effect=ValueError("window_minutes must be an integer."),
                ):
                    st_val, body_val, _ = await _asgi_request("GET", base_url, headers=hdr)
                _assert(
                    st_val == 400 and "window_minutes" in str(body_val.get("detail", "")),
                    "Maps backend ValueError to HTTP 400",
                    f"status={st_val} body={body_val}",
                )

                # Missing incident -> HTTP 404
                st_404, body_404, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-MISSING-404/investigation", headers=hdr
                )
                _assert(
                    st_404 == 404 and "not found" in str(body_404.get("detail", "")).lower(),
                    "Missing incident returns HTTP 404",
                    f"status={st_404} body={body_404}",
                )

                # Database failure -> HTTP 503 (mocked domain exception AND real SQL failure)
                with patch(
                    "app.main.get_incident_investigation",
                    side_effect=incident_store.IncidentDatabaseError(
                        "Persistent incident store is unavailable for incident investigation."
                    ),
                ):
                    st_503_mock, body_503_mock, _ = await _asgi_request("GET", base_url, headers=hdr)
                _assert(
                    st_503_mock == 503 and "unavailable" in str(body_503_mock.get("detail", "")).lower(),
                    "Maps IncidentDatabaseError to HTTP 503",
                    f"status={st_503_mock} body={body_503_mock}",
                )

                # Simulate real SQL session failure (while tables_initialized=True & fallback empty)
                with incident_store._db_lock:
                    real_session_factory = incident_store._SessionLocal
                    def _broken_session():
                        raise SQLAlchemyError(
                            "postgresql://FAKE_DB_USER:FAKE_DB_PASS@fake-host:5432/ecommerce_db unreachable"
                        )
                    incident_store._SessionLocal = _broken_session
                try:
                    st_503_real, body_503_real, _ = await _asgi_request("GET", base_url, headers=hdr)
                finally:
                    with incident_store._db_lock:
                        incident_store._SessionLocal = real_session_factory

                dumped_503 = json.dumps(body_503_real)
                _assert(
                    st_503_real == 503
                    and "FAKE_DB_PASS" not in dumped_503
                    and "ecommerce_db" not in dumped_503,
                    "Real SQLAlchemyError returns HTTP 503 without leaking credentials or DB URLs",
                    f"status={st_503_real} body={body_503_real}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group D: Investigation Response Contract, Correlation & Empty/Isolated Cases
# ---------------------------------------------------------------------------

def test_group_d_investigation_response_contract() -> None:
    print("\n[Group D] Response Contract, Multi-Service Correlation & Timeline Ordering")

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

                now_ts = datetime.now(timezone.utc)
                t0 = now_ts - timedelta(minutes=10)
                with SessionLocal() as sess:
                    # 1. Isolated incident (no related incidents, no logs, no trace logs)
                    _seed_incident(
                        sess,
                        incident_id="INC-ISOLATED-1",
                        timestamp_utc=now_ts - timedelta(hours=4),
                        path="/isolated/",
                        status_code=503,
                    )

                    # 2. Rich multi-service target incident + siblings + logs + lifecycle
                    _seed_incident(
                        sess,
                        incident_id="INC-TARGET-01",
                        timestamp_utc=t0,
                        path="/orders/",
                        status_code=500,
                        severity="Critical",
                        status="Acknowledged",
                        rca_summary="Target internal note",
                        response_action="Target internal action",
                        request_id="req-trace-stage335-001",
                        event_desc="Incident INC-TARGET-01 triggered on request_id=req-trace-stage335-001",
                    )
                    sess.add(
                        AiopsIncidentEvent(
                            event_id="EVT-TARG-ACK-01",
                            incident_id="INC-TARGET-01",
                            event_type="status_changed",
                            previous_status="Open",
                            new_status="Acknowledged",
                            event_timestamp=t0 + timedelta(minutes=2),
                            actor_id="USR-ANALYST-1",
                            actor_role="ANALYST",
                            description="Acknowledged triage during outage",
                        )
                    )
                    # Sibling 1: exact_request_id
                    _seed_incident(
                        sess,
                        incident_id="INC-SIB-REQ-01",
                        timestamp_utc=t0 - timedelta(seconds=15),
                        path="/payments/charge",
                        status_code=502,
                        severity="Critical",
                        rca_summary="SECRET_SIBLING_RCA_ALPHA",
                        response_action="SECRET_SIBLING_ACTION_ALPHA",
                        request_id="req-trace-stage335-001",
                    )
                    # Sibling 2: deterministic shared_correlated_log
                    _seed_incident(
                        sess,
                        incident_id="INC-SIB-LOG-01",
                        timestamp_utc=t0 + timedelta(seconds=20),
                        path="/checkout/",
                        status_code=500,
                        severity="High",
                        rca_summary="SECRET_SIBLING_RCA_BETA",
                        response_action="SECRET_SIBLING_ACTION_BETA",
                    )
                    # Sibling 3: heuristic endpoint_time_window
                    _seed_incident(
                        sess,
                        incident_id="INC-SIB-EP-01",
                        timestamp_utc=t0 + timedelta(minutes=4),
                        path="/orders/",
                        status_code=504,
                        severity="High",
                        rca_summary="SECRET_SIBLING_RCA_GAMMA",
                        response_action="SECRET_SIBLING_ACTION_GAMMA",
                    )

                    # Logs across 3 services
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-335-GW-01",
                        timestamp_utc=t0 - timedelta(seconds=20),
                        service="auth-gateway",
                        path="/api/edge",
                        status_code=200,
                        severity="INFO",
                        message="Edge forwarded request_id=req-trace-stage335-001",
                        request_id="req-trace-stage335-001",
                    )
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-335-ORD-01",
                        timestamp_utc=t0 - timedelta(seconds=5),
                        service="orders-service",
                        path="/orders/",
                        status_code=500,
                        severity="ERROR",
                        message="Order DB failure on req-trace-stage335-001",
                        request_id="req-trace-stage335-001",
                        link_incident_id="INC-TARGET-01",
                        correlation_type="exact_request_id",
                        correlation_score=1.0,
                    )
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-335-PAY-01",
                        timestamp_utc=t0 + timedelta(seconds=10),
                        service="payments-service",
                        path="/payments/charge",
                        status_code=502,
                        severity="ERROR",
                        message="Payment gateway error token=FAKE_SECRET_BEARER_XYZ",
                        request_id="req-trace-stage335-001",
                        link_incident_id="INC-SIB-REQ-01",
                        correlation_type="exact_request_id",
                        correlation_score=1.0,
                    )
                    # Shared correlated log between INC-TARGET-01 and INC-SIB-LOG-01
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-335-CHK-01",
                        timestamp_utc=t0 + timedelta(seconds=18),
                        service="inventory-service",
                        path="/checkout/",
                        status_code=500,
                        severity="ERROR",
                        message="Inventory lock contention",
                        link_incident_id="INC-TARGET-01",
                        correlation_type="same_endpoint_window",
                        correlation_score=0.9,
                    )
                    sess.add(
                        AiopsIncidentLogLink(
                            incident_id="INC-SIB-LOG-01",
                            log_id="LOG-335-CHK-01",
                            correlation_type="exact_request_id",
                            correlation_score=1.0,
                            created_at=t0 + timedelta(seconds=18),
                        )
                    )
                    sess.commit()

                # A. Isolated incident (no related incidents, no correlated/trace logs)
                st_iso, body_iso, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-ISOLATED-1/investigation", headers=hdr
                )
                iso_summary = body_iso.get("investigation_summary") or {}
                _assert(
                    st_iso == 200
                    and body_iso.get("related_incidents") == []
                    and (body_iso.get("summary") or {}).get("total_related_incidents") == 0
                    and (body_iso.get("summary") or {}).get("correlated_logs_count") == 0
                    and (body_iso.get("summary") or {}).get("trace_logs_count") == 0
                    and len(body_iso.get("timeline") or []) == 1
                    and body_iso.get("is_causal_proof") is False
                    and iso_summary.get("is_causal_proof") is False
                    and body_iso.get("advisory_disclaimer") == incident_store.ADVISORY_DISCLAIMER,
                    "Isolated incident returns empty related_incidents, zero logs, single creation timeline event, and non-causal flags",
                    f"status={st_iso} summary={body_iso.get('summary')}",
                )

                # B. Empty timeline passthrough verification
                empty_payload = copy.deepcopy(body_iso)
                empty_payload["timeline"] = []
                empty_payload["summary"]["timeline_events_count"] = 0
                empty_payload["summary"]["returned_timeline_events"] = 0
                with patch("app.main.get_incident_investigation", return_value=empty_payload):
                    st_emp, body_emp, _ = await _asgi_request(
                        "GET", "/aiops/incidents/INC-ISOLATED-1/investigation", headers=hdr
                    )
                _assert(
                    st_emp == 200
                    and body_emp.get("timeline") == []
                    and (body_emp.get("summary") or {}).get("returned_timeline_events") == 0,
                    "Endpoint cleanly preserves empty timeline list when returned by investigation engine",
                    f"status={st_emp}",
                )

                # C. Rich multi-service investigation contract
                st_rich, body_rich, _ = await _asgi_request(
                    "GET", "/aiops/incidents/INC-TARGET-01/investigation", headers=hdr
                )
                target = body_rich.get("target_incident") or {}
                expected_target_keys = {
                    "incident_id",
                    "timestamp_utc",
                    "severity",
                    "status",
                    "path",
                    "status_code",
                    "response_time_ms",
                    "reconstruction_error",
                    "threshold",
                    "error_ratio",
                    "primary_feature",
                    "top_features",
                    "has_request_id",
                }
                _assert(
                    st_rich == 200
                    and expected_target_keys.issubset(target.keys())
                    and target.get("incident_id") == "INC-TARGET-01"
                    and target.get("status") == "Acknowledged"
                    and target.get("has_request_id") is True
                    and target.get("primary_feature") == "status_code",
                    "Preserves complete target_incident fields in HTTP response",
                    f"target_keys={sorted(target.keys())}",
                )

                related = body_rich.get("related_incidents") or []
                rel_ids = [r.get("incident_id") for r in related]
                _assert(
                    len(related) >= 3
                    and rel_ids[0] == "INC-SIB-REQ-01"
                    and related[0].get("relationship_type") == "exact_request_id"
                    and related[0].get("is_heuristic") is False
                    and all(set(r.keys()) == _ALLOWED_SIBLING_KEYS for r in related),
                    "Related incidents ordered by correlation tier with allow-listed fields only",
                    f"rel_ids={rel_ids}",
                )

                timeline = body_rich.get("timeline") or []
                ts_list = [datetime.fromisoformat(item["timestamp_utc"]) for item in timeline]
                src_types = {item.get("source_type") for item in timeline}
                _assert(
                    len(timeline) >= 5
                    and ts_list == sorted(ts_list)
                    and {"incident_created", "target_lifecycle", "trace_log", "correlated_log", "related_incident"}.issubset(src_types),
                    "Timeline preserves chronological UTC ordering across lifecycle, trace logs, correlated logs, and siblings",
                    f"len={len(timeline)} src_types={sorted(src_types)}",
                )

                cs_act = body_rich.get("cross_service_activity") or []
                cs_services = {item.get("service") for item in cs_act}
                _assert(
                    {"auth-gateway", "orders-service", "payments-service", "inventory-service"}.issubset(cs_services),
                    "Cross-service activity preserves attributed services",
                    f"services={sorted(cs_services)}",
                )

                inv_sum = body_rich.get("investigation_summary") or {}
                dumped_rich = json.dumps(body_rich)
                _assert(
                    all(
                        isinstance(inv_sum.get(k), list)
                        for k in (
                            "observed_facts",
                            "statistical_signals",
                            "investigation_hypotheses",
                            "evidence_gaps",
                            "recommended_checks",
                        )
                    )
                    and inv_sum.get("is_causal_proof") is False
                    and inv_sum.get("disclaimer") == incident_store.ADVISORY_DISCLAIMER
                    and body_rich.get("is_causal_proof") is False
                    and body_rich.get("advisory_disclaimer") == incident_store.ADVISORY_DISCLAIMER
                    and body_rich.get("storage_mode") == "sqlite"
                    and "req-trace-stage335-001" not in dumped_rich
                    and "SECRET_SIBLING_RCA_ALPHA" not in dumped_rich
                    and "SECRET_SIBLING_ACTION_ALPHA" not in dumped_rich,
                    "Investigation summary categories, non-causal flags, advisory disclaimer, metadata, and redaction preserved",
                    f"summary_keys={sorted(inv_sum.keys())}",
                )

        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Group E: Privacy, Read-Only Safety & Engine Safeguards (M1-M3, L1-L3)
# ---------------------------------------------------------------------------

def test_group_e_safety_privacy_and_engine_safeguards() -> None:
    print("\n[Group E] Privacy, Read-Only Safety & M1-M3 / L1-L3 Safeguards")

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

                now_ts = datetime.now(timezone.utc)
                base_ts = now_ts - timedelta(minutes=15)
                secret_req = "req-ultra-sensitive-9988"
                secret_trace = "trace-sensitive-4455"

                with SessionLocal() as sess:
                    # Target + siblings + M1/M2/L1/L2 cases
                    _seed_incident(
                        sess,
                        incident_id="INC-SAFE-TARG",
                        timestamp_utc=base_ts,
                        path="/orders/",
                        status_code=500,
                        severity="Critical",
                        rca_summary="TARGET_RCA_PRIVATE_DO_NOT_ECHO",
                        response_action="TARGET_ACTION_PRIVATE_DO_NOT_ECHO",
                        request_id=secret_req,
                        event_desc=f"Detected error for request_id={secret_req} trace_id={secret_trace}",
                    )
                    # M2: Deterministic sibling OUTSIDE window (-120m) -> MUST be included
                    _seed_incident(
                        sess,
                        incident_id="INC-M2-OUT-DET",
                        timestamp_utc=base_ts - timedelta(minutes=120),
                        path="/payments/",
                        status_code=502,
                        severity="High",
                        rca_summary="SIBLING_RCA_OUT_DET_SECRET",
                        response_action="SIBLING_ACTION_OUT_DET_SECRET",
                        request_id=secret_req,
                    )
                    # M2: Heuristic sibling OUTSIDE window (-120m) -> MUST NOT be included
                    _seed_incident(
                        sess,
                        incident_id="INC-M2-OUT-HEUR",
                        timestamp_utc=base_ts - timedelta(minutes=120),
                        path="/orders/",
                        status_code=500,
                        severity="Critical",
                        rca_summary="SIBLING_RCA_OUT_HEUR_SECRET",
                        response_action="SIBLING_ACTION_OUT_HEUR_SECRET",
                    )

                    # L2: Shared log referenced heuristically by target AND matching secret_req
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-L2-DEDUP",
                        timestamp_utc=base_ts + timedelta(seconds=5),
                        service="billing-service",
                        path="/billing/",
                        status_code=500,
                        severity="ERROR",
                        message=f"Billing error {secret_req} trace_id={secret_trace}",
                        request_id=secret_req,
                        link_incident_id="INC-SAFE-TARG",
                        correlation_type="same_endpoint_window",
                        correlation_score=0.65,
                    )
                    # L1: Future-dated trace & correlated log -> MUST be excluded
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-L1-FUTURE",
                        timestamp_utc=now_ts + timedelta(minutes=30),
                        service="future-service",
                        path="/future/",
                        status_code=500,
                        severity="ERROR",
                        message="Future log must never appear",
                        request_id=secret_req,
                        link_incident_id="INC-SAFE-TARG",
                        correlation_type="exact_request_id",
                        correlation_score=1.0,
                    )
                    sess.commit()

                    counts_before = _snapshot_table_counts(sess)

                st_safe, body_safe, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-SAFE-TARG/investigation",
                    params={"window_minutes": 10, "related_limit": 20, "timeline_limit": 50},
                    headers=hdr,
                )

                with SessionLocal() as sess:
                    counts_after = _snapshot_table_counts(sess)

                _assert(
                    counts_before == counts_after,
                    "Read-only guarantee: GET investigation performs zero DB writes",
                    f"before={counts_before} after={counts_after}",
                )

                dumped_safe = json.dumps(body_safe)
                _assert(
                    st_safe == 200
                    and secret_req not in dumped_safe
                    and secret_trace not in dumped_safe
                    and "SIBLING_RCA_OUT_DET_SECRET" not in dumped_safe
                    and "SIBLING_ACTION_OUT_DET_SECRET" not in dumped_safe
                    and "TARGET_RCA_PRIVATE_DO_NOT_ECHO" not in dumped_safe
                    and "TARGET_ACTION_PRIVATE_DO_NOT_ECHO" not in dumped_safe,
                    "Redacts raw request/trace IDs and never exposes sibling RCA/actions or private notes",
                )

                rel_safe_ids = {r.get("incident_id") for r in (body_safe.get("related_incidents") or [])}
                _assert(
                    "INC-M2-OUT-DET" in rel_safe_ids and "INC-M2-OUT-HEUR" not in rel_safe_ids,
                    "M2 safeguard via HTTP: outside-window exact_request_id included; outside-window heuristic excluded",
                    f"rel_safe_ids={sorted(rel_safe_ids)}",
                )

                tl_safe = body_safe.get("timeline") or []
                l2_entries = [item for item in tl_safe if item.get("item_id") == "LOG-L2-DEDUP"]
                l1_entries = [item for item in tl_safe if item.get("item_id") == "LOG-L1-FUTURE"]
                _assert(
                    len(l2_entries) == 1
                    and l2_entries[0].get("correlation_type") == "exact_request_id"
                    and l2_entries[0].get("is_heuristic") is False
                    and len(l1_entries) == 0,
                    "L1 & L2 via HTTP: future logs excluded and shadowed heuristic log replaced once by exact_request_id",
                    f"l2={l2_entries} l1={l1_entries}",
                )

                # L1 truncation propagation via timeline_limit=1
                st_trunc, body_trunc, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-SAFE-TARG/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 1},
                    headers=hdr,
                )
                trunc_gaps = " ".join((body_trunc.get("investigation_summary") or {}).get("evidence_gaps") or [])
                _assert(
                    st_trunc == 200
                    and body_trunc.get("partial_coverage") is True
                    and ("truncated" in trunc_gaps.lower() or "limit" in trunc_gaps.lower()),
                    "L1 truncation via HTTP propagates partial_coverage=True and evidence_gaps disclosure",
                    f"partial={body_trunc.get('partial_coverage')} gaps={trunc_gaps}",
                )

                # M1: Strict 200-candidate cap via HTTP
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-M1-TARG",
                        timestamp_utc=base_ts,
                        path="/m1-cap/",
                    )
                    for idx in range(205):
                        _seed_incident(
                            sess,
                            incident_id=f"INC-M1-SIB-{idx:03d}",
                            timestamp_utc=base_ts - timedelta(seconds=idx + 1),
                            path="/m1-cap/",
                            status_code=500,
                        )
                    sess.commit()

                st_m1, body_m1, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-M1-TARG/investigation",
                    params={"window_minutes": 30, "related_limit": 20, "timeline_limit": 50},
                    headers=hdr,
                )
                m1_gaps = " ".join((body_m1.get("investigation_summary") or {}).get("evidence_gaps") or [])
                _assert(
                    st_m1 == 200
                    and body_m1.get("partial_coverage") is True
                    and (body_m1.get("window") or {}).get("candidate_limit") == 200
                    and "200" in m1_gaps,
                    "M1 via HTTP enforces 200-candidate cap, sets partial_coverage=True, and discloses overflow gap",
                    f"partial={body_m1.get('partial_coverage')} gaps={m1_gaps}",
                )

                # M3 & L3: memory_fallback truthfulness via HTTP
                fb_req = "req-fb-unverified-5566"
                with incident_store._fallback_lock:
                    incident_store._fallback_history.clear()
                    incident_store._fallback_history.append(
                        {
                            "incident_id": "INC-FB-HTTP-01",
                            "timestamp_utc": (now_ts - timedelta(minutes=2)).isoformat(),
                            "severity": "High",
                            "status": "Open",
                            "path": "/fallback/",
                            "status_code": 503,
                            "response_time_ms": 1500.0,
                            "reconstruction_error": 0.08,
                            "threshold": 0.02,
                            "top_contributing_features": [
                                {"rank": 1, "feature": "status_code", "reconstruction_error": 0.08}
                            ],
                            "request_id": fb_req,
                        }
                    )

                with incident_store._db_lock:
                    prev_init = incident_store._tables_initialized
                    incident_store._tables_initialized = False
                try:
                    st_fb, body_fb, _ = await _asgi_request(
                        "GET", "/aiops/incidents/INC-FB-HTTP-01/investigation", headers=hdr
                    )
                finally:
                    with incident_store._db_lock:
                        incident_store._tables_initialized = prev_init

                fb_gaps = " ".join((body_fb.get("investigation_summary") or {}).get("evidence_gaps") or [])
                fb_dumped = json.dumps(body_fb)
                _assert(
                    st_fb == 200
                    and body_fb.get("storage_mode") == "memory_fallback"
                    and body_fb.get("partial_coverage") is True
                    and body_fb.get("service_attribution_available") is False
                    and body_fb.get("fallback_capacity") == incident_store.MAX_INCIDENTS
                    and body_fb.get("is_causal_proof") is False
                    and str(incident_store.MAX_INCIDENTS) in fb_gaps
                    and "unverified" in fb_gaps.lower()
                    and fb_req not in fb_dumped,
                    "M3 & L3 via HTTP: memory_fallback discloses dynamic capacity & unverified request_id without leaking raw ID",
                    f"mode={body_fb.get('storage_mode')} cap={body_fb.get('fallback_capacity')}",
                )

                # Multi-incident memory_fallback: heuristic scoring only + SQL-error -> memory_fallback 200 degradation
                with incident_store._fallback_lock:
                    incident_store._fallback_history.append(
                        {
                            "incident_id": "INC-FB-SIB-IN",
                            "timestamp_utc": (now_ts - timedelta(minutes=3)).isoformat(),
                            "severity": "High",
                            "status": "Open",
                            "path": "/fallback/",
                            "status_code": 500,
                            "response_time_ms": 1200.0,
                            "reconstruction_error": 0.07,
                            "threshold": 0.02,
                            "top_contributing_features": [
                                {"rank": 1, "feature": "status_code", "reconstruction_error": 0.07}
                            ],
                            "request_id": fb_req,
                        }
                    )
                    incident_store._fallback_history.append(
                        {
                            "incident_id": "INC-FB-SIB-OUT",
                            "timestamp_utc": (now_ts - timedelta(minutes=90)).isoformat(),
                            "severity": "Critical",
                            "status": "Open",
                            "path": "/fallback/",
                            "status_code": 500,
                            "response_time_ms": 1800.0,
                            "reconstruction_error": 0.09,
                            "threshold": 0.02,
                            "top_contributing_features": [
                                {"rank": 1, "feature": "status_code", "reconstruction_error": 0.09}
                            ],
                            "request_id": fb_req,
                        }
                    )

                with incident_store._db_lock:
                    saved_session_factory = incident_store._SessionLocal
                    def _failing_session():
                        raise SQLAlchemyError("Simulated SQL outage during fallback check")
                    incident_store._SessionLocal = _failing_session
                try:
                    st_fb_deg, body_fb_deg, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/INC-FB-HTTP-01/investigation",
                        params={"window_minutes": 15},
                        headers=hdr,
                    )
                finally:
                    with incident_store._db_lock:
                        incident_store._SessionLocal = saved_session_factory

                fb_deg_rel = body_fb_deg.get("related_incidents") or []
                fb_deg_ids = [item.get("incident_id") for item in fb_deg_rel]
                _assert(
                    st_fb_deg == 200
                    and body_fb_deg.get("storage_mode") == "memory_fallback"
                    and body_fb_deg.get("service_attribution_available") is False
                    and fb_deg_ids == ["INC-FB-SIB-IN"]
                    and fb_deg_rel[0].get("is_heuristic") is True
                    and fb_deg_rel[0].get("relationship_type") == "endpoint_time_window",
                    "SQL error degrades to HTTP 200 memory_fallback when target exists in fallback without fabricating exact_request_id",
                    f"status={st_fb_deg} rel={fb_deg_rel}",
                )

                # Timeline bound regression: future/invalid correlated records must NOT consume timeline_limit
                tl_base_ts = now_ts - timedelta(hours=6)
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-TL-FUT-01",
                        timestamp_utc=tl_base_ts,
                        path="/tl-bound/",
                    )
                    # Seed 3 higher-scored future logs + 3 lower-scored valid older logs
                    for idx in range(3):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TL-FUT-{idx}",
                            timestamp_utc=now_ts + timedelta(minutes=10 + idx),
                            service="future-svc",
                            path="/tl-bound/",
                            severity="ERROR",
                            message=f"Future correlated log {idx}",
                            link_incident_id="INC-TL-FUT-01",
                            correlation_type="endpoint_time_window",
                            correlation_score=0.95,
                        )
                    for idx in range(3):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TL-VAL-{idx}",
                            timestamp_utc=tl_base_ts - timedelta(seconds=30 - idx * 5),
                            service="valid-svc",
                            path="/tl-bound/",
                            severity="ERROR",
                            message=f"Valid older correlated log {idx}",
                            link_incident_id="INC-TL-FUT-01",
                            correlation_type="endpoint_time_window",
                            correlation_score=0.65,
                        )
                    # Also seed an invalid raw timestamp string that passes SQL string <= comparison
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-TL-CORRUPT-0",
                        timestamp_utc=tl_base_ts - timedelta(seconds=1),
                        service="corrupt-svc",
                        path="/tl-bound/",
                        severity="ERROR",
                        message="Corrupt timestamp string log",
                        link_incident_id="INC-TL-FUT-01",
                        correlation_type="endpoint_time_window",
                        correlation_score=0.99,
                    )
                    sess.execute(
                        text("UPDATE aiops_logs SET timestamp_utc = '0000-invalid-ts' WHERE log_id = 'LOG-TL-CORRUPT-0'")
                    )
                    sess.commit()

                st_tl_bnd, body_tl_bnd, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-TL-FUT-01/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 2},
                    headers=hdr,
                )
                bnd_items = [
                    item.get("item_id")
                    for item in (body_tl_bnd.get("timeline") or [])
                    if item.get("source_type") == "correlated_log"
                ]
                bnd_gaps = " ".join((body_tl_bnd.get("investigation_summary") or {}).get("evidence_gaps") or [])
                _assert(
                    st_tl_bnd == 200
                    and (body_tl_bnd.get("summary") or {}).get("correlated_logs_count") == 2
                    and bnd_items == ["LOG-TL-VAL-1", "LOG-TL-VAL-2"]
                    and body_tl_bnd.get("partial_coverage") is True
                    and "Persisted correlated logs exceeded the timeline limit" in bnd_gaps
                    and all(not str(x).startswith("LOG-TL-FUT") for x in bnd_items)
                    and "LOG-TL-CORRUPT-0" not in json.dumps(body_tl_bnd),
                    "Future and invalid correlated logs are excluded without consuming valid timeline_limit (2 valid older logs returned + truncation reported)",
                    f"count={(body_tl_bnd.get('summary') or {}).get('correlated_logs_count')} items={bnd_items}",
                )

                # Non-truncated boundary: 2 future + 2 valid logs with timeline_limit=2 -> no false truncation
                tl_exact_ts = now_ts - timedelta(hours=12)
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-TL-EXACT-02",
                        timestamp_utc=tl_exact_ts,
                        path="/tl-exact/",
                    )
                    for idx in range(2):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-EX-FUT-{idx}",
                            timestamp_utc=now_ts + timedelta(minutes=5 + idx),
                            service="future-svc",
                            path="/tl-exact/",
                            message="Future log",
                            link_incident_id="INC-TL-EXACT-02",
                            correlation_type="endpoint_time_window",
                            correlation_score=0.95,
                        )
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-EX-VAL-{idx}",
                            timestamp_utc=tl_exact_ts - timedelta(seconds=10 - idx * 3),
                            service="valid-svc",
                            path="/tl-exact/",
                            message="Valid exact-fit log",
                            link_incident_id="INC-TL-EXACT-02",
                            correlation_type="endpoint_time_window",
                            correlation_score=0.65,
                        )
                    sess.commit()

                st_tl_ex, body_tl_ex, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-TL-EXACT-02/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 2},
                    headers=hdr,
                )
                ex_items = [
                    item.get("item_id")
                    for item in (body_tl_ex.get("timeline") or [])
                    if item.get("source_type") == "correlated_log"
                ]
                ex_gaps = " ".join((body_tl_ex.get("investigation_summary") or {}).get("evidence_gaps") or [])
                _assert(
                    st_tl_ex == 200
                    and (body_tl_ex.get("summary") or {}).get("correlated_logs_count") == 2
                    and ex_items == ["LOG-EX-VAL-0", "LOG-EX-VAL-1"]
                    and "Persisted correlated logs exceeded" not in ex_gaps,
                    "Exact-fit 2 valid logs behind 2 future logs return both valid logs without false correlated-log truncation",
                    f"items={ex_items} gaps={ex_gaps}",
                )

                # Trace chunking regression: malformed SQLite + future trace rows must NOT consume timeline_limit
                tr_base_ts = now_ts - timedelta(hours=8)
                tr_req = "req-trace-remed-01"
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-TR-FUT-01",
                        timestamp_utc=tr_base_ts,
                        path="/tr-bound/",
                        request_id=tr_req,
                    )
                    for idx in range(2):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR-CORRUPT-{idx}",
                            timestamp_utc=tr_base_ts - timedelta(minutes=2 + idx),
                            service="corrupt-trace-svc",
                            path="/tr-bound/",
                            severity="ERROR",
                            message=f"Corrupt trace timestamp {idx}",
                            request_id=tr_req,
                        )
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR-FUT-{idx}",
                            timestamp_utc=now_ts + timedelta(minutes=10 + idx),
                            service="future-trace-svc",
                            path="/tr-bound/",
                            severity="ERROR",
                            message=f"Future trace log {idx}",
                            request_id=tr_req,
                        )
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR-VAL-{idx}",
                            timestamp_utc=tr_base_ts - timedelta(seconds=20 - idx * 10),
                            service="valid-trace-svc",
                            path="/tr-bound/",
                            severity="ERROR",
                            message=f"Valid trace log {idx}",
                            request_id=tr_req,
                        )
                    sess.execute(
                        text(
                            "UPDATE aiops_logs SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE log_id IN ('LOG-TR-CORRUPT-0', 'LOG-TR-CORRUPT-1')"
                        )
                    )
                    sess.commit()

                st_tr_fit, body_tr_fit, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-TR-FUT-01/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 2},
                    headers=hdr,
                )
                tr_fit_items = [
                    item.get("item_id")
                    for item in (body_tr_fit.get("timeline") or [])
                    if item.get("source_type") == "trace_log"
                ]
                tr_fit_ts = [
                    datetime.fromisoformat(item["timestamp_utc"])
                    for item in (body_tr_fit.get("timeline") or [])
                ]
                tr_fit_gaps = " ".join(
                    (body_tr_fit.get("investigation_summary") or {}).get("evidence_gaps") or []
                )
                _assert(
                    st_tr_fit == 200
                    and (body_tr_fit.get("summary") or {}).get("trace_logs_count") == 2
                    and tr_fit_items == ["LOG-TR-VAL-0", "LOG-TR-VAL-1"]
                    and tr_fit_ts == sorted(tr_fit_ts)
                    and "Cross-service request trace logs exceeded" not in tr_fit_gaps
                    and "LOG-TR-CORRUPT" not in json.dumps(body_tr_fit)
                    and "LOG-TR-FUT" not in json.dumps(body_tr_fit),
                    "Malformed and future trace logs are excluded without consuming timeline_limit or displacing valid traces",
                    f"status={st_tr_fit} count={(body_tr_fit.get('summary') or {}).get('trace_logs_count')} items={tr_fit_items}",
                )

                # Trace overflow behind malformed/future rows: genuine truncation reported with deterministic ordering
                tr_over_ts = now_ts - timedelta(hours=9)
                tr_over_req = "req-trace-over-02"
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-TR-OVER-02",
                        timestamp_utc=tr_over_ts,
                        path="/tr-over/",
                        request_id=tr_over_req,
                    )
                    for idx in range(2):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR2-CORRUPT-{idx}",
                            timestamp_utc=tr_over_ts - timedelta(minutes=5 + idx),
                            service="corrupt-trace-svc",
                            path="/tr-over/",
                            severity="ERROR",
                            message=f"Corrupt trace overflow {idx}",
                            request_id=tr_over_req,
                        )
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR2-FUT-{idx}",
                            timestamp_utc=now_ts + timedelta(minutes=20 + idx),
                            service="future-trace-svc",
                            path="/tr-over/",
                            severity="ERROR",
                            message=f"Future trace overflow {idx}",
                            request_id=tr_over_req,
                        )
                    for idx in range(3):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR2-VAL-{idx}",
                            timestamp_utc=tr_over_ts - timedelta(seconds=30 - idx * 8),
                            service="valid-trace-svc",
                            path="/tr-over/",
                            severity="ERROR",
                            message=f"Valid trace overflow {idx}",
                            request_id=tr_over_req,
                        )
                    sess.execute(
                        text(
                            "UPDATE aiops_logs SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE log_id IN ('LOG-TR2-CORRUPT-0', 'LOG-TR2-CORRUPT-1')"
                        )
                    )
                    sess.commit()

                st_tr_over, body_tr_over, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-TR-OVER-02/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 2},
                    headers=hdr,
                )
                tr_over_items = [
                    item.get("item_id")
                    for item in (body_tr_over.get("timeline") or [])
                    if item.get("source_type") == "trace_log"
                ]
                tr_over_gaps = " ".join(
                    (body_tr_over.get("investigation_summary") or {}).get("evidence_gaps") or []
                )
                _assert(
                    st_tr_over == 200
                    and (body_tr_over.get("summary") or {}).get("trace_logs_count") == 2
                    and tr_over_items == ["LOG-TR2-VAL-0", "LOG-TR2-VAL-1"]
                    and body_tr_over.get("partial_coverage") is True
                    and "Cross-service request trace logs exceeded the timeline limit" in tr_over_gaps,
                    "Trace chunking reports partial_coverage and deterministic earliest valid traces on genuine overflow",
                    f"status={st_tr_over} items={tr_over_items} gaps={tr_over_gaps}",
                )

                # Trace bounded scan cap: stops cleanly at MAX_INVESTIGATION_CANDIDATES (200) and reports partial_coverage
                tr_cap_ts = now_ts - timedelta(hours=11)
                tr_cap_req = "req-trace-cap-03"
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-TR-CAP-03",
                        timestamp_utc=tr_cap_ts,
                        path="/tr-cap/",
                        request_id=tr_cap_req,
                    )
                    for idx in range(200):
                        _seed_log_and_optional_link(
                            sess,
                            log_id=f"LOG-TR3-BAD-{idx:03d}",
                            timestamp_utc=tr_cap_ts - timedelta(seconds=10),
                            service="corrupt-cap-svc",
                            path="/tr-cap/",
                            severity="ERROR",
                            message=f"Corrupt cap trace {idx}",
                            request_id=tr_cap_req,
                        )
                    _seed_log_and_optional_link(
                        sess,
                        log_id="LOG-TR3-AFTER-CAP",
                        timestamp_utc=tr_cap_ts - timedelta(seconds=1),
                        service="valid-cap-svc",
                        path="/tr-cap/",
                        severity="ERROR",
                        message="Valid trace beyond scan cap",
                        request_id=tr_cap_req,
                    )
                    sess.execute(
                        text(
                            "UPDATE aiops_logs SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE log_id LIKE 'LOG-TR3-BAD-%'"
                        )
                    )
                    sess.commit()

                st_tr_cap, body_tr_cap, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-TR-CAP-03/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 2},
                    headers=hdr,
                )
                tr_cap_gaps = " ".join(
                    (body_tr_cap.get("investigation_summary") or {}).get("evidence_gaps") or []
                )
                _assert(
                    st_tr_cap == 200
                    and body_tr_cap.get("partial_coverage") is True
                    and (body_tr_cap.get("window") or {}).get("candidate_limit") == 200
                    and "200" in tr_cap_gaps,
                    "Trace scan enforces MAX_INVESTIGATION_CANDIDATES=200 cap and discloses partial_coverage",
                    f"status={st_tr_cap} partial={body_tr_cap.get('partial_coverage')} gaps={tr_cap_gaps}",
                )

                # Additional incident retrieval (extra_rows) regression: malformed SQLite timestamp must NOT raise ValueError/400
                ex_base_ts = now_ts - timedelta(hours=10)
                ex_req = "req-extra-corrupt-01"
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-EXTRA-TARG-01",
                        timestamp_utc=ex_base_ts,
                        path="/extra-test/",
                        request_id=ex_req,
                    )
                    _seed_incident(
                        sess,
                        incident_id="INC-EXTRA-CORRUPT-0",
                        timestamp_utc=ex_base_ts - timedelta(hours=4),
                        path="/billing/",
                        status_code=500,
                        severity="Critical",
                        request_id=ex_req,
                    )
                    _seed_incident(
                        sess,
                        incident_id="INC-EXTRA-VALID-0",
                        timestamp_utc=ex_base_ts - timedelta(hours=3),
                        path="/payments/",
                        status_code=502,
                        severity="High",
                        request_id=ex_req,
                    )
                    _seed_incident(
                        sess,
                        incident_id="INC-EXTRA-WIN-0",
                        timestamp_utc=ex_base_ts - timedelta(seconds=30),
                        path="/extra-test/",
                        status_code=500,
                        severity="High",
                    )
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-ts' "
                            "WHERE incident_id = 'INC-EXTRA-CORRUPT-0'"
                        )
                    )
                    sess.commit()

                st_extra, body_extra, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-EXTRA-TARG-01/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 20},
                    headers=hdr,
                )
                extra_rel_ids = [
                    r.get("incident_id") for r in (body_extra.get("related_incidents") or [])
                ]
                extra_tl_ts = [
                    datetime.fromisoformat(item["timestamp_utc"])
                    for item in (body_extra.get("timeline") or [])
                ]
                _assert(
                    st_extra == 200
                    and extra_rel_ids == ["INC-EXTRA-VALID-0", "INC-EXTRA-WIN-0"]
                    and extra_tl_ts == sorted(extra_tl_ts)
                    and (body_extra.get("window") or {}).get("candidate_limit") == 200
                    and "INC-EXTRA-CORRUPT-0" not in json.dumps(body_extra),
                    "Malformed SQLite timestamp in extra_rows is excluded cleanly while preserving valid siblings and ordering",
                    f"status={st_extra} rel_ids={extra_rel_ids}",
                )

                # Test A: Corrupted target SQLite timestamp -> HTTP 503 (never 400/500 or memory_fallback)
                tgt_bad_ts = now_ts - timedelta(hours=7)
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-TGT-CORRUPT-01",
                        timestamp_utc=tgt_bad_ts,
                        path="/corrupt-target/",
                    )
                    sess.execute(
                        text(
                            "UPDATE aiops_incidents SET timestamp_utc = '0000-invalid-target-ts' "
                            "WHERE incident_id = 'INC-TGT-CORRUPT-01'"
                        )
                    )
                    sess.commit()

                with incident_store._fallback_lock:
                    prior_fb_snapshot = copy.deepcopy(list(incident_store._fallback_history))
                    incident_store._fallback_history.append(
                        {
                            "incident_id": "INC-TGT-CORRUPT-01",
                            "timestamp_utc": tgt_bad_ts.isoformat(),
                            "severity": "High",
                            "status": "Open",
                            "path": "/corrupt-target/",
                            "status_code": 500,
                            "response_time_ms": 1200.0,
                            "reconstruction_error": 0.088,
                            "threshold": 0.022,
                            "top_contributing_features": [],
                        }
                    )
                try:
                    st_bad_tgt, body_bad_tgt, _ = await _asgi_request(
                        "GET",
                        "/aiops/incidents/INC-TGT-CORRUPT-01/investigation",
                        headers=hdr,
                    )
                finally:
                    with incident_store._fallback_lock:
                        incident_store._fallback_history.clear()
                        incident_store._fallback_history.extend(prior_fb_snapshot)

                dumped_bad_tgt = json.dumps(body_bad_tgt)
                _assert(
                    st_bad_tgt == 503
                    and st_bad_tgt not in (400, 500)
                    and "timestamp_utc" in str(body_bad_tgt.get("detail", ""))
                    and "storage_mode" not in body_bad_tgt
                    and "memory_fallback" not in dumped_bad_tgt,
                    "Corrupted SQLite target timestamp returns HTTP 503 (not 400/500) without triggering memory_fallback",
                    f"status={st_bad_tgt} body={body_bad_tgt}",
                )

                # M2: GET /aiops/incidents/{incident_id} also fails closed cleanly (503, not 400/500)
                st_det_bad_tgt, body_det_bad_tgt, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-TGT-CORRUPT-01",
                    headers=hdr,
                )
                dumped_det_bad_tgt = json.dumps(body_det_bad_tgt)
                _assert(
                    st_det_bad_tgt == 503
                    and st_det_bad_tgt not in (400, 500)
                    and "timestamp_utc" in str(body_det_bad_tgt.get("detail", ""))
                    and "memory_fallback" not in dumped_det_bad_tgt,
                    "GET /aiops/incidents/{id} returns HTTP 503 (not 400/500) on corrupted SQLite target timestamp",
                    f"status={st_det_bad_tgt} body={body_det_bad_tgt}",
                )

                # Test B: Corrupted lifecycle event SQLite timestamp -> HTTP 200, invalid event excluded, valid events kept & ordered
                evt_base_ts = now_ts - timedelta(hours=6)
                with SessionLocal() as sess:
                    _seed_incident(
                        sess,
                        incident_id="INC-CORRUPT-EV01",
                        timestamp_utc=evt_base_ts,
                        path="/corrupt-event/",
                        status="Acknowledged",
                    )
                    sess.add(
                        AiopsIncidentEvent(
                            event_id="EVT-CORRUPT-BAD1",
                            incident_id="INC-CORRUPT-EV01",
                            event_type="status_changed",
                            previous_status="Open",
                            new_status="Acknowledged",
                            event_timestamp=evt_base_ts + timedelta(seconds=10),
                            description="Corrupt event description MUST NOT appear",
                        )
                    )
                    sess.add(
                        AiopsIncidentEvent(
                            event_id="EVT-CORRUPT-OK01",
                            incident_id="INC-CORRUPT-EV01",
                            event_type="triage_updated",
                            previous_status="Acknowledged",
                            new_status="Acknowledged",
                            event_timestamp=evt_base_ts + timedelta(seconds=30),
                            description="Valid triage note update",
                        )
                    )
                    sess.flush()
                    sess.execute(
                        text(
                            "UPDATE aiops_incident_events SET event_timestamp = '0000-invalid-event-ts' "
                            "WHERE event_id = 'EVT-CORRUPT-BAD1'"
                        )
                    )
                    sess.commit()

                st_bad_evt, body_bad_evt, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-CORRUPT-EV01/investigation",
                    params={"window_minutes": 10, "related_limit": 10, "timeline_limit": 20},
                    headers=hdr,
                )
                bad_evt_tl = body_bad_evt.get("timeline") or []
                bad_evt_ids = [item.get("item_id") for item in bad_evt_tl]
                bad_evt_ts = [
                    datetime.fromisoformat(item["timestamp_utc"])
                    for item in bad_evt_tl
                ]
                bad_evt_facts = " ".join(
                    (body_bad_evt.get("investigation_summary") or {}).get("observed_facts") or []
                )
                dumped_bad_evt = json.dumps(body_bad_evt)
                _assert(
                    st_bad_evt == 200
                    and "EVT-CORRUPT-BAD1" not in bad_evt_ids
                    and "EVT-CORRUPT-BAD1" not in dumped_bad_evt
                    and "Corrupt event description MUST NOT appear" not in dumped_bad_evt
                    and "EVT-CORRUPT-EV01" in bad_evt_ids
                    and "EVT-CORRUPT-OK01" in bad_evt_ids
                    and bad_evt_ts == sorted(bad_evt_ts)
                    and "2 recorded lifecycle event(s)" in bad_evt_facts,
                    "Corrupted SQLite lifecycle event timestamp returns HTTP 200, excludes bad event, preserves valid events & order",
                    f"status={st_bad_evt} tl_ids={bad_evt_ids} facts={bad_evt_facts}",
                )

                # M2: GET /aiops/incidents/{incident_id} also skips malformed event timestamps & preserves valid events
                st_det_bad_evt, body_det_bad_evt, _ = await _asgi_request(
                    "GET",
                    "/aiops/incidents/INC-CORRUPT-EV01",
                    headers=hdr,
                )
                det_events = ((body_det_bad_evt.get("incident") or {}).get("events")) or []
                det_event_ids = [ev.get("event_id") for ev in det_events]
                dumped_det_bad_evt = json.dumps(body_det_bad_evt)
                _assert(
                    st_det_bad_evt == 200
                    and "EVT-CORRUPT-BAD1" not in det_event_ids
                    and "Corrupt event description MUST NOT appear" not in dumped_det_bad_evt
                    and "EVT-CORRUPT-OK01" in det_event_ids
                    and len(det_events) == 2,
                    "GET /aiops/incidents/{id} skips corrupted lifecycle event timestamp and keeps valid events",
                    f"status={st_det_bad_evt} event_ids={det_event_ids}",
                )

        asyncio.run(_run())


def main() -> int:
    print("=== Explainable-AIOps Stage 3.3.5B Isolated Investigation API Tests ===")
    test_group_a_route_registration_and_coexistence()
    test_group_b_authentication_and_rbac()
    test_group_c_parameters_validation_and_errors()
    test_group_d_investigation_response_contract()
    test_group_e_safety_privacy_and_engine_safeguards()

    print(f"\n=== Summary: {_passed} passed, {_failed} failed ===")
    if _failed > 0:
        print("Failed assertions:")
        for item in _failed_names:
            print(f"  - {item}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
