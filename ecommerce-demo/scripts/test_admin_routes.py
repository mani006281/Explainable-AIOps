"""
ecommerce-demo/scripts/test_admin_routes.py
=========================================
Stage 2.3 isolated SQLite & ASGI integration tests for administrator user
management, password change/reset, INGESTOR API-key provisioning/revocation,
and read-only administrative audit-log routes in `ecommerce-demo/app/admin_routes.py`.

Safety:
* Uses ONLY isolated temporary file-backed SQLite (WAL + NullPool + BEGIN IMMEDIATE).
* Binds auth, incident_store, log_ingestion, and log_anomaly_pipeline stores to
  the isolated SQLite engine and restores all global state in `finally`.
* NEVER connects to, queries, or executes migrations against `ecommerce_db`.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import sys
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from sqlalchemy import create_engine, event
from sqlalchemy.pool import NullPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.admin_routes as admin_routes
import app.anomaly_detection as anomaly_detection
import app.auth as auth
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
from app.incident_models import AiopsIncident, AiopsIncidentEvent
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []

_TEST_SECRET = "stage-2-3-admin-routes-integration-test-secret-32+"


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


_env_depth = 0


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
            raise RuntimeError(
                "FAIL-CLOSED TEST GUARD: Blocked connection attempt to default PostgreSQL engine."
            )

        pg_guard = _block_default_pg_connect

        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage_2_3_")
        db_file = Path(tmpdir.name) / "admin_routes_test.db"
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


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage() + " " + str(getattr(record, "context", None)))


async def _asgi_request(
    target_app: FastAPI,
    method: str,
    path: str,
    *,
    query_string: str = "",
    json_body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict | list, dict[str, str]]:
    raw_headers = [(b"host", b"testserver")]
    body_bytes = b""
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        raw_headers.append((b"content-type", b"application/json"))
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
        "query_string": query_string.encode("latin-1"),
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent_body = False

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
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

    await target_app(scope, receive, send)
    raw = b"".join(resp_chunks)
    if not raw:
        parsed: dict | list = {}
    else:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            parsed = {"raw_text": raw.decode("utf-8", errors="replace")}
    return status_code, parsed, resp_headers


async def _login(username: str, password: str) -> str:
    st, body, _ = await _asgi_request(
        fastapi_app,
        "POST",
        "/aiops/auth/login",
        json_body={"username": username, "password": password},
    )
    if st != 200:
        raise AssertionError(f"Expected login 200 for {username}, got {st}: {body}")
    return body["access_token"]


def test_admin_routes_end_to_end() -> None:
    print("\n[1-20] Admin & password route RBAC, workflows, API keys, audit & safety")
    log_handler = _MemoryLogHandler()
    app_main.logger.addHandler(log_handler)
    auth.logger.addHandler(log_handler)
    captured_secrets: list[str] = [_TEST_SECRET]

    try:
        with _isolated_app_environment(), _isolated_env_vars(
            {
                "APP_ENV": "development",
                "AIOPS_AUTH_ENABLED": "true",
                "AIOPS_AUTH_SECRET": _TEST_SECRET,
                "AIOPS_AUTO_ANALYZE_LOGS": "false",
            }
        ):
            async def _run():
                async with fastapi_app.router.lifespan_context(fastapi_app):
                    admin1_pw = "RouteAdmin1!2026"
                    admin2_pw = "RouteAdmin2!2026"
                    analyst_pw = "RouteAnalyst!2026"
                    viewer_pw = "RouteViewer!2026"
                    captured_secrets.extend([admin1_pw, admin2_pw, analyst_pw, viewer_pw])

                    admin1 = auth.create_user("route_admin1", "Route Admin 1", admin1_pw, "ADMIN")
                    admin2 = auth.create_user("route_admin2", "Route Admin 2", admin2_pw, "ADMIN")
                    analyst = auth.create_user("route_analyst", "Route Analyst", analyst_pw, "ANALYST")
                    viewer = auth.create_user("route_viewer", "Route Viewer", viewer_pw, "VIEWER")
                    ingestor = auth.create_api_key("existing-ingestor", actor_id=admin1["user_id"], actor_role="ADMIN")
                    captured_secrets.append(ingestor["api_key"])

                    admin1_tok = await _login("route_admin1", admin1_pw)
                    admin2_tok = await _login("route_admin2", admin2_pw)
                    analyst_tok = await _login("route_analyst", analyst_pw)
                    viewer_tok = await _login("route_viewer", viewer_pw)
                    captured_secrets.extend([admin1_tok, admin2_tok, analyst_tok, viewer_tok])

                    admin1_hdr = {"Authorization": f"Bearer {admin1_tok}"}
                    admin2_hdr = {"Authorization": f"Bearer {admin2_tok}"}
                    analyst_hdr = {"Authorization": f"Bearer {analyst_tok}"}
                    viewer_hdr = {"Authorization": f"Bearer {viewer_tok}"}
                    ing_hdr = {"X-API-Key": ingestor["api_key"]}

                    # 1 & 2 & 17. Unauthenticated, INGESTOR, VIEWER, ANALYST rejected on ADMIN endpoints
                    admin_endpoints = (
                        ("GET", "/aiops/admin/users", None),
                        ("GET", f"/aiops/admin/users/{viewer['user_id']}", None),
                        ("POST", "/aiops/admin/users", {"username": "x_user", "display_name": "X", "password": "ValidPassword!1", "role": "VIEWER"}),
                        ("PATCH", f"/aiops/admin/users/{viewer['user_id']}", {"display_name": "X2"}),
                        ("PATCH", f"/aiops/admin/users/{viewer['user_id']}/role", {"role": "ANALYST"}),
                        ("PATCH", f"/aiops/admin/users/{viewer['user_id']}/status", {"is_active": False}),
                        ("POST", f"/aiops/admin/users/{viewer['user_id']}/password-reset", {"new_password": "ValidPassword!1"}),
                        ("GET", "/aiops/admin/api-keys", None),
                        ("POST", "/aiops/admin/api-keys", {"name": "blocked-key"}),
                        ("POST", f"/aiops/admin/api-keys/{ingestor['key_id']}/revoke", None),
                        ("GET", "/aiops/admin/audit-events", None),
                    )
                    for method, path, body in admin_endpoints:
                        st_anon, _, _ = await _asgi_request(fastapi_app, method, path, json_body=body)
                        st_ing, _, _ = await _asgi_request(fastapi_app, method, path, json_body=body, headers=ing_hdr)
                        st_view, _, _ = await _asgi_request(fastapi_app, method, path, json_body=body, headers=viewer_hdr)
                        st_anal, _, _ = await _asgi_request(fastapi_app, method, path, json_body=body, headers=analyst_hdr)
                        _assert(
                            st_anon == 401 and st_ing == 401 and st_view == 403 and st_anal == 403,
                            f"RBAC enforces {method} {path}: anon={st_anon}, ingestor={st_ing}, viewer={st_view}, analyst={st_anal}",
                        )

                    # Unauthenticated and INGESTOR rejected on self-service password change
                    st_pw_anon, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={"current_password": viewer_pw, "new_password": "NewViewerPass!2026"},
                    )
                    st_pw_ing, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={"current_password": viewer_pw, "new_password": "NewViewerPass!2026"},
                        headers=ing_hdr,
                    )
                    _assert(
                        st_pw_anon == 401 and st_pw_ing == 401,
                        "POST /aiops/auth/password rejects unauthenticated and INGESTOR requests (401)",
                    )

                    # Auth-disabled dev mode STILL enforces JWT authentication on admin & password routes
                    with _isolated_env_vars({"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTH_SECRET": _TEST_SECRET}):
                        st_dis_adm, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/admin/users")
                        st_dis_pw, _, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/auth/password",
                            json_body={"current_password": viewer_pw, "new_password": "NewViewerPass!2026"},
                        )
                        _assert(
                            st_dis_adm == 401 and st_dis_pw == 401,
                            "Admin & password routes stay enforced (401) even when AIOPS_AUTH_ENABLED=false",
                        )

                    # Auth-disabled with unset secret fails closed (503) on admin & password routes
                    with _isolated_env_vars({"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTH_SECRET": None}):
                        st_503_u, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/admin/users")
                        st_503_ak, _, _ = await _asgi_request(
                            fastapi_app, "POST", "/aiops/admin/api-keys", json_body={"name": "unauth-key"}
                        )
                        st_503_aud, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/admin/audit-events")
                        st_503_pw, _, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/auth/password",
                            json_body={"current_password": viewer_pw, "new_password": "NewViewerPass!2026"},
                        )
                        _assert(
                            st_503_u == 503 and st_503_ak == 503 and st_503_aud == 503 and st_503_pw == 503,
                            "Admin & password routes return 503 when AIOPS_AUTH_ENABLED=false and secret unset",
                        )

                    # 3. ADMIN lists and retrieves users (filters, pagination, no password_hash)
                    st_lu, body_lu, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/users", query_string="role=ADMIN&limit=10&offset=0", headers=admin1_hdr
                    )
                    _assert(
                        st_lu == 200
                        and body_lu.get("user_count") == 2
                        and all(u.get("role") == "ADMIN" and "password_hash" not in u for u in body_lu.get("users", [])),
                        "ADMIN GET /aiops/admin/users filters by role and never exposes password_hash",
                    )

                    st_gu, body_gu, _ = await _asgi_request(
                        fastapi_app, "GET", f"/aiops/admin/users/{analyst['user_id']}", headers=admin1_hdr
                    )
                    _assert(
                        st_gu == 200
                        and body_gu.get("user", {}).get("username") == "route_analyst"
                        and "password_hash" not in body_gu.get("user", {}),
                        "ADMIN GET /aiops/admin/users/{user_id} returns safe user record",
                    )

                    # 4. ADMIN creates user & updates profile (extra actor_id field rejected 422; duplicate username 409)
                    created_pw = "CreatedOperator!2026"
                    captured_secrets.append(created_pw)
                    st_extra, body_extra, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/admin/users",
                        json_body={
                            "username": "extra_field_op",
                            "display_name": "Extra Field",
                            "password": created_pw,
                            "role": "VIEWER",
                            "actor_id": "USR-spoofed",
                        },
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_extra == 422 and created_pw not in json.dumps(body_extra),
                        "Client-supplied actor_id rejected (422) without password echo on POST /aiops/admin/users",
                    )

                    # Short and oversized passwords rejected on user creation without password echo
                    for bad_create_pw, pw_desc in (("short", "short"), ("X" * 129, "oversized")):
                        st_bad_pw, body_bad_pw, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/admin/users",
                            json_body={
                                "username": f"badpw_{pw_desc}",
                                "display_name": "Bad Password User",
                                "password": bad_create_pw,
                                "role": "VIEWER",
                            },
                            headers=admin1_hdr,
                        )
                        _assert(
                            st_bad_pw == 400 and bad_create_pw not in json.dumps(body_bad_pw),
                            f"POST /aiops/admin/users rejects {pw_desc} password (400) without echo",
                        )

                    # StrictBool enforcement on POST /aiops/admin/users.is_active
                    for bad_bool in ("yes", "no", "true", "false", 0, 1):
                        st_bool_cu, _, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/admin/users",
                            json_body={
                                "username": "strict_bool_cu",
                                "display_name": "Strict Bool",
                                "password": created_pw,
                                "role": "VIEWER",
                                "is_active": bad_bool,
                            },
                            headers=admin1_hdr,
                        )
                        _assert(
                            st_bool_cu == 422,
                            f"POST /aiops/admin/users rejects non-boolean is_active={bad_bool!r} (422)",
                        )

                    st_cu_inact, body_cu_inact, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/admin/users",
                        json_body={
                            "username": "inactive_route_op",
                            "display_name": "Inactive Route Operator",
                            "password": created_pw,
                            "role": "VIEWER",
                            "is_active": False,
                        },
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_cu_inact == 201 and body_cu_inact.get("user", {}).get("is_active") is False,
                        "POST /aiops/admin/users accepts explicit JSON false for is_active",
                    )

                    st_cu, body_cu, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/admin/users",
                        json_body={
                            "username": "new_route_op",
                            "display_name": "New Route Operator",
                            "password": created_pw,
                            "role": "VIEWER",
                            "is_active": True,
                        },
                        headers=admin1_hdr,
                    )
                    new_op = body_cu.get("user", {})
                    _assert(
                        st_cu == 201
                        and new_op.get("username") == "new_route_op"
                        and new_op.get("role") == "VIEWER"
                        and "password_hash" not in new_op
                        and created_pw not in json.dumps(body_cu),
                        "ADMIN POST /aiops/admin/users creates operator (201) without password leakage",
                    )

                    st_dup, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/admin/users",
                        json_body={
                            "username": "new_route_op",
                            "display_name": "Dup",
                            "password": created_pw,
                            "role": "VIEWER",
                        },
                        headers=admin1_hdr,
                    )
                    _assert(st_dup == 409, "Duplicate username returns 409 Conflict")

                    st_pu, body_pu, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}",
                        json_body={"display_name": "Updated Route Operator"},
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_pu == 200 and body_pu.get("user", {}).get("display_name") == "Updated Route Operator",
                        "ADMIN PATCH /aiops/admin/users/{user_id} updates display_name",
                    )

                    # Empty, whitespace, oversized, and malformed display_name checks
                    st_ws_dn, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}",
                        json_body={"display_name": "   "},
                        headers=admin1_hdr,
                    )
                    st_empty_dn, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}",
                        json_body={"display_name": ""},
                        headers=admin1_hdr,
                    )
                    st_long_dn, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}",
                        json_body={"display_name": "D" * 129},
                        headers=admin1_hdr,
                    )
                    st_type_dn, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}",
                        json_body={"display_name": 12345},
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_ws_dn == 400
                        and st_empty_dn == 422
                        and st_long_dn == 422
                        and st_type_dn == 422,
                        f"Profile display_name rejects whitespace/empty/oversized/malformed ({st_ws_dn}/{st_empty_dn}/{st_long_dn}/{st_type_dn})",
                    )

                    # 5. ADMIN updates role, deactivates, & reactivates (deactivation invalidates old JWT permanently)
                    new_op_tok_v1 = await _login("new_route_op", created_pw)
                    captured_secrets.append(new_op_tok_v1)

                    st_ru, body_ru, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}/role",
                        json_body={"role": "ANALYST"},
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_ru == 200 and body_ru.get("user", {}).get("role") == "ANALYST",
                        "ADMIN PATCH /aiops/admin/users/{user_id}/role updates role",
                    )

                    st_deact, body_deact, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}/status",
                        json_body={"is_active": False},
                        headers=admin1_hdr,
                    )
                    st_me_deact, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/auth/me", headers={"Authorization": f"Bearer {new_op_tok_v1}"}
                    )
                    _assert(
                        st_deact == 200
                        and body_deact.get("user", {}).get("is_active") is False
                        and body_deact.get("user", {}).get("token_version") == 2
                        and st_me_deact == 401,
                        "Deactivation bumps token_version and invalidates active JWT (401)",
                    )

                    st_react, body_react, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}/status",
                        json_body={"is_active": True},
                        headers=admin1_hdr,
                    )
                    st_me_react_old, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/auth/me", headers={"Authorization": f"Bearer {new_op_tok_v1}"}
                    )
                    _assert(
                        st_react == 200
                        and body_react.get("user", {}).get("is_active") is True
                        and body_react.get("user", {}).get("token_version") == 2
                        and st_me_react_old == 401,
                        "Reactivation preserves token_version=2 and keeps pre-deactivation JWT invalid",
                    )

                    # Filter include_inactive=false
                    st_act_only, body_act_only, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{new_op['user_id']}/status",
                        json_body={"is_active": False},
                        headers=admin1_hdr,
                    )
                    st_li_false, body_li_false, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/admin/users",
                        query_string="include_inactive=false",
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_act_only == 200
                        and st_li_false == 200
                        and all(u["user_id"] != new_op["user_id"] for u in body_li_false.get("users", [])),
                        "GET /aiops/admin/users?include_inactive=false excludes inactive users",
                    )

                    # StrictBool enforcement on PATCH /aiops/admin/users/{user_id}/status
                    for bad_bool in ("yes", "no", "true", "false", 0, 1):
                        st_bool_st, _, _ = await _asgi_request(
                            fastapi_app,
                            "PATCH",
                            f"/aiops/admin/users/{new_op['user_id']}/status",
                            json_body={"is_active": bad_bool},
                            headers=admin1_hdr,
                        )
                        _assert(
                            st_bool_st == 422,
                            f"PATCH /status rejects non-boolean is_active={bad_bool!r} (422)",
                        )

                    # 6. Self-demotion & self-deactivation rejected (HTTP 409 Conflict; actor derived from principal)
                    st_self_demote, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{admin1['user_id']}/role",
                        json_body={"role": "VIEWER"},
                        headers=admin1_hdr,
                    )
                    st_self_deact, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{admin1['user_id']}/status",
                        json_body={"is_active": False},
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_self_demote == 409 and st_self_deact == 409,
                        "Self-demotion and self-deactivation return 409 Conflict via routes",
                    )

                    # 7. Last-active-ADMIN protection via routes
                    # Admin1 demotes Admin2 (succeeds because Admin1 remains active)
                    st_demote_a2, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{admin2['user_id']}/role",
                        json_body={"role": "ANALYST"},
                        headers=admin1_hdr,
                    )
                    # Now Admin1 is the sole active ADMIN; cannot be removed via role or status route
                    st_sole_demote, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{admin1['user_id']}/role",
                        json_body={"role": "ANALYST"},
                        headers=admin1_hdr,
                    )
                    st_sole_deact, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{admin1['user_id']}/status",
                        json_body={"is_active": False},
                        headers=admin1_hdr,
                    )
                    # Verify LastAdminProtectionError -> 409 mapping on both role demotion & deactivation routes
                    with patch.object(
                        admin_routes,
                        "update_user_role",
                        side_effect=auth.LastAdminProtectionError(
                            "Cannot demote the last active ADMIN account."
                        ),
                    ):
                        st_last_role_409, _, _ = await _asgi_request(
                            fastapi_app,
                            "PATCH",
                            f"/aiops/admin/users/{admin2['user_id']}/role",
                            json_body={"role": "VIEWER"},
                            headers=admin1_hdr,
                        )
                    with patch.object(
                        admin_routes,
                        "set_user_active",
                        side_effect=auth.LastAdminProtectionError(
                            "Cannot deactivate the last active ADMIN account."
                        ),
                    ):
                        st_last_409, _, _ = await _asgi_request(
                            fastapi_app,
                            "PATCH",
                            f"/aiops/admin/users/{admin2['user_id']}/status",
                            json_body={"is_active": False},
                            headers=admin1_hdr,
                        )
                    sole_admin_check = auth.get_user_by_id(admin1["user_id"])
                    _assert(
                        st_demote_a2 == 200
                        and st_sole_demote == 409
                        and st_sole_deact == 409
                        and st_last_role_409 == 409
                        and st_last_409 == 409
                        and sole_admin_check["role"] == "ADMIN"
                        and sole_admin_check["is_active"] is True,
                        "Last-active-ADMIN protection enforced and LastAdminProtectionError maps to 409 for role & status",
                    )

                    # 8 & 9. Authenticated self-service password change (wrong current, short new, valid change)
                    st_wrong_cur, body_wrong_cur, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={
                            "current_password": "WrongPassword!2026",
                            "new_password": "NewViewerPass!2026",
                        },
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_wrong_cur == 400 and "WrongPassword!2026" not in json.dumps(body_wrong_cur),
                        "Incorrect current password returns 400 (not 401) without echoing secret",
                    )

                    st_short_pw, body_short_pw, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={"current_password": viewer_pw, "new_password": "short"},
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_short_pw == 400 and "short" not in json.dumps(body_short_pw),
                        "Short new password returns 400 without echoing input",
                    )

                    viewer_pw_2 = "ChangedViewerPass!2026"
                    captured_secrets.append(viewer_pw_2)
                    st_chg_ok, body_chg_ok, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={"current_password": viewer_pw, "new_password": viewer_pw_2},
                        headers=viewer_hdr,
                    )
                    st_me_old_v, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/auth/me", headers=viewer_hdr
                    )
                    viewer_tok_2 = await _login("route_viewer", viewer_pw_2)
                    captured_secrets.append(viewer_tok_2)
                    _assert(
                        st_chg_ok == 200
                        and body_chg_ok.get("user", {}).get("token_version") == 2
                        and st_me_old_v == 401
                        and bool(viewer_tok_2),
                        "Authenticated password change invalidates old JWT (401) and accepts new password",
                    )

                    # 10 & 11. ADMIN password reset validation & invalidation
                    for bad_rst_pw, pw_desc in (("short", "short"), ("Y" * 129, "oversized")):
                        st_bad_rst, body_bad_rst, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            f"/aiops/admin/users/{analyst['user_id']}/password-reset",
                            json_body={"new_password": bad_rst_pw},
                            headers=admin1_hdr,
                        )
                        _assert(
                            st_bad_rst == 400 and bad_rst_pw not in json.dumps(body_bad_rst),
                            f"ADMIN password-reset rejects {pw_desc} password (400) without echo",
                        )

                    st_rst_extra, body_rst_extra, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        f"/aiops/admin/users/{analyst['user_id']}/password-reset",
                        json_body={
                            "new_password": "ValidExtraReset!2026",
                            "actor_id": "USR-spoof",
                        },
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_rst_extra == 422
                        and "ValidExtraReset!2026" not in json.dumps(body_rst_extra),
                        "ADMIN password-reset rejects extra fields (422) without echoing password",
                    )

                    analyst_reset_pw = "AdminResetAnalyst!2026"
                    captured_secrets.append(analyst_reset_pw)
                    st_rst_ok, body_rst_ok, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        f"/aiops/admin/users/{analyst['user_id']}/password-reset",
                        json_body={"new_password": analyst_reset_pw},
                        headers=admin1_hdr,
                    )
                    st_me_old_a, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/auth/me", headers=analyst_hdr
                    )
                    st_adm_old_a, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/users", headers=analyst_hdr
                    )
                    analyst_tok_2 = await _login("route_analyst", analyst_reset_pw)
                    captured_secrets.append(analyst_tok_2)
                    analyst_hdr_2 = {"Authorization": f"Bearer {analyst_tok_2}"}
                    _assert(
                        st_rst_ok == 200
                        and body_rst_ok.get("user", {}).get("token_version") == 2
                        and st_me_old_a == 401
                        and st_adm_old_a == 401
                        and bool(analyst_tok_2),
                        "ADMIN password reset invalidates old JWT on /me and /admin/* (401) and enables login",
                    )

                    # ANALYST and ADMIN self-service password changes + old JWT rejection on /admin/*
                    analyst_pw_3 = "AnalystSelfChanged!2026"
                    captured_secrets.append(analyst_pw_3)
                    st_anal_chg, body_anal_chg, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={
                            "current_password": analyst_reset_pw,
                            "new_password": analyst_pw_3,
                        },
                        headers=analyst_hdr_2,
                    )
                    st_anal_old_chk, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/auth/me", headers=analyst_hdr_2
                    )
                    analyst_tok_3 = await _login("route_analyst", analyst_pw_3)
                    captured_secrets.append(analyst_tok_3)
                    analyst_hdr_3 = {"Authorization": f"Bearer {analyst_tok_3}"}
                    _assert(
                        st_anal_chg == 200
                        and body_anal_chg.get("user", {}).get("token_version") == 3
                        and st_anal_old_chk == 401
                        and bool(analyst_tok_3),
                        "ANALYST self-service password change invalidates prior JWT",
                    )

                    admin1_pw_2 = "Admin1SelfChanged!2026"
                    captured_secrets.append(admin1_pw_2)
                    st_adm_chg, body_adm_chg, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/password",
                        json_body={
                            "current_password": admin1_pw,
                            "new_password": admin1_pw_2,
                        },
                        headers=admin1_hdr,
                    )
                    st_adm_old_on_admin, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/users", headers=admin1_hdr
                    )
                    admin1_tok_2 = await _login("route_admin1", admin1_pw_2)
                    captured_secrets.append(admin1_tok_2)
                    admin1_hdr = {"Authorization": f"Bearer {admin1_tok_2}"}
                    _assert(
                        st_adm_chg == 200
                        and body_adm_chg.get("user", {}).get("token_version") == 2
                        and st_adm_old_on_admin == 401
                        and bool(admin1_tok_2),
                        "ADMIN self-service password change invalidates old JWT on /admin/* (401)",
                    )

                    # Deactivated user's existing JWT is rejected on /admin/* too
                    st_deact_a2, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{admin2['user_id']}/status",
                        json_body={"is_active": False},
                        headers=admin1_hdr,
                    )
                    st_deact_a2_admin, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/users", headers=admin2_hdr
                    )
                    _assert(
                        st_deact_a2 == 200 and st_deact_a2_admin == 401,
                        "Deactivated user's old JWT is rejected on /aiops/admin/* (401)",
                    )

                    # 12, 13, 14, 15. API-key provisioning (create_api_key exclusively), listing, expiry, revocation
                    future_exp = (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
                    past_exp = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()

                    with patch.object(
                        auth,
                        "generate_api_key",
                        side_effect=AssertionError("Provisioning route must not call generate_api_key()"),
                    ):
                        st_ak_exp, _, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/admin/api-keys",
                            json_body={"name": "expired-route-key", "expires_at": past_exp},
                            headers=admin1_hdr,
                        )
                        _assert(st_ak_exp == 400, "Expired API-key creation rejected (400)")

                        st_ak_malformed, _, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/admin/api-keys",
                            json_body={"name": "bad-exp-key", "expires_at": "not-a-timestamp"},
                            headers=admin1_hdr,
                        )
                        _assert(st_ak_malformed == 422, "Malformed expires_at rejected (422)")

                        st_ak_no_exp, body_ak_no_exp, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/admin/api-keys",
                            json_body={"name": "no-expiry-shipper", "expires_at": None},
                            headers=admin1_hdr,
                        )
                        no_exp_rec = body_ak_no_exp.get("api_key", {})
                        captured_secrets.append(no_exp_rec.get("api_key", ""))
                        _assert(
                            st_ak_no_exp == 201
                            and no_exp_rec.get("expires_at") is None
                            and bool(no_exp_rec.get("api_key")),
                            "POST /aiops/admin/api-keys accepts expires_at=None (201)",
                        )

                        st_ak_ok, body_ak_ok, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/admin/api-keys",
                            json_body={"name": "route-shipper-1", "expires_at": future_exp},
                            headers=admin1_hdr,
                        )

                    ak_record = body_ak_ok.get("api_key", {})
                    raw_ak = ak_record.get("api_key", "")
                    captured_secrets.append(raw_ak)
                    _assert(
                        st_ak_ok == 201
                        and ak_record.get("role") == "INGESTOR"
                        and raw_ak.startswith(ak_record.get("key_prefix", "") + ".")
                        and "key_hash" not in ak_record,
                        "POST /aiops/admin/api-keys uses create_api_key() and returns raw api_key once",
                    )

                    st_ak_list, body_ak_list, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/api-keys", headers=admin1_hdr
                    )
                    list_dump = json.dumps(body_ak_list)
                    _assert(
                        st_ak_list == 200
                        and body_ak_list.get("api_key_count") == 3
                        and raw_ak not in list_dump
                        and all("api_key" not in k and "key_hash" not in k for k in body_ak_list.get("api_keys", [])),
                        "GET /aiops/admin/api-keys never exposes raw api_key or key_hash",
                    )

                    st_ing_use, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/logs/ingest",
                        json_body={"message": "Provisioned key ingest test", "service": "orders-service"},
                        headers={"X-API-Key": raw_ak},
                    )
                    _assert(st_ing_use == 200, "Provisioned API key succeeds on POST /aiops/logs/ingest")

                    st_ak_rev, body_ak_rev, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        f"/aiops/admin/api-keys/{ak_record['key_id']}/revoke",
                        headers=admin1_hdr,
                    )
                    st_ing_revoked, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/logs/ingest",
                        json_body={"message": "Revoked key attempt"},
                        headers={"X-API-Key": raw_ak},
                    )
                    st_ak_active_only, body_ak_active_only, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/admin/api-keys",
                        query_string="include_inactive=false",
                        headers=admin1_hdr,
                    )
                    _assert(
                        st_ak_rev == 200
                        and body_ak_rev.get("api_key", {}).get("is_active") is False
                        and "api_key" not in body_ak_rev.get("api_key", {})
                        and "key_hash" not in body_ak_rev.get("api_key", {})
                        and st_ing_revoked == 401
                        and st_ak_active_only == 200
                        and all(
                            k.get("key_id") != ak_record["key_id"]
                            for k in body_ak_active_only.get("api_keys", [])
                        ),
                        "Revoked API key blocks ingestion (401) and is excluded when include_inactive=false",
                    )

                    # 16. Audit listing, filtering, pagination & read-only enforcement
                    st_aud_all, body_aud_all, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/admin/audit-events",
                        query_string=f"actor_id={admin1['user_id']}&action=api_key_revoked&target_type=api_key&target_id={ak_record['key_id']}",
                        headers=admin1_hdr,
                    )
                    aud_events = body_aud_all.get("events", [])
                    _assert(
                        st_aud_all == 200
                        and len(aud_events) == 1
                        and aud_events[0].get("actor_id") == admin1["user_id"]
                        and aud_events[0].get("actor_role") == "ADMIN"
                        and raw_ak not in json.dumps(body_aud_all),
                        "GET /aiops/admin/audit-events filters accurately and never leaks secrets",
                    )

                    for mut_method in ("POST", "PATCH", "PUT", "DELETE"):
                        st_mut_aud, _, _ = await _asgi_request(
                            fastapi_app, mut_method, "/aiops/admin/audit-events", json_body={}, headers=admin1_hdr
                        )
                        _assert(
                            st_mut_aud == 405,
                            f"{mut_method} /aiops/admin/audit-events disallowed ({st_mut_aud})",
                        )

                    # 19. 404, 400, 422, 503 status codes & pagination bounds across all 3 list routes
                    missing_uid = "USR-missing000001"
                    st_404_u, _, _ = await _asgi_request(
                        fastapi_app, "GET", f"/aiops/admin/users/{missing_uid}", headers=admin1_hdr
                    )
                    st_404_prof, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{missing_uid}",
                        json_body={"display_name": "Nobody"},
                        headers=admin1_hdr,
                    )
                    st_404_role, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{missing_uid}/role",
                        json_body={"role": "VIEWER"},
                        headers=admin1_hdr,
                    )
                    st_404_stat, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{missing_uid}/status",
                        json_body={"is_active": False},
                        headers=admin1_hdr,
                    )
                    st_404_rst, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        f"/aiops/admin/users/{missing_uid}/password-reset",
                        json_body={"new_password": "ValidPassword!2026"},
                        headers=admin1_hdr,
                    )
                    st_404_ak, _, _ = await _asgi_request(
                        fastapi_app, "POST", "/aiops/admin/api-keys/KEY-missing000001/revoke", headers=admin1_hdr
                    )
                    _assert(
                        st_404_u == 404
                        and st_404_prof == 404
                        and st_404_role == 404
                        and st_404_stat == 404
                        and st_404_rst == 404
                        and st_404_ak == 404,
                        f"Missing user/key resources return 404 ({st_404_u}/{st_404_prof}/{st_404_role}/{st_404_stat}/{st_404_rst}/{st_404_ak})",
                    )

                    st_400_role, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/admin/users/{viewer['user_id']}/role",
                        json_body={"role": "INGESTOR"},
                        headers=admin1_hdr,
                    )
                    st_400_id, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/users/x!", headers=admin1_hdr
                    )
                    _assert(
                        st_400_role == 400 and st_400_id == 400,
                        f"Invalid role/ID return 400 ({st_400_role}/{st_400_id})",
                    )

                    for list_path in (
                        "/aiops/admin/users",
                        "/aiops/admin/api-keys",
                        "/aiops/admin/audit-events",
                    ):
                        for bad_qs in (
                            "limit=0",
                            f"limit={auth.MAX_ADMIN_LIST_LIMIT + 1}",
                            "offset=-1",
                            f"offset={auth.MAX_ADMIN_LIST_OFFSET + 1}",
                        ):
                            st_pg, _, _ = await _asgi_request(
                                fastapi_app, "GET", list_path, query_string=bad_qs, headers=admin1_hdr
                            )
                            _assert(
                                st_pg == 422,
                                f"GET {list_path}?{bad_qs} rejected with 422",
                            )

                    with patch.object(
                        admin_routes,
                        "list_users",
                        side_effect=auth.AuthDatabaseError("simulated db outage"),
                    ):
                        st_503, body_503, _ = await _asgi_request(
                            fastapi_app, "GET", "/aiops/admin/users", headers=admin1_hdr
                        )
                    _assert(
                        st_503 == 503 and "simulated db outage" not in json.dumps(body_503),
                        "AuthDatabaseError returns sanitized HTTP 503",
                    )

                    # 20. Existing route compatibility (/aiops/incidents, PATCH status, /aiops/auth/logout)
                    seed_ts = datetime.now(timezone.utc) - timedelta(minutes=2)
                    seed_inc_id = "INC-ADMREG0001"
                    with incident_store._SessionLocal() as s:
                        s.add(
                            AiopsIncident(
                                incident_id=seed_inc_id,
                                timestamp_utc=seed_ts,
                                updated_at=seed_ts,
                                severity="High",
                                path="/orders/",
                                status_code=500,
                                response_time_ms=1200.0,
                                reconstruction_error=0.25,
                                threshold=0.025899,
                                top_contributing_features=[],
                                status="Open",
                            )
                        )
                        s.flush()
                        s.add(
                            AiopsIncidentEvent(
                                event_id=f"EVT-{uuid.uuid4().hex[:12]}",
                                incident_id=seed_inc_id,
                                event_type="incident_created",
                                previous_status=None,
                                new_status="Open",
                                event_timestamp=seed_ts,
                                description="Seeded incident for Stage 2.3 compatibility check",
                                actor_id=None,
                                actor_role=None,
                            )
                        )
                        s.commit()

                    st_inc_list, body_inc_list, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/incidents", headers=analyst_hdr_3
                    )
                    st_inc_patch, body_inc_patch, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        f"/aiops/incidents/{seed_inc_id}/status",
                        json_body={"status": "Acknowledged", "description": "Analyst triage check"},
                        headers=analyst_hdr_3,
                    )
                    _assert(
                        st_inc_list == 200
                        and body_inc_list.get("incident_count", 0) >= 1
                        and st_inc_patch == 200
                        and body_inc_patch.get("incident", {}).get("status") == "Acknowledged",
                        "Existing GET /aiops/incidents and PATCH /status remain compatible",
                    )

                    st_logout, _, _ = await _asgi_request(
                        fastapi_app, "POST", "/aiops/auth/logout", headers=admin1_hdr
                    )
                    st_after_logout, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/admin/users", headers=admin1_hdr
                    )
                    _assert(
                        st_logout == 200 and st_after_logout == 401,
                        "Existing POST /aiops/auth/logout invalidates admin JWT on /aiops/admin/* (401)",
                    )

                    # 20. Monitoring exclusion from LSTM rolling window & existing auth/RBAC compatibility
                    with anomaly_detection._window_lock:
                        _assert(
                            len(anomaly_detection._window) == 0,
                            "/aiops/admin/* and /aiops/auth/password never enter LSTM rolling window",
                        )

                    # 18. Zero secret leakage in logs
                    joined_logs = "\n".join(log_handler.messages)
                    leaked_items = [s for s in captured_secrets if s and s in joined_logs]
                    _assert(
                        not leaked_items,
                        "No passwords, JWTs, API keys, or auth secrets leaked into logs",
                        f"leaked_count={len(leaked_items)}",
                    )

            asyncio.run(_run())
    finally:
        app_main.logger.removeHandler(log_handler)
        auth.logger.removeHandler(log_handler)


def run_all_tests() -> int:
    print("=" * 70)
    print("  STAGE 2.3 — ADMIN & PASSWORD ROUTES ISOLATED INTEGRATION TESTS")
    print("=" * 70)

    test_admin_routes_end_to_end()

    print("\n" + "=" * 70)
    total = _passed + _failed
    if _failed == 0:
        print(f"  ALL {total} TESTS PASSED ({_passed} passed, 0 failed)")
    else:
        print(f"  {_failed}/{total} TESTS FAILED: {_failed_names}")
    print("=" * 70)
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(run_all_tests())
