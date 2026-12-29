"""
ecommerce-demo/scripts/test_auth_rbac.py
======================================
Stage B4.2.4 isolated SQLite & ASGI integration tests for FastAPI
authentication enforcement, RBAC, PII protection, CORS, and compatibility.

Safety:
* Uses ONLY isolated temporary SQLite databases (WAL + NullPool + BEGIN IMMEDIATE).
* Binds auth, incident_store, log_ingestion, and log_anomaly_pipeline stores to
  isolated SQLite engines and patches e-commerce route/health DB calls with mocks.
* NEVER connects to, queries, or runs DDL against production `ecommerce_db`.
* Restores all store states, fallback buffers, detector window, and env vars.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Callable
from unittest.mock import patch

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, event, func, inspect, select
from sqlalchemy.pool import NullPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import app.anomaly_detection as anomaly_detection
import app.auth as auth
from app.auth import AuthenticatedPrincipal
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
import app.routes.order_items as order_items_route
import app.routes.orders as orders_route
import app.routes.payments as payments_route
import app.routes.products as products_route
import app.routes.users as users_route
from app.incident_models import (
    AiopsIncident,
    AiopsIncidentEvent,
    AiopsIncidentLogLink,
    AiopsLogInferenceState,
)
from app.main import app as fastapi_app


_passed = 0
_failed = 0
_failed_names: list[str] = []

_TEST_SECRET = "stage-b4-2-4-rbac-integration-test-secret-32+chars!"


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


_env_vars_depth = 0


@contextmanager
def _isolated_env_vars(overrides: dict[str, str | None]):
    global _env_vars_depth
    keys = set(overrides.keys()) | {
        "AIOPS_AUTH_ENABLED",
        "AIOPS_AUTH_SECRET",
        "AIOPS_AUTH_TOKEN_TTL_MINUTES",
        "AIOPS_CORS_ORIGINS",
        "APP_ENV",
        "AIOPS_AUTO_ANALYZE_LOGS",
    }
    saved = {k: os.environ.get(k) for k in keys}
    entered_depth = _env_vars_depth
    _env_vars_depth += 1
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
        _env_vars_depth -= 1
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextmanager
def _isolated_app_environment():
    """Bind all four AIOps stores to an isolated WAL SQLite DB and restore everything."""
    tmpdir = None
    engine = None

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
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_b4_2_4_")
        db_file = Path(tmpdir.name) / "rbac_test.db"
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

        incident_store.clear_incident_history()
        log_ingestion.clear_log_fallback()
        anomaly_detection.reset_window()
        app_main._latest_detection_result = None

        yield engine
    finally:
        # 1. Bounded worker shutdown with verification before touching shared resources
        stopped = pipeline.stop_pipeline_worker(timeout=5.0)
        worker_status = pipeline.get_pipeline_worker_status()
        if not (stopped and not worker_status["thread_alive"]):
            stopped = pipeline.stop_pipeline_worker(timeout=5.0)
            worker_status = pipeline.get_pipeline_worker_status()

        worker_stopped = bool(stopped and not worker_status["thread_alive"])
        if not worker_stopped:
            # Fail safely without disposing engine, deleting tmpdir, or restoring
            # global store engines underneath a still-living worker thread.
            raise RuntimeError(
                f"Pipeline worker remained alive after bounded shutdown attempts: {worker_status}"
            )

        try:
            # 2. Restore global store bindings and in-memory state safely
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
            # 3. Dispose temporary SQLite engine and clean temporary directory safely
            try:
                if engine is not None:
                    engine.dispose()
            finally:
                if tmpdir is not None:
                    tmpdir.cleanup()


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage() + " " + str(getattr(record, "context", None)))


class _FakeSqlResult:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def __iter__(self):
        return iter(self._rows)


class _FakePgEngine:
    """In-memory fake SQLAlchemy engine for e-commerce route tests (zero ecommerce_db contact)."""

    def __init__(self, mode: str):
        self.mode = mode
        self.created_at = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)

    @contextmanager
    def connect(self):
        yield self

    @contextmanager
    def begin(self):
        yield self

    def execute(self, stmt, params=None):
        sql = str(stmt)
        if "FROM users" in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=1, name="Customer One", email="cust1@example.com", created_at=self.created_at)
            ])
        if "FROM products" in sql and "WHERE id" not in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=1, name="Laptop", description="Pro", price=999.0, stock=5)
            ])
        if "FROM products" in sql and "WHERE id" in sql:
            return _FakeSqlResult([SimpleNamespace(id=1, name="Laptop")])
        if "FROM orders o" in sql:
            return _FakeSqlResult([
                SimpleNamespace(
                    id=101,
                    user_id=1,
                    user_name="Customer One",
                    total_amount=99.5,
                    status="CONFIRMED",
                    created_at=self.created_at,
                )
            ])
        if "FROM order_items oi" in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=10, product_id=1, product_name="Laptop", quantity=1, price=99.5)
            ])
        if "SELECT id" in sql and "FROM users" in sql:
            return _FakeSqlResult([SimpleNamespace(id=1)])
        if "INSERT INTO orders" in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=202, user_id=1, total_amount=50.0, status="PENDING", created_at=self.created_at)
            ])
        if "FROM orders" in sql and "WHERE id" in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=202, user_id=1, total_amount=50.0, status="PENDING")
            ])
        if "INSERT INTO order_items" in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=11, order_id=202, product_id=1, quantity=2, price=25.0)
            ])
        if "INSERT INTO payments" in sql:
            return _FakeSqlResult([
                SimpleNamespace(id=303, order_id=202, amount=50.0, status="SUCCESS", created_at=self.created_at)
            ])
        return _FakeSqlResult([])


def _fake_orders_engine_connect_router():
    """Dispatch users/orders/order_items/payments queries cleanly without ecommerce_db."""
    return _FakePgEngine("multi")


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
    content_type = resp_headers.get("content-type", "").lower()
    if not raw:
        parsed: dict | list = {}
    elif "application/json" in content_type:
        parsed = json.loads(raw.decode("utf-8"))
    else:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            parsed = {"raw_text": raw.decode("utf-8", errors="replace")}
    return status_code, parsed, resp_headers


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


def _seed_incident_and_log(inc_id: str = "INC-RBAC0001") -> None:
    now_dt = datetime.now(timezone.utc) - timedelta(minutes=5)
    with incident_store._SessionLocal() as s:
        s.add(
            AiopsIncident(
                incident_id=inc_id,
                timestamp_utc=now_dt,
                updated_at=now_dt,
                severity="High",
                path="/orders/",
                status_code=500,
                response_time_ms=1450.0,
                reconstruction_error=0.21,
                threshold=0.025899,
                top_contributing_features=[],
                status="Open",
            )
        )
        s.flush()
        s.add(
            AiopsIncidentEvent(
                event_id=f"EVT-{uuid.uuid4().hex[:12]}",
                incident_id=inc_id,
                event_type="incident_created",
                previous_status=None,
                new_status="Open",
                event_timestamp=now_dt,
                description="Initial anomaly detection event",
                actor_id=None,
                actor_role=None,
            )
        )
        s.commit()

    log_ingestion.ingest_log_batch(
        [
            {
                "timestamp_utc": now_dt.isoformat(),
                "source": "ecommerce_app",
                "service": "orders-service",
                "severity": "ERROR",
                "event": "order_timeout",
                "path": "/orders/",
                "method": "POST",
                "status_code": 500,
                "response_time_ms": 1450.0,
                "request_id": "req-rbac-seed-1",
                "message": "Simulated order failure for RBAC test",
            }
        ]
    )


def test_disabled_auth_compatibility_and_auth_route_enforcement() -> None:
    print("\n[1] Auth-disabled compatibility & /auth routes always enforced")
    with _isolated_app_environment(), _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "false",
            "AIOPS_AUTH_SECRET": None,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
        }
    ):
        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                _seed_incident_and_log("INC-DIS0001")

                fake_pg = _fake_orders_engine_connect_router()
                with (
                    patch.object(users_route, "engine", fake_pg),
                    patch.object(orders_route, "engine", fake_pg),
                ):
                    for method, path, body in (
                        ("GET", "/aiops/status", None),
                        ("GET", "/aiops/incidents", None),
                        ("GET", "/aiops/incidents/INC-DIS0001", None),
                        ("GET", "/aiops/logs", None),
                        ("GET", "/aiops/incidents/INC-DIS0001/logs", None),
                        ("PATCH", "/aiops/incidents/INC-DIS0001/status", {"status": "Acknowledged"}),
                        ("POST", "/aiops/logs/ingest", {"message": "legacy compat log"}),
                        ("GET", "/users/", None),
                        ("GET", "/orders/101", None),
                    ):
                        qs = "refresh=true" if path.endswith("/logs") and method == "GET" else ""
                        st, resp, _ = await _asgi_request(
                            fastapi_app, method, path, query_string=qs, json_body=body
                        )
                        _assert(
                            st == 200,
                            f"Auth disabled preserves {method} {path} ({st})",
                            str(resp),
                        )

                # Auth-disabled compatibility: lazy persistence with refresh=false stays intact
                _seed_incident_and_log("INC-DIS0002")
                st_dis_lazy, body_dis_lazy, _ = await _asgi_request(
                    fastapi_app,
                    "GET",
                    "/aiops/incidents/INC-DIS0002/logs",
                    query_string="refresh=false",
                )
                with incident_store._SessionLocal() as s:
                    dis_links = int(
                        s.execute(
                            select(func.count())
                            .select_from(AiopsIncidentLogLink)
                            .where(AiopsIncidentLogLink.incident_id == "INC-DIS0002")
                        ).scalar_one()
                    )
                _assert(
                    st_dis_lazy == 200
                    and body_dis_lazy.get("refreshed") is True
                    and dis_links >= 1,
                    "Auth disabled preserves lazy link persistence on GET /incidents/{id}/logs (refresh=false)",
                    f"status={st_dis_lazy} refreshed={body_dis_lazy.get('refreshed')} links={dis_links}",
                )

                # Even when AIOPS_AUTH_ENABLED=false, /aiops/auth/me & /logout fail closed without valid secret/JWT
                st_me, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/auth/me")
                st_out, _, _ = await _asgi_request(fastapi_app, "POST", "/aiops/auth/logout")
                _assert(
                    st_me == 503 and st_out == 503,
                    "/me and /logout always fail closed when AIOPS_AUTH_SECRET is missing even if auth disabled",
                )

                # With valid secret & AIOPS_AUTH_ENABLED=false, /me still rejects missing Bearer token (401)
                with _isolated_env_vars({"AIOPS_AUTH_ENABLED": "false", "AIOPS_AUTH_SECRET": _TEST_SECRET}):
                    st_me_unauth, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/auth/me")
                    _assert(
                        st_me_unauth == 401,
                        "/me rejects unauthenticated request (401) even when AIOPS_AUTH_ENABLED=false",
                    )

        asyncio.run(_run())


def test_enabled_auth_startup_fail_closed_validation() -> None:
    print("\n[2] Auth-enabled startup fail-closed validation")
    with _isolated_app_environment(), _isolated_env_vars(
        {"AIOPS_AUTH_ENABLED": "true", "AIOPS_AUTH_SECRET": None, "AIOPS_AUTO_ANALYZE_LOGS": "false"}
    ):
        startup_failed = False
        try:
            async def _boot():
                async with fastapi_app.router.lifespan_context(fastapi_app):
                    pass
            asyncio.run(_boot())
        except auth.AuthConfigurationError:
            startup_failed = True
        _assert(startup_failed, "Lifespan startup fails closed when AIOPS_AUTH_ENABLED=true and secret missing")

    with _isolated_app_environment(), _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": "too-short",
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
        }
    ):
        short_failed = False
        try:
            async def _boot_short():
                async with fastapi_app.router.lifespan_context(fastapi_app):
                    pass
            asyncio.run(_boot_short())
        except auth.AuthConfigurationError:
            short_failed = True
        _assert(short_failed, "Lifespan startup fails closed when AIOPS_AUTH_SECRET < 32 chars")

    for staging_env in ("staging", " STAGING "):
        for auth_val in (None, "false"):
            with _isolated_app_environment(), _isolated_env_vars(
                {
                    "APP_ENV": staging_env,
                    "AIOPS_AUTH_ENABLED": auth_val,
                    "AIOPS_AUTH_SECRET": _TEST_SECRET,
                    "AIOPS_AUTO_ANALYZE_LOGS": "false",
                }
            ):
                staging_failed = False
                try:
                    async def _boot_staging_fail():
                        async with fastapi_app.router.lifespan_context(fastapi_app):
                            pass
                    asyncio.run(_boot_staging_fail())
                except auth.AuthConfigurationError:
                    staging_failed = True
                _assert(
                    staging_failed,
                    f"Lifespan startup fails closed when APP_ENV={staging_env!r} and AIOPS_AUTH_ENABLED={auth_val!r}",
                )

    for unknown_env in ("producton", "stage", "local"):
        for auth_val, secret_val in ((None, None), ("false", None), ("true", _TEST_SECRET)):
            with _isolated_app_environment(), _isolated_env_vars(
                {
                    "APP_ENV": unknown_env,
                    "AIOPS_AUTH_ENABLED": auth_val,
                    "AIOPS_AUTH_SECRET": secret_val,
                    "AIOPS_AUTO_ANALYZE_LOGS": "false",
                }
            ):
                unknown_failed = False
                try:
                    async def _boot_unknown_fail():
                        async with fastapi_app.router.lifespan_context(fastapi_app):
                            pass
                    asyncio.run(_boot_unknown_fail())
                except auth.AuthConfigurationError:
                    unknown_failed = True
                _assert(
                    unknown_failed,
                    f"Lifespan startup fails closed for unknown APP_ENV={unknown_env!r} "
                    f"(auth={auth_val!r})",
                )

    with _isolated_app_environment(), _isolated_env_vars(
        {
            "APP_ENV": "staging",
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _TEST_SECRET,
            "AIOPS_AUTO_ANALYZE_LOGS": "false",
        }
    ):
        async def _boot_staging_ok():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                st_unauth, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/incidents")
                _assert(
                    st_unauth == 401,
                    "APP_ENV='staging' with AIOPS_AUTH_ENABLED=true enforces auth (401)",
                )

        asyncio.run(_boot_staging_ok())


def test_login_me_logout_and_full_rbac_matrix() -> None:
    print("\n[3-13, 15] Login, /me, logout, RBAC matrix, INGESTOR isolation, audit attribution, PII & health")
    log_handler = _MemoryLogHandler()
    app_main.logger.addHandler(log_handler)
    try:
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
                    _seed_incident_and_log("INC-RBAC0001")

                    admin_pw = "AdminRbac!2026"
                    analyst_pw = "AnalystRbac!2026"
                    viewer_pw = "ViewerRbac!2026"
                    inactive_pw = "InactiveRbac!2026"

                    admin_u = auth.create_user("rbac_admin", "RBAC Admin", admin_pw, "ADMIN")
                    analyst_u = auth.create_user("rbac_analyst", "RBAC Analyst", analyst_pw, "ANALYST")
                    viewer_u = auth.create_user("rbac_viewer", "RBAC Viewer", viewer_pw, "VIEWER")
                    auth.create_user("rbac_inactive", "Disabled", inactive_pw, "ANALYST", is_active=False)
                    ingestor_key_obj = auth.generate_api_key("shipper-rbac", created_by=admin_u["user_id"])
                    ingestor_key = ingestor_key_obj["api_key"]

                    # Extra unexpected field rejected cleanly on /login
                    st_extra, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/auth/login",
                        json_body={"username": "rbac_admin", "password": admin_pw, "role": "ADMIN"},
                    )
                    _assert(st_extra == 422, "POST /aiops/auth/login rejects unexpected fields (422)")

                    # Wrong password, unknown username, inactive user all return identical generic 401
                    errs = []
                    for u, p in (
                        ("rbac_admin", "wrong-pw"),
                        ("no_such_user", "wrong-pw"),
                        ("rbac_inactive", inactive_pw),
                    ):
                        st, body, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/auth/login",
                            json_body={"username": u, "password": p},
                        )
                        errs.append((st, body.get("detail")))
                    _assert(
                        all(s == 401 and d == "Invalid username or password." for s, d in errs),
                        "Invalid credentials and inactive users return uniform generic 401",
                    )

                    # Login all three roles
                    tokens: dict[str, str] = {}
                    for role_name, uname, upw in (
                        ("ADMIN", "rbac_admin", admin_pw),
                        ("ANALYST", "rbac_analyst", analyst_pw),
                        ("VIEWER", "rbac_viewer", viewer_pw),
                    ):
                        st, body, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/aiops/auth/login",
                            json_body={"username": uname, "password": upw},
                        )
                        _assert(
                            st == 200
                            and body.get("token_type") == "bearer"
                            and isinstance(body.get("access_token"), str)
                            and body.get("user", {}).get("role") == role_name
                            and "password_hash" not in body.get("user", {}),
                            f"Login succeeds for {role_name} without returning password_hash",
                        )
                        tokens[role_name] = body["access_token"]

                    # Missing & invalid Bearer tokens
                    st_unauth, _, _ = await _asgi_request(fastapi_app, "GET", "/aiops/incidents")
                    st_badtok, _, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/incidents",
                        headers={"Authorization": "Bearer broken.jwt.sig"},
                    )
                    _assert(
                        st_unauth == 401 and st_badtok == 401,
                        "Missing and invalid Bearer tokens return 401 on protected routes",
                    )

                    # /me
                    st_me, body_me, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/auth/me",
                        headers={"Authorization": f"Bearer {tokens['ANALYST']}"},
                    )
                    _assert(
                        st_me == 200
                        and body_me["user"]["user_id"] == analyst_u["user_id"]
                        and body_me["user"]["role"] == "ANALYST",
                        "GET /aiops/auth/me returns authenticated user info",
                    )

                    # VIEWER / ANALYST / ADMIN read access + VIEWER mutation denial
                    for rname in ("VIEWER", "ANALYST", "ADMIN"):
                        hdr = {"Authorization": f"Bearer {tokens[rname]}"}
                        for path in (
                            "/aiops/status",
                            "/aiops/incidents",
                            "/aiops/incidents/INC-RBAC0001",
                            "/aiops/logs",
                            "/aiops/incidents/INC-RBAC0001/logs",
                        ):
                            st, _, _ = await _asgi_request(fastapi_app, "GET", path, headers=hdr)
                            _assert(st == 200, f"{rname} allowed GET {path}")

                    # VIEWER cannot PATCH status or refresh=True correlation
                    viewer_hdr = {"Authorization": f"Bearer {tokens['VIEWER']}"}
                    st_v_patch, _, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        "/aiops/incidents/INC-RBAC0001/status",
                        json_body={"status": "Acknowledged"},
                        headers=viewer_hdr,
                    )
                    st_v_ref, _, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/incidents/INC-RBAC0001/logs",
                        query_string="refresh=true",
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_v_patch == 403 and st_v_ref == 403,
                        "VIEWER denied (403) on PATCH /status and correlation refresh=true",
                    )

                    # ANALYST allowed refresh=true & PATCH status with actor attribution
                    analyst_hdr = {"Authorization": f"Bearer {tokens['ANALYST']}"}
                    st_a_ref, _, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        "/aiops/incidents/INC-RBAC0001/logs",
                        query_string="refresh=true",
                        headers=analyst_hdr,
                    )
                    st_a_patch, body_a_patch, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        "/aiops/incidents/INC-RBAC0001/status",
                        json_body={"status": "Acknowledged", "description": "Triaged by analyst"},
                        headers=analyst_hdr,
                    )
                    ack_events = [
                        ev for ev in body_a_patch["incident"]["events"]
                        if ev.get("event_type") == "status_changed"
                        and ev.get("new_status") == "Acknowledged"
                    ]
                    _assert(
                        st_a_ref == 200
                        and st_a_patch == 200
                        and len(ack_events) == 1
                        and ack_events[0]["actor_id"] == analyst_u["user_id"]
                        and ack_events[0]["actor_role"] == "ANALYST",
                        "ANALYST allowed refresh=true & PATCH status records actor_id/actor_role",
                    )

                    # VIEWER zero-write regression coverage on a fresh incident with matching logs and 0 initial links
                    zw_incident_id = "INC-RBACZW01"
                    _seed_incident_and_log(zw_incident_id)

                    def _count_zw_links() -> int:
                        with incident_store._SessionLocal() as s:
                            return int(
                                s.execute(
                                    select(func.count())
                                    .select_from(AiopsIncidentLogLink)
                                    .where(AiopsIncidentLogLink.incident_id == zw_incident_id)
                                ).scalar_one()
                            )

                    _assert(
                        _count_zw_links() == 0,
                        "Fresh zero-write RBAC incident starts with 0 AiopsIncidentLogLink rows",
                    )

                    # Test 1: VIEWER with missing links & refresh=false -> 200, zero writes
                    st_zw1, body_zw1, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        f"/aiops/incidents/{zw_incident_id}/logs",
                        query_string="refresh=false",
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_zw1 == 200
                        and body_zw1.get("refreshed") is False
                        and body_zw1.get("total_count") == 0
                        and body_zw1.get("correlated_logs") == []
                        and _count_zw_links() == 0,
                        "VIEWER GET /incidents/{id}/logs (refresh=false) performs zero DB writes when links missing",
                        f"status={st_zw1} body={body_zw1} links={_count_zw_links()}",
                    )

                    # Test 2: VIEWER explicit refresh=true -> 403, link count remains 0
                    st_zw2, _, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        f"/aiops/incidents/{zw_incident_id}/logs",
                        query_string="refresh=true",
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_zw2 == 403 and _count_zw_links() == 0,
                        "VIEWER GET /incidents/{id}/logs (refresh=true) returns 403 with zero links persisted",
                        f"status={st_zw2} links={_count_zw_links()}",
                    )

                    # Test 3: ANALYST lazy persistence with refresh=false -> 200, refreshed=True, links persisted
                    st_zw3, body_zw3, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        f"/aiops/incidents/{zw_incident_id}/logs",
                        query_string="refresh=false",
                        headers=analyst_hdr,
                    )
                    links_after_analyst = _count_zw_links()
                    _assert(
                        st_zw3 == 200
                        and body_zw3.get("refreshed") is True
                        and isinstance(body_zw3.get("total_count"), int)
                        and body_zw3["total_count"] >= 1
                        and len(body_zw3.get("correlated_logs") or []) >= 1
                        and links_after_analyst == body_zw3["total_count"],
                        "ANALYST GET /incidents/{id}/logs (refresh=false) retains lazy link persistence",
                        f"status={st_zw3} refreshed={body_zw3.get('refreshed')} total={body_zw3.get('total_count')} links={links_after_analyst}",
                    )

                    # Test 4: VIEWER reads already-persisted links with refresh=false -> 200, refreshed=False, count unchanged
                    st_zw4, body_zw4, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        f"/aiops/incidents/{zw_incident_id}/logs",
                        query_string="refresh=false",
                        headers=viewer_hdr,
                    )
                    _assert(
                        st_zw4 == 200
                        and body_zw4.get("refreshed") is False
                        and body_zw4.get("total_count") == links_after_analyst
                        and _count_zw_links() == links_after_analyst,
                        "VIEWER GET /incidents/{id}/logs (refresh=false) reads persisted links without DB writes",
                        f"status={st_zw4} refreshed={body_zw4.get('refreshed')} total={body_zw4.get('total_count')} links={_count_zw_links()}",
                    )

                    # Test 5: ADMIN lazy persistence with refresh=false -> 200, refreshed=True, links persisted
                    admin_hdr = {"Authorization": f"Bearer {tokens['ADMIN']}"}
                    zw_adm_id = "INC-RBACZW-ADM01"
                    _seed_incident_and_log(zw_adm_id)
                    st_zw5, body_zw5, _ = await _asgi_request(
                        fastapi_app,
                        "GET",
                        f"/aiops/incidents/{zw_adm_id}/logs",
                        query_string="refresh=false",
                        headers=admin_hdr,
                    )
                    with incident_store._SessionLocal() as s:
                        adm_links = int(
                            s.execute(
                                select(func.count())
                                .select_from(AiopsIncidentLogLink)
                                .where(AiopsIncidentLogLink.incident_id == zw_adm_id)
                            ).scalar_one()
                        )
                    _assert(
                        st_zw5 == 200
                        and body_zw5.get("refreshed") is True
                        and isinstance(body_zw5.get("total_count"), int)
                        and body_zw5["total_count"] >= 1
                        and adm_links == body_zw5["total_count"],
                        "ADMIN GET /incidents/{id}/logs (refresh=false) retains lazy link persistence",
                        f"status={st_zw5} refreshed={body_zw5.get('refreshed')} links={adm_links}",
                    )

                    # Test 6: Unknown future role blocked from lazy persistence (allowlist check)
                    zw_fut_id = "INC-RBACZW-FUT01"
                    _seed_incident_and_log(zw_fut_id)
                    future_principal = AuthenticatedPrincipal(
                        principal_type="user",
                        actor_id="usr-future-auditor",
                        username="future_auditor",
                        display_name="Future Auditor",
                        role="AUDITOR",
                    )
                    fut_res = await app_main.aiops_incident_logs(
                        zw_fut_id,
                        correlation_type=None,
                        refresh=False,
                        window_seconds=30,
                        limit=50,
                        offset=0,
                        principal=future_principal,
                    )
                    fut_refresh_403 = False
                    try:
                        await app_main.aiops_incident_logs(
                            zw_fut_id,
                            correlation_type=None,
                            refresh=True,
                            window_seconds=30,
                            limit=50,
                            offset=0,
                            principal=future_principal,
                        )
                    except HTTPException as exc:
                        fut_refresh_403 = exc.status_code == 403
                    with incident_store._SessionLocal() as s:
                        fut_links = int(
                            s.execute(
                                select(func.count())
                                .select_from(AiopsIncidentLogLink)
                                .where(AiopsIncidentLogLink.incident_id == zw_fut_id)
                            ).scalar_one()
                        )
                    _assert(
                        fut_res.get("refreshed") is False
                        and fut_res.get("total_count") == 0
                        and fut_refresh_403
                        and fut_links == 0,
                        "Unknown future role cannot trigger lazy or explicit link persistence (allowlist enforced)",
                        f"res={fut_res} refresh_403={fut_refresh_403} links={fut_links}",
                    )

                    # Test 7 (M1): GET endpoints must never run create_all() DDL on an uninitialized DB
                    with incident_store._db_lock:
                        prev_inc_state = (
                            incident_store._active_engine,
                            incident_store._SessionLocal,
                            incident_store._tables_initialized,
                        )
                    with log_ingestion._db_lock:
                        prev_log_state = (
                            log_ingestion._active_engine,
                            log_ingestion._SessionLocal,
                            log_ingestion._tables_initialized,
                        )
                    st_ok_before, b_ok_before, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/incidents", headers=viewer_hdr
                    )
                    expected_storage_mode = b_ok_before.get("storage_mode")
                    uninit_dir = tempfile.TemporaryDirectory(prefix="aiops_uninit_get_")
                    uninit_engine = _new_file_wal_engine(Path(uninit_dir.name) / "uninit.db")
                    create_calls: list[str] = []

                    def _forbid_create_all(*_args, **_kwargs):
                        create_calls.append("create_all")
                        raise AssertionError("create_all must not run on GET requests")

                    try:
                        incident_store.configure_incident_store(uninit_engine)
                        log_ingestion.configure_log_store(uninit_engine)
                        _assert(
                            inspect(uninit_engine).get_table_names() == [],
                            "Uninitialized test engine starts with zero tables before GET requests",
                        )
                        with patch.object(AiopsIncident.__table__.metadata, "create_all", side_effect=_forbid_create_all):
                            st_u1, b_u1, _ = await _asgi_request(fastapi_app, "GET", "/aiops/incidents", headers=viewer_hdr)
                            st_u2, b_u2, _ = await _asgi_request(
                                fastapi_app, "GET", "/aiops/incidents", query_string="sort_by=priority", headers=viewer_hdr
                            )
                            st_u3, b_u3, _ = await _asgi_request(
                                fastapi_app, "GET", "/aiops/incidents/INC-UNINIT-01", headers=viewer_hdr
                            )
                            st_u4, b_u4, _ = await _asgi_request(fastapi_app, "GET", "/aiops/logs", headers=viewer_hdr)
                            st_u5, b_u5, _ = await _asgi_request(fastapi_app, "GET", "/aiops/logs/summary", headers=viewer_hdr)
                            st_u6, b_u6, _ = await _asgi_request(
                                fastapi_app, "GET", "/aiops/incidents/INC-UNINIT-01/logs", headers=viewer_hdr
                            )
                        _assert(
                            create_calls == []
                            and inspect(uninit_engine).get_table_names() == []
                            and st_u1 == 200 and b_u1.get("storage_mode") == "memory_fallback"
                            and st_u2 == 200 and b_u2.get("storage_mode") == "memory_fallback"
                            and st_u3 == 503
                            and st_u4 == 200 and b_u4.get("storage_mode") == "memory_fallback"
                            and st_u5 == 200 and b_u5.get("storage_mode") == "memory_fallback"
                            and st_u6 == 503,
                            "GET paths execute zero DDL on uninitialized stores and degrade safely",
                            f"create_calls={create_calls} tables={inspect(uninit_engine).get_table_names()} "
                            f"statuses={(st_u1, st_u2, st_u3, st_u4, st_u5, st_u6)} "
                            f"u3={b_u3} u6={b_u6}",
                        )
                    finally:
                        with incident_store._db_lock:
                            (
                                incident_store._active_engine,
                                incident_store._SessionLocal,
                                incident_store._tables_initialized,
                            ) = prev_inc_state
                        with log_ingestion._db_lock:
                            (
                                log_ingestion._active_engine,
                                log_ingestion._SessionLocal,
                                log_ingestion._tables_initialized,
                            ) = prev_log_state
                        uninit_engine.dispose()
                        uninit_dir.cleanup()

                    # Verify initialized GET query paths continue working normally
                    st_ok_after, b_ok_after, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/incidents", headers=viewer_hdr
                    )
                    _assert(
                        st_ok_before == 200
                        and isinstance(expected_storage_mode, str)
                        and expected_storage_mode not in ("", "memory_fallback")
                        and st_ok_after == 200
                        and b_ok_after.get("storage_mode") == expected_storage_mode,
                        "Initialized GET /aiops/incidents works normally after M1 DDL guard",
                        f"before_status={st_ok_before} expected_storage_mode={expected_storage_mode} "
                        f"after_status={st_ok_after} after_storage_mode={b_ok_after.get('storage_mode')} body={b_ok_after}",
                    )

                    # ADMIN resolves incident & attribution recorded cleanly; historical event intact
                    # (admin_hdr already bound above)
                    st_ad_patch, body_ad_patch, _ = await _asgi_request(
                        fastapi_app,
                        "PATCH",
                        "/aiops/incidents/INC-RBAC0001/status",
                        json_body={"status": "Resolved", "description": "Resolved by admin"},
                        headers=admin_hdr,
                    )
                    events = body_ad_patch["incident"]["events"]
                    created_events = [
                        ev for ev in events if ev.get("event_type") == "incident_created"
                    ]
                    resolved_events = [
                        ev for ev in events
                        if ev.get("event_type") == "status_changed"
                        and ev.get("new_status") == "Resolved"
                    ]
                    _assert(
                        st_ad_patch == 200
                        and len(events) == 3
                        and len(created_events) == 1
                        and created_events[0]["actor_id"] is None
                        and created_events[0]["actor_role"] is None
                        and len(resolved_events) == 1
                        and resolved_events[0]["actor_id"] == admin_u["user_id"]
                        and resolved_events[0]["actor_role"] == "ADMIN"
                        and [ev.get("event_type") for ev in events]
                        == ["incident_created", "status_changed", "status_changed"],
                        "ADMIN resolution records actor attribution while preserving historical null actor",
                    )

                    # INGESTOR isolation: accepted on POST /aiops/logs/ingest, denied on operator routes
                    st_ing_ok, body_ing_ok, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/logs/ingest",
                        json_body={"message": "Ingestor shipped log", "service": "orders-service"},
                        headers={"X-API-Key": ingestor_key},
                    )
                    _assert(
                        st_ing_ok == 200 and body_ing_ok.get("persisted") == 1,
                        "INGESTOR X-API-Key allowed on POST /aiops/logs/ingest",
                    )

                    # Bearer JWTs (even ADMIN) rejected for ingestion when auth enabled
                    st_ing_jwt, _, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/logs/ingest",
                        json_body={"message": "Should fail with JWT"},
                        headers=admin_hdr,
                    )
                    _assert(
                        st_ing_jwt == 401,
                        "ADMIN Bearer JWT rejected on POST /aiops/logs/ingest (X-API-Key required)",
                    )

                    # Valid X-API-Key cannot access operator read/write routes
                    ing_hdr = {"X-API-Key": ingestor_key}
                    for method, path in (
                        ("GET", "/aiops/incidents"),
                        ("GET", "/aiops/logs"),
                        ("GET", "/aiops/status"),
                        ("GET", "/aiops/auth/me"),
                    ):
                        st, _, _ = await _asgi_request(fastapi_app, method, path, headers=ing_hdr)
                        _assert(st == 401, f"INGESTOR X-API-Key rejected ({st}) on {method} {path}")

                    # Verify /aiops/* and /aiops/auth/* requests never enter LSTM rolling window
                    with anomaly_detection._window_lock:
                        _assert(
                            len(anomaly_detection._window) == 0,
                            "Auth and AIOps requests are excluded from LSTM rolling window before e-commerce traffic",
                        )

                    st_ing_users, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/users/", headers=ing_hdr
                    )
                    _assert(st_ing_users == 401, f"INGESTOR X-API-Key rejected ({st_ing_users}) on GET /users/")

                    # E-commerce PII protection (/users/ ADMIN only; /orders/{id} ADMIN or ANALYST)
                    fake_pg = _fake_orders_engine_connect_router()
                    with (
                        patch.object(users_route, "engine", fake_pg),
                        patch.object(orders_route, "engine", fake_pg),
                        patch.object(products_route, "engine", fake_pg),
                        patch.object(order_items_route, "engine", fake_pg),
                        patch.object(payments_route, "engine", fake_pg),
                    ):
                        st_u_anon, _, _ = await _asgi_request(fastapi_app, "GET", "/users/")
                        st_u_view, _, _ = await _asgi_request(fastapi_app, "GET", "/users/", headers=viewer_hdr)
                        st_u_anal, _, _ = await _asgi_request(fastapi_app, "GET", "/users/", headers=analyst_hdr)
                        st_u_adm, _, _ = await _asgi_request(fastapi_app, "GET", "/users/", headers=admin_hdr)
                        _assert(
                            st_u_anon == 401 and st_u_view == 403 and st_u_anal == 403 and st_u_adm == 200,
                            "/users/ PII protected: anon=401, VIEWER=403, ANALYST=403, ADMIN=200",
                        )

                        st_o_anon, _, _ = await _asgi_request(fastapi_app, "GET", "/orders/101")
                        st_o_view, _, _ = await _asgi_request(fastapi_app, "GET", "/orders/101", headers=viewer_hdr)
                        st_o_anal, _, _ = await _asgi_request(fastapi_app, "GET", "/orders/101", headers=analyst_hdr)
                        st_o_adm, _, _ = await _asgi_request(fastapi_app, "GET", "/orders/101", headers=admin_hdr)
                        _assert(
                            st_o_anon == 401 and st_o_view == 403 and st_o_anal == 200 and st_o_adm == 200,
                            "/orders/{id} PII protected: anon=401, VIEWER=403, ANALYST=200, ADMIN=200",
                        )

                        # Public demo e-commerce routes remain public without credentials
                        st_prod, _, _ = await _asgi_request(fastapi_app, "GET", "/products/")
                        st_ord_p, _, _ = await _asgi_request(
                            fastapi_app, "POST", "/orders/", json_body={"user_id": 1, "total_amount": 50.0}
                        )
                        st_item_p, _, _ = await _asgi_request(
                            fastapi_app,
                            "POST",
                            "/orders/202/items",
                            json_body={"product_id": 1, "quantity": 2, "price": 25.0},
                        )
                        st_pay_p, _, _ = await _asgi_request(
                            fastapi_app, "POST", "/payments/", json_body={"order_id": 202}
                        )
                        _assert(
                            st_prod == 200 and st_ord_p == 200 and st_item_p == 200 and st_pay_p == 200,
                            "Public e-commerce catalog & demo transaction routes work unauthenticated",
                        )

                    # /debug/test-latency ADMIN only in development; unavailable in production
                    st_d_anal, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/debug/test-latency", query_string="delay_ms=0", headers=analyst_hdr
                    )
                    st_d_adm, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/debug/test-latency", query_string="delay_ms=0", headers=admin_hdr
                    )
                    _assert(
                        st_d_anal == 403 and st_d_adm == 200,
                        "/debug/test-latency requires ADMIN when AIOPS_AUTH_ENABLED=true",
                    )

                    with _isolated_env_vars(
                        {
                            "AIOPS_AUTH_ENABLED": "true",
                            "AIOPS_AUTH_SECRET": _TEST_SECRET,
                            "APP_ENV": "production",
                        }
                    ):
                        st_d_prod_anon, _, _ = await _asgi_request(
                            fastapi_app, "GET", "/debug/test-latency", query_string="delay_ms=0"
                        )
                        st_d_prod_adm, _, _ = await _asgi_request(
                            fastapi_app,
                            "GET",
                            "/debug/test-latency",
                            query_string="delay_ms=0",
                            headers=admin_hdr,
                        )
                        _assert(
                            st_d_prod_anon == 401 and st_d_prod_adm == 404,
                            "/debug/test-latency unavailable in APP_ENV=production (anon=401, ADMIN=404)",
                        )

                    with _isolated_env_vars(
                        {
                            "AIOPS_AUTH_ENABLED": "true",
                            "AIOPS_AUTH_SECRET": _TEST_SECRET,
                            "APP_ENV": " DEVELOPMENT ",
                        }
                    ):
                        st_d_norm_anal, _, _ = await _asgi_request(
                            fastapi_app,
                            "GET",
                            "/debug/test-latency",
                            query_string="delay_ms=0",
                            headers=analyst_hdr,
                        )
                        st_d_norm_adm, _, _ = await _asgi_request(
                            fastapi_app,
                            "GET",
                            "/debug/test-latency",
                            query_string="delay_ms=0",
                            headers=admin_hdr,
                        )
                        _assert(
                            st_d_norm_anal == 403 and st_d_norm_adm == 200,
                            "/debug/test-latency handles normalized APP_ENV=' DEVELOPMENT ' (ANALYST=403, ADMIN=200)",
                        )

                    with _isolated_env_vars(
                        {
                            "AIOPS_AUTH_ENABLED": "true",
                            "AIOPS_AUTH_SECRET": _TEST_SECRET,
                            "APP_ENV": "staging",
                        }
                    ):
                        st_d_stg_anon, _, _ = await _asgi_request(
                            fastapi_app, "GET", "/debug/test-latency", query_string="delay_ms=0"
                        )
                        st_d_stg_adm, _, _ = await _asgi_request(
                            fastapi_app,
                            "GET",
                            "/debug/test-latency",
                            query_string="delay_ms=0",
                            headers=admin_hdr,
                        )
                        _assert(
                            st_d_stg_anon == 401 and st_d_stg_adm == 404,
                            "/debug/test-latency unavailable in APP_ENV=staging (anon=401, ADMIN=404)",
                        )

                    with _isolated_env_vars(
                        {
                            "AIOPS_AUTH_ENABLED": "true",
                            "AIOPS_AUTH_SECRET": _TEST_SECRET,
                            "APP_ENV": "producton",
                        }
                    ):
                        st_d_unk_adm, _, _ = await _asgi_request(
                            fastapi_app,
                            "GET",
                            "/debug/test-latency",
                            query_string="delay_ms=0",
                            headers=admin_hdr,
                        )
                        _assert(
                            st_d_unk_adm == 503,
                            "/debug/test-latency fails closed (503) for unknown APP_ENV",
                        )

                    with anomaly_detection._window_lock:
                        before_health_window = copy.deepcopy(list(anomaly_detection._window))

                    # Public health checks without exposing ecommerce_db name
                    with patch.object(app_main, "test_database_connection", return_value="ecommerce_db"):
                        st_h, _, _ = await _asgi_request(fastapi_app, "GET", "/health")
                        st_hdb, body_hdb, _ = await _asgi_request(fastapi_app, "GET", "/health/database")
                        _assert(
                            st_h == 200
                            and st_hdb == 200
                            and body_hdb == {"database": "postgresql", "status": "connected"}
                            and "ecommerce_db" not in json.dumps(body_hdb),
                            "GET /health and /health/database stay public without disclosing internal DB name",
                        )

                    # Logout bumps token_version and immediately invalidates older token
                    st_logout, _, _ = await _asgi_request(
                        fastapi_app, "POST", "/aiops/auth/logout", headers=viewer_hdr
                    )
                    st_after_logout, _, _ = await _asgi_request(
                        fastapi_app, "GET", "/aiops/auth/me", headers=viewer_hdr
                    )
                    _assert(
                        st_logout == 200 and st_after_logout == 401,
                        "POST /aiops/auth/logout immediately invalidates existing JWT via token_version",
                    )

                    # Health and auth logout/me calls must not append observations to LSTM rolling window
                    with anomaly_detection._window_lock:
                        _assert(
                            list(anomaly_detection._window) == before_health_window,
                            "Health and auth requests leave LSTM rolling window unchanged",
                        )

                    # Zero credentials/secrets/tokens leaked in logs
                    joined_logs = "\n".join(log_handler.messages)
                    _assert(
                        admin_pw not in joined_logs
                        and tokens["ADMIN"] not in joined_logs
                        and ingestor_key not in joined_logs
                        and _TEST_SECRET not in joined_logs,
                        "Passwords, JWTs, API keys, and signing secret are never logged",
                    )

            asyncio.run(_run())
    finally:
        app_main.logger.removeHandler(log_handler)


def test_cors_allowlist_and_preflight() -> None:
    print("\n[14] CORS environment allowlist, fail-closed production, & preflight")
    with _isolated_env_vars({"APP_ENV": "production", "AIOPS_CORS_ORIGINS": None}):
        _assert(
            auth.load_cors_origins() == [],
            "Production CORS fails closed to empty list when AIOPS_CORS_ORIGINS unset",
        )

    with _isolated_env_vars({"APP_ENV": "production", "AIOPS_CORS_ORIGINS": "*"}):
        wildcard_failed = False
        try:
            auth.load_cors_origins()
        except auth.AuthConfigurationError:
            wildcard_failed = True
        _assert(wildcard_failed, "Wildcard '*' CORS origin rejected in production")

    with _isolated_env_vars({"APP_ENV": "development", "AIOPS_CORS_ORIGINS": None}):
        _assert(
            auth.load_cors_origins() == list(auth.DEFAULT_DEV_CORS_ORIGINS),
            "Development defaults to the four Vite origins when AIOPS_CORS_ORIGINS unset",
        )

    with _isolated_env_vars(
        {
            "APP_ENV": "production",
            "AIOPS_CORS_ORIGINS": "https://ops.example.com/, https://sec.example.com",
        }
    ):
        cors_kwargs = app_main.get_cors_middleware_kwargs()
        _assert(
            cors_kwargs["allow_origins"] == ["https://ops.example.com", "https://sec.example.com"]
            and cors_kwargs["allow_credentials"] is False
            and cors_kwargs["allow_methods"] == ["GET", "POST", "PATCH", "OPTIONS"]
            and cors_kwargs["expose_headers"] == ["X-Request-ID"],
            "CORS middleware uses explicit origins, allow_credentials=False, and restricted methods/headers",
        )

        cors_test_app = FastAPI()
        cors_test_app.add_middleware(CORSMiddleware, **cors_kwargs)

        @cors_test_app.get("/ping")
        def _ping():
            return {"ok": True}

        async def _check_preflight():
            st_ok, _, hdrs_ok = await _asgi_request(
                cors_test_app,
                "OPTIONS",
                "/ping",
                headers={
                    "Origin": "https://ops.example.com",
                    "Access-Control-Request-Method": "PATCH",
                    "Access-Control-Request-Headers": "Authorization, X-API-Key",
                },
            )
            _assert(
                st_ok == 200
                and hdrs_ok.get("access-control-allow-origin") == "https://ops.example.com"
                and hdrs_ok.get("access-control-allow-credentials") is None,
                "Allowed CORS origin receives preflight approval without credentials header",
            )

            _, _, hdrs_bad = await _asgi_request(
                cors_test_app,
                "OPTIONS",
                "/ping",
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "GET",
                },
            )
            _assert(
                "access-control-allow-origin" not in hdrs_bad,
                "Unlisted origin receives no Access-Control-Allow-Origin header",
            )

        asyncio.run(_check_preflight())


def test_background_worker_with_authenticated_ingestion() -> None:
    print("\n[15] Background pipeline worker processes INGESTOR-authenticated logs")
    with _isolated_app_environment(), _isolated_env_vars(
        {
            "AIOPS_AUTH_ENABLED": "true",
            "AIOPS_AUTH_SECRET": _TEST_SECRET,
            "AIOPS_AUTO_ANALYZE_LOGS": "true",
        }
    ):
        async def _run():
            async with fastapi_app.router.lifespan_context(fastapi_app):
                key_obj = auth.generate_api_key("worker-shipper")
                base_ts = datetime.now(timezone.utc) - timedelta(seconds=30)
                batch = [
                    {
                        "timestamp_utc": (base_ts + timedelta(seconds=i)).isoformat(),
                        "source": "ecommerce_app",
                        "service": "checkout-api",
                        "severity": "INFO",
                        "event": "http_request",
                        "method": "GET",
                        "path": "/products/",
                        "status_code": 200,
                        "response_time_ms": 20.0 + i,
                        "request_id": f"req-wrk-auth-{i}",
                        "message": f"Worker auth test log {i}",
                    }
                    for i in range(10)
                ]
                with patch.object(
                    pipeline,
                    "evaluate_observation_window",
                    return_value=anomaly_detection.AnomalyResult(
                        window_ready=True,
                        is_anomaly=False,
                        reconstruction_error=0.005,
                        threshold=0.025899,
                        window_size=10,
                        feature_vector=[],
                        per_feature_errors=[],
                    ),
                ):
                    st, body, _ = await _asgi_request(
                        fastapi_app,
                        "POST",
                        "/aiops/logs/ingest",
                        json_body={"logs": batch},
                        headers={"X-API-Key": key_obj["api_key"]},
                    )
                    _assert(
                        st == 200 and body.get("persisted") == 10,
                        "Authenticated INGESTOR batch of 10 logs accepted",
                    )

                    def _all_ten_evaluated() -> bool:
                        with pipeline._SessionLocal() as s:
                            statuses = s.execute(
                                select(AiopsLogInferenceState.status).where(
                                    AiopsLogInferenceState.status.in_(
                                        ("completed", "insufficient_window")
                                    )
                                )
                            ).scalars().all()
                            return len(statuses) == 10

                    done = await _wait_until(_all_ten_evaluated, timeout=8.0, interval=0.05)
                    with pipeline._SessionLocal() as s:
                        all_statuses = s.execute(
                            select(AiopsLogInferenceState.status)
                        ).scalars().all()
                    completed_count = sum(1 for st_val in all_statuses if st_val == "completed")
                    insufficient_count = sum(1 for st_val in all_statuses if st_val == "insufficient_window")
                    _assert(
                        done
                        and len(all_statuses) == 10
                        and insufficient_count == 9
                        and completed_count == 1,
                        "Background pipeline worker evaluated all 10 authenticated ingest logs "
                        "(9 insufficient_window + 1 completed)",
                        f"done={done}, total={len(all_statuses)}, completed={completed_count}, "
                        f"insufficient={insufficient_count}",
                    )

        asyncio.run(_run())


def run_all_tests() -> int:
    print("=" * 70)
    print("  STAGE B4.2.4 — FASTAPI AUTHENTICATION, RBAC & PII TESTS")
    print("=" * 70)

    test_disabled_auth_compatibility_and_auth_route_enforcement()
    test_enabled_auth_startup_fail_closed_validation()
    test_login_me_logout_and_full_rbac_matrix()
    test_cors_allowlist_and_preflight()
    test_background_worker_with_authenticated_ingestion()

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
