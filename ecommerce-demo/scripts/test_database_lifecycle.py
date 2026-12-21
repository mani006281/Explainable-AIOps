"""
ecommerce-demo/scripts/test_database_lifecycle.py
===============================================
Stage 1.7 isolated tests for database pool configuration, bounded env parsing,
sanitized `/health/database` failure handling, and FastAPI lifespan cleanup.

Safety:
* Sets dummy isolated DB credentials before importing `app.*` if unset and
  installs a fail-closed `do_connect` guard on `app.database.engine`.
* Uses ONLY temporary file-backed SQLite databases (`WAL` + `NullPool` +
  `BEGIN IMMEDIATE` + `PRAGMA foreign_keys=ON`) for lifespan tests.
* NEVER connects to PostgreSQL, executes migrations, or exposes secrets.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import OperationalError, TimeoutError as SQLAlchemyTimeoutError
from sqlalchemy.pool import NullPool

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

# Ensure imports remain safe even if .env is absent in isolated CI runners.
os.environ.setdefault("ECOMMERCE_DB_USER", "isolated_test_user")
os.environ.setdefault("ECOMMERCE_DB_PASSWORD", "isolated_test_password")
os.environ.setdefault("ECOMMERCE_DB_HOST", "127.0.0.1")
os.environ.setdefault("ECOMMERCE_DB_PORT", "1")
os.environ.setdefault("ECOMMERCE_DB_NAME", "isolated_test_only")

import app.anomaly_detection as anomaly_detection
import app.auth as auth
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
from app.main import app as fastapi_app


@event.listens_for(app_db.engine, "do_connect")
def _block_pg_do_connect(_dialect, _conn_rec, _cargs, _cparams):
    raise RuntimeError("Blocked accidental PostgreSQL connection in isolated test suite.")


_passed = 0
_failed = 0
_failed_names: list[str] = []

_POOL_ENV_KEYS = (
    "ECOMMERCE_DB_POOL_RECYCLE",
    "ECOMMERCE_DB_POOL_SIZE",
    "ECOMMERCE_DB_MAX_OVERFLOW",
    "ECOMMERCE_DB_POOL_TIMEOUT",
    "ECOMMERCE_DB_CONNECT_TIMEOUT",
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
def _isolated_env_vars(overrides: dict[str, str | None]):
    keys = set(overrides.keys()) | set(_POOL_ENV_KEYS) | {
        "APP_ENV",
        "AIOPS_AUTH_ENABLED",
        "AIOPS_AUTH_SECRET",
        "AIOPS_CORS_ORIGINS",
        "AIOPS_AUTO_ANALYZE_LOGS",
    }
    saved = {k: os.environ.get(k) for k in keys}
    try:
        for k, v in overrides.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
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
        tmpdir = tempfile.TemporaryDirectory(prefix="aiops_stage1_7_")
        db_file = Path(tmpdir.name) / "db_lifecycle_test.db"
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
        stopped = pipeline.stop_pipeline_worker(timeout=5.0)
        worker_status = pipeline.get_pipeline_worker_status()
        if not (stopped and not worker_status["thread_alive"]):
            stopped = pipeline.stop_pipeline_worker(timeout=5.0)
            worker_status = pipeline.get_pipeline_worker_status()

        if not (stopped and not worker_status["thread_alive"]):
            raise RuntimeError(
                f"Pipeline worker remained alive after bounded shutdown attempts: {worker_status}"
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
                    tmpdir.cleanup()


class _MemoryLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[tuple[str, str, dict]] = []

    def emit(self, record: logging.LogRecord) -> None:
        ctx = getattr(record, "context", None)
        ev = getattr(record, "event", "")
        self.records.append(
            (ev, record.getMessage(), dict(ctx) if isinstance(ctx, dict) else {})
        )


async def _asgi_request(
    method: str,
    path: str,
    *,
    raise_server_exceptions: bool = True,
) -> tuple[int, dict, dict[str, str]]:
    raw_headers = [(b"host", b"testserver")]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent = False

    async def receive():
        nonlocal sent
        sent = True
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

    try:
        await fastapi_app(scope, receive, send)
    except Exception:
        if raise_server_exceptions:
            raise
    raw = b"".join(resp_chunks)
    parsed = json.loads(raw.decode("utf-8")) if raw else {}
    return status_code, parsed, resp_headers


def test_pool_configuration_and_validation() -> None:
    print("\n[1-2] Database pool configuration, bounded parsing & invalid rejection")
    _assert(
        app_db.engine.pool._pre_ping is True
        and app_db.engine.pool._recycle == app_db.POOL_CONFIG.pool_recycle
        and app_db.engine.pool.size() == app_db.POOL_CONFIG.pool_size
        and app_db.engine.pool._max_overflow == app_db.POOL_CONFIG.max_overflow
        and app_db.engine.pool._timeout == app_db.POOL_CONFIG.pool_timeout,
        "app.database.engine enforces pool_pre_ping=True and POOL_CONFIG pool bounds",
    )

    with _isolated_env_vars({k: None for k in _POOL_ENV_KEYS}):
        default_cfg = app_db.load_database_pool_config()
        _assert(
            default_cfg.pool_recycle == 1800
            and default_cfg.pool_size == 10
            and default_cfg.max_overflow == 20
            and default_cfg.pool_timeout == 15
            and default_cfg.connect_timeout == 10,
            "Default pool config matches documented production defaults (1800/10/20/15/10)",
        )

    with _isolated_env_vars(
        {
            "ECOMMERCE_DB_POOL_RECYCLE": " 900 ",
            "ECOMMERCE_DB_POOL_SIZE": "25",
            "ECOMMERCE_DB_MAX_OVERFLOW": "0",
            "ECOMMERCE_DB_POOL_TIMEOUT": "30",
            "ECOMMERCE_DB_CONNECT_TIMEOUT": "5",
        }
    ):
        custom_cfg = app_db.load_database_pool_config()
        _assert(
            custom_cfg.pool_recycle == 900
            and custom_cfg.pool_size == 25
            and custom_cfg.max_overflow == 0
            and custom_cfg.pool_timeout == 30
            and custom_cfg.connect_timeout == 5,
            "Bounded custom pool environment overrides parse cleanly",
        )

    with _isolated_env_vars({k: "   " for k in _POOL_ENV_KEYS}):
        blank_cfg = app_db.load_database_pool_config()
        _assert(
            blank_cfg == app_db.DatabasePoolConfig(),
            "Whitespace-only pool env vars fall back to safe defaults",
        )

    invalid_cases = (
        ("ECOMMERCE_DB_POOL_RECYCLE", "not-an-int"),
        ("ECOMMERCE_DB_POOL_RECYCLE", "59"),
        ("ECOMMERCE_DB_POOL_RECYCLE", "86401"),
        ("ECOMMERCE_DB_POOL_SIZE", "10.5"),
        ("ECOMMERCE_DB_POOL_SIZE", "0"),
        ("ECOMMERCE_DB_POOL_SIZE", "101"),
        ("ECOMMERCE_DB_MAX_OVERFLOW", "-1"),
        ("ECOMMERCE_DB_MAX_OVERFLOW", "101"),
        ("ECOMMERCE_DB_POOL_TIMEOUT", "0"),
        ("ECOMMERCE_DB_POOL_TIMEOUT", "121"),
        ("ECOMMERCE_DB_CONNECT_TIMEOUT", "0"),
        ("ECOMMERCE_DB_CONNECT_TIMEOUT", "61"),
    )
    for key, bad_val in invalid_cases:
        with _isolated_env_vars({key: bad_val}):
            rejected = False
            try:
                app_db.load_database_pool_config()
            except RuntimeError:
                rejected = True
            _assert(rejected, f"Invalid {key}={bad_val!r} fails closed with RuntimeError")

    with patch.object(app_db.engine, "dispose") as mock_dispose:
        app_db.dispose_database_engine()
        _assert(mock_dispose.call_count == 1, "dispose_database_engine() delegates to engine.dispose()")


def test_database_health_endpoint() -> None:
    print("\n[3-5] /health/database 200 success & sanitized 503 failure handling")
    handler = _MemoryLogHandler()
    app_main.logger.addHandler(handler)
    try:
        async def _run():
            with patch.object(app_main, "test_database_connection", return_value="ecommerce_db"):
                st_ok, body_ok, _ = await _asgi_request("GET", "/health/database")
                _assert(
                    st_ok == 200
                    and body_ok == {"database": "postgresql", "status": "connected"}
                    and "ecommerce_db" not in json.dumps(body_ok),
                    "/health/database returns HTTP 200 without disclosing DB name",
                )

            sensitive_err = OperationalError(
                "SELECT current_database();",
                {},
                Exception("FATAL: password authentication failed for user prod_secret_user on ecommerce_db postgresql://prod_secret_user:TopSecretPass!@10.0.0.5:5432/ecommerce_db"),
            )
            with patch.object(app_main, "test_database_connection", side_effect=sensitive_err):
                st_err, body_err, hdrs_err = await _asgi_request("GET", "/health/database")
                serialized_resp = json.dumps(body_err) + json.dumps(hdrs_err)
                _assert(
                    st_err == 503
                    and body_err == {"database": "postgresql", "status": "unavailable"},
                    "/health/database catches OperationalError and returns HTTP 503 unavailable",
                )
                _assert(
                    "ecommerce_db" not in serialized_resp
                    and "TopSecretPass!" not in serialized_resp
                    and "prod_secret_user" not in serialized_resp
                    and "postgresql://" not in serialized_resp,
                    "/health/database 503 response leaks no DB name, user, password, or DSN",
                )

            with patch.object(
                app_main,
                "test_database_connection",
                side_effect=SQLAlchemyTimeoutError("QueuePool limit overflow"),
            ):
                st_to, body_to, _ = await _asgi_request("GET", "/health/database")
                _assert(
                    st_to == 503
                    and body_to == {"database": "postgresql", "status": "unavailable"},
                    "/health/database catches SQLAlchemy TimeoutError and returns HTTP 503",
                )

            # Non-SQLAlchemyError must not be disguised as 503 DB unavailability
            with patch.object(
                app_main,
                "test_database_connection",
                side_effect=RuntimeError("unexpected non-sqlalchemy error"),
            ):
                st_non_sa, body_non_sa, _ = await _asgi_request(
                    "GET",
                    "/health/database",
                    raise_server_exceptions=False,
                )
            _assert(
                st_non_sa == 500
                and st_non_sa != 503
                and body_non_sa == {"detail": "Internal server error"},
                "/health/database does not convert RuntimeError to HTTP 503 (returns HTTP 500)",
            )

            all_logs = json.dumps(handler.records)
            _assert(
                "TopSecretPass!" not in all_logs
                and "prod_secret_user" not in all_logs
                and "ecommerce_db" not in all_logs
                and "postgresql://" not in all_logs,
                "Health failure logs contain no credentials, DB name, or DSN",
            )

        asyncio.run(_run())
    finally:
        app_main.logger.removeHandler(handler)


def test_lifespan_shutdown_ordering_and_engine_isolation() -> None:
    print("\n[6-8] Lifespan worker-before-dispose ordering, SQLite preservation & failure guards")
    handler = _MemoryLogHandler()
    app_main.logger.addHandler(handler)
    try:
        # 6 & 7: Worker stops before default_engine.dispose; isolated SQLite engine is never disposed
        with _isolated_app_environment() as sqlite_engine, _isolated_env_vars(
            {
                "APP_ENV": "test",
                "AIOPS_AUTH_ENABLED": "false",
                "AIOPS_AUTO_ANALYZE_LOGS": "false",
            }
        ):
            call_order: list[str] = []
            orig_stop = pipeline.stop_pipeline_worker
            orig_sqlite_dispose = sqlite_engine.dispose
            sqlite_dispose_calls = 0

            def _tracked_stop(*args, **kwargs):
                res = orig_stop(*args, **kwargs)
                call_order.append("stop_pipeline_worker")
                return res

            def _tracked_default_dispose():
                call_order.append("default_engine.dispose")

            def _tracked_sqlite_dispose(*args, **kwargs):
                nonlocal sqlite_dispose_calls
                sqlite_dispose_calls += 1
                return orig_sqlite_dispose(*args, **kwargs)

            async def _run_ordered():
                with (
                    patch.object(app_main, "stop_pipeline_worker", side_effect=_tracked_stop),
                    patch.object(app_main.default_engine, "dispose", side_effect=_tracked_default_dispose),
                    patch.object(sqlite_engine, "dispose", side_effect=_tracked_sqlite_dispose),
                ):
                    async with fastapi_app.router.lifespan_context(fastapi_app):
                        pass

            asyncio.run(_run_ordered())
            _assert(
                call_order == ["stop_pipeline_worker", "default_engine.dispose"],
                "Lifespan stops pipeline worker before disposing default_engine",
                f"call_order={call_order}",
            )
            _assert(
                sqlite_dispose_calls == 0,
                "Lifespan never disposes isolated SQLite test engine",
            )
            with sqlite_engine.connect() as conn:
                _assert(
                    conn.execute(text("SELECT 1")).scalar() == 1,
                    "Isolated SQLite engine remains usable after lifespan exit",
                )

        # 6b: Partial startup failure still triggers worker stop & default engine disposal and preserves startup error
        with _isolated_app_environment() as sqlite_engine, _isolated_env_vars(
            {
                "APP_ENV": "test",
                "AIOPS_AUTH_ENABLED": "false",
                "AIOPS_AUTO_ANALYZE_LOGS": "false",
            }
        ):
            partial_order: list[str] = []

            def _tracked_partial_stop(*args, **kwargs):
                partial_order.append("stop_pipeline_worker")
                return True

            def _tracked_partial_dispose():
                partial_order.append("default_engine.dispose")

            async def _run_partial_fail():
                with (
                    patch.object(app_main, "init_pipeline_store", side_effect=RuntimeError("partial_startup_boom")),
                    patch.object(app_main, "stop_pipeline_worker", side_effect=_tracked_partial_stop),
                    patch.object(app_main, "get_pipeline_worker_status", return_value={"thread_alive": False}),
                    patch.object(app_main.default_engine, "dispose", side_effect=_tracked_partial_dispose),
                ):
                    async with fastapi_app.router.lifespan_context(fastapi_app):
                        pass

            caught_msg = ""
            try:
                asyncio.run(_run_partial_fail())
            except RuntimeError as exc:
                caught_msg = str(exc)

            _assert(
                caught_msg == "partial_startup_boom"
                and partial_order == ["stop_pipeline_worker", "default_engine.dispose"],
                "Partial startup failure runs cleanup in order and preserves original exception",
            )

        # 6c: Cleanup exception must not mask primary startup/runtime exception
        with _isolated_app_environment(), _isolated_env_vars(
            {
                "APP_ENV": "test",
                "AIOPS_AUTH_ENABLED": "false",
                "AIOPS_AUTO_ANALYZE_LOGS": "false",
            }
        ):
            async def _run_primary_plus_cleanup_error():
                with (
                    patch.object(app_main, "get_pipeline_worker_status", return_value={"thread_alive": False}),
                    patch.object(app_main.default_engine, "dispose", side_effect=RuntimeError("cleanup_boom")),
                ):
                    async with fastapi_app.router.lifespan_context(fastapi_app):
                        raise RuntimeError("primary_runtime_boom")

            preserved_msg = ""
            try:
                asyncio.run(_run_primary_plus_cleanup_error())
            except RuntimeError as exc:
                preserved_msg = str(exc)

            _assert(
                preserved_msg == "primary_runtime_boom",
                "Cleanup exception does not hide original lifespan runtime exception",
            )

        # 8: Worker still alive after failed shutdown skips default_engine.dispose() and logs sanitized warning
        for stop_ret, alive_ret, desc in (
            (False, True, "stop_pipeline_worker=False & thread_alive=True"),
            (True, True, "stop_pipeline_worker=True & thread_alive=True"),
        ):
            handler.records.clear()
            with _isolated_app_environment(), _isolated_env_vars(
                {
                    "APP_ENV": "test",
                    "AIOPS_AUTH_ENABLED": "false",
                    "AIOPS_AUTO_ANALYZE_LOGS": "false",
                }
            ):
                async def _run_alive_worker():
                    with (
                        patch.object(app_main, "stop_pipeline_worker", return_value=stop_ret),
                        patch.object(
                            app_main,
                            "get_pipeline_worker_status",
                            return_value={"thread_alive": alive_ret},
                        ),
                        patch.object(app_main.default_engine, "dispose") as mock_dispose,
                    ):
                        async with fastapi_app.router.lifespan_context(fastapi_app):
                            pass
                        return mock_dispose.call_count

                dispose_calls = asyncio.run(_run_alive_worker())
                warn_events = [ev for ev, _, _ in handler.records if ev == "lifespan_engine_dispose_skipped"]
                _assert(
                    dispose_calls == 0 and len(warn_events) == 1,
                    f"Skips default_engine.dispose() and logs warning when {desc}",
                )
    finally:
        app_main.logger.removeHandler(handler)


def run_all_tests() -> int:
    print("=" * 72)
    print("  STAGE 1.7 — DATABASE POOL, HEALTH CHECK & LIFESPAN TEST SUITE")
    print("=" * 72)

    test_pool_configuration_and_validation()
    test_database_health_endpoint()
    test_lifespan_shutdown_ordering_and_engine_isolation()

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
