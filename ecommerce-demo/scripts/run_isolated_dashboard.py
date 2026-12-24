"""
ecommerce-demo/scripts/run_isolated_dashboard.py
================================================
Standalone temporary runtime runner for end-to-end Explainable-AIOps browser
authentication and RBAC testing against ONE isolated, file-backed SQLite DB.

Safety Guarantees:
* Overrides DB & auth env vars BEFORE importing `app.*` so `.env` credentials
  and production `ecommerce_db` settings are never touched.
* Installs fail-closed SQLAlchemy hooks on `default_engine` to block any
  accidental PostgreSQL connection before a socket is opened.
* Redirects `incident_store`, `log_ingestion`, `log_anomaly_pipeline`, and
  `auth` to the exact same WAL + NullPool + BEGIN IMMEDIATE temporary SQLite
  engine located outside the repository.
* Patches `app.main.test_database_connection` locally so `/health/database`
  does not contact PostgreSQL.
* Runs the real FastAPI app & real lifespan (single process, workers=1,
  reload=False) and cleans up temp storage only after worker shutdown.
"""

from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ECOMMERCE_ROOT.parent

CROSS_SERVICE_TRACE_REQUEST_ID = "req-qa-seed-0001"
CROSS_SERVICE_TRACE_EVENTS: tuple[str, ...] = (
    "gateway_request_forwarded",
    "payment_downstream_timeout",
)
EXPECTED_CROSS_SERVICE_TRACE_SERVICES: tuple[str, ...] = (
    "auth-gateway",
    "orders-service",
    "payments-service",
)


def _configure_isolated_environment() -> None:
    """
    Set isolated process environment variables BEFORE importing `app.*`.

    python-dotenv's default `load_dotenv(..., override=False)` in `app/database.py`
    preserves existing process environment keys, ensuring `.env` cannot overwrite
    these isolated settings.
    """
    if "app.database" in sys.modules or "app.main" in sys.modules:
        raise RuntimeError(
            "App modules were imported before isolated environment setup."
        )

    ephemeral_jwt_secret = secrets.token_urlsafe(48)
    if len(ephemeral_jwt_secret) < 32 or ephemeral_jwt_secret != ephemeral_jwt_secret.strip():
        raise RuntimeError("Generated ephemeral JWT secret failed strength validation.")

    isolated_env = {
        "ECOMMERCE_DB_USER": "isolated_test_user",
        "ECOMMERCE_DB_PASSWORD": "isolated_test_password",
        "ECOMMERCE_DB_HOST": "127.0.0.1",
        "ECOMMERCE_DB_PORT": "1",
        "ECOMMERCE_DB_NAME": "isolated_dashboard_test_only",
        "AIOPS_AUTH_ENABLED": "true",
        "AIOPS_AUTH_SECRET": ephemeral_jwt_secret,
        "AIOPS_AUTH_TOKEN_TTL_MINUTES": "480",
        "APP_ENV": "development",
        "AIOPS_CORS_ORIGINS": (
            "http://localhost:5173,"
            "http://127.0.0.1:5173,"
            "http://localhost:5174,"
            "http://127.0.0.1:5174"
        ),
        "AIOPS_AUTO_ANALYZE_LOGS": "true",
    }
    for key, value in isolated_env.items():
        os.environ[key] = value


_configure_isolated_environment()

if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

import uvicorn
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

import app.auth as auth
import app.database as app_db
import app.incident_store as incident_store
import app.log_anomaly_pipeline as pipeline
import app.log_ingestion as log_ingestion
import app.main as app_main
from app.incident_models import AiopsIncident, AiopsLog


def _assert_path_outside_repo(target_path: Path, repo_root: Path) -> None:
    resolved_target = target_path.resolve()
    resolved_repo = repo_root.resolve()
    try:
        resolved_target.relative_to(resolved_repo)
        inside_repo = True
    except ValueError:
        inside_repo = False

    if inside_repo:
        raise RuntimeError(
            f"Temporary SQLite path must reside outside the repository: {resolved_target}"
        )


def _build_isolated_sqlite_engine(db_path: Path) -> Engine:
    """Create a WAL-enabled file-backed SQLite engine matching Stage B2/B4 tests."""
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


def _verify_sqlite_engine(sqlite_engine: Engine) -> None:
    """Verify foreign keys, WAL mode, and BEGIN IMMEDIATE + nested savepoints work."""
    if sqlite_engine.dialect.name != "sqlite":
        raise RuntimeError(
            f"Expected sqlite dialect, got {sqlite_engine.dialect.name!r}"
        )

    with sqlite_engine.begin() as conn:
        fk_enabled = conn.execute(text("PRAGMA foreign_keys")).scalar()
        journal_mode = str(conn.execute(text("PRAGMA journal_mode")).scalar() or "").lower()
        if int(fk_enabled or 0) != 1:
            raise RuntimeError(f"PRAGMA foreign_keys failed to enable (got {fk_enabled!r}).")
        if journal_mode != "wal":
            raise RuntimeError(f"PRAGMA journal_mode=WAL failed (got {journal_mode!r}).")
        with conn.begin_nested():
            probe_val = conn.execute(text("SELECT 1")).scalar()
            if probe_val != 1:
                raise RuntimeError("SQLite nested savepoint probe failed.")


def _install_fail_closed_pg_guards() -> tuple[object, object]:
    """Block any direct runtime access to default PostgreSQL engine fail-closed."""

    @event.listens_for(app_db.engine, "do_connect")
    def _block_pg_do_connect(_dialect, _conn_rec, _cargs, _cparams):
        raise RuntimeError(
            "FAIL-CLOSED ISOLATION GUARD: Blocked TCP attempt to default PostgreSQL engine."
        )

    @event.listens_for(app_db.engine, "connect")
    def _block_pg_connect(_dbapi_conn, _connection_record):
        raise RuntimeError(
            "FAIL-CLOSED ISOLATION GUARD: Blocked connection to default PostgreSQL engine."
        )

    def _blocked_db_health():
        raise RuntimeError(
            "FAIL-CLOSED ISOLATION GUARD: Unpatched test_database_connection() called."
        )

    def _isolated_main_health_check() -> str:
        # Local non-DB health stub for dashboard GET /health/database polling.
        return "isolated_sqlite_test_only"

    app_db.test_database_connection = _blocked_db_health
    app_main.test_database_connection = _isolated_main_health_check
    return _block_pg_do_connect, _isolated_main_health_check


def _bind_and_verify_stores(
    sqlite_engine: Engine,
    expected_health_stub: object,
    expected_do_connect_guard: object,
) -> None:
    """Bind all four AIOps stores to the single shared SQLite engine and assert isolation."""
    incident_store.configure_incident_store(sqlite_engine)
    log_ingestion.configure_log_store(sqlite_engine)
    pipeline.configure_pipeline_store(sqlite_engine)
    auth.configure_auth_store(sqlite_engine)

    store_specs = [
        ("incident_store", incident_store),
        ("log_ingestion", log_ingestion),
        ("log_anomaly_pipeline", pipeline),
        ("auth", auth),
    ]

    for store_name, store_mod in store_specs:
        with store_mod._db_lock:
            active = store_mod._active_engine
        if active is not sqlite_engine:
            raise RuntimeError(f"{store_name}._active_engine is not bound to sqlite_engine.")
        if active is app_db.engine:
            raise RuntimeError(f"{store_name}._active_engine is still bound to default_engine.")
        if active.dialect.name != "sqlite":
            raise RuntimeError(
                f"{store_name}._active_engine has unexpected dialect {active.dialect.name!r}."
            )

    if app_main.test_database_connection is not expected_health_stub:
        raise RuntimeError("app.main.test_database_connection patch was not applied.")
    if not event.contains(app_db.engine, "do_connect", expected_do_connect_guard):
        raise RuntimeError("Fail-closed PostgreSQL do_connect guard is not active.")


def _seed_temporary_operators() -> list[tuple[str, str, str]]:
    """Create ADMIN, ANALYST, and VIEWER temporary operator accounts in SQLite."""
    specs = [
        ("qa_admin", "QA Administrator", "ADMIN"),
        ("qa_analyst", "QA Analyst", "ANALYST"),
        ("qa_viewer", "QA Viewer", "VIEWER"),
    ]
    created: list[tuple[str, str, str]] = []
    for username, display_name, expected_role in specs:
        temp_password = secrets.token_urlsafe(14)
        user_record = auth.create_user(
            username=username,
            display_name=display_name,
            password=temp_password,
            role=expected_role,
            is_active=True,
        )
        if user_record.get("role") != expected_role:
            raise RuntimeError(
                f"Created user {username!r} had unexpected role {user_record.get('role')!r}."
            )
        created.append((username, expected_role, temp_password))
    return created


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run Explainable-AIOps against an isolated temporary SQLite database "
            "for browser RBAC QA and optional 200-log demo seeding."
        )
    )
    parser.add_argument(
        "--include-demo-logs",
        action="store_true",
        default=False,
        help=(
            "Seed the standard QA incident + 2 QA logs along with 200 realistic "
            "demo logs (202 total) before starting Uvicorn."
        ),
    )
    parser.add_argument(
        "--include-cross-service-trace",
        action="store_true",
        default=False,
        help=(
            "Requires --include-demo-logs. After verifying the 202-log baseline, "
            "idempotently seed 2 additional logs sharing req-qa-seed-0001 across "
            "auth-gateway and payments-service (204 total across 3 services)."
        ),
    )
    args = parser.parse_args(argv)
    if args.include_cross_service_trace and not args.include_demo_logs:
        parser.error(
            "--include-cross-service-trace requires --include-demo-logs so the "
            "202-log baseline and req-qa-seed-0001 incident exist first."
        )
    return args


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_cross_service_trace_entries(anchor_ts: datetime) -> list[dict[str, Any]]:
    """
    Build two deterministic cross-service trace logs sharing `req-qa-seed-0001`
    outside the incident's +-30s endpoint window and on distinct services/paths.
    """
    utc_anchor = _normalize_utc(anchor_ts)
    return [
        {
            "timestamp_utc": (utc_anchor - timedelta(seconds=90)).isoformat(),
            "service": "auth-gateway",
            "source": "cloud_api",
            "severity": "INFO",
            "event": "gateway_request_forwarded",
            "request_id": CROSS_SERVICE_TRACE_REQUEST_ID,
            "method": "POST",
            "path": "/gateway/checkout",
            "status_code": 200,
            "response_time_ms": 24.6,
            "message": "Upstream gateway validated operator session and forwarded checkout request",
            "context": {
                "demo_dataset": "cross_service_trace_v1",
                "hop": "upstream_gateway",
            },
        },
        {
            "timestamp_utc": (utc_anchor + timedelta(seconds=45)).isoformat(),
            "service": "payments-service",
            "source": "cloud_api",
            "severity": "ERROR",
            "event": "payment_downstream_timeout",
            "request_id": CROSS_SERVICE_TRACE_REQUEST_ID,
            "method": "POST",
            "path": "/payments/",
            "status_code": 502,
            "response_time_ms": 1840.5,
            "error_type": "GatewayError",
            "message": "Downstream payment authorization failed with 502 Bad Gateway after order timeout",
            "context": {
                "demo_dataset": "cross_service_trace_v1",
                "hop": "downstream_payment",
            },
        },
    ]


def _seed_cross_service_trace_dataset(sqlite_engine: Engine) -> dict[str, Any]:
    """
    Opt-in idempotent seeding after the 202-log baseline verification:
    inserts 2 cross-service trace logs for `req-qa-seed-0001` into isolated SQLite.
    """
    if sqlite_engine.dialect.name != "sqlite":
        raise RuntimeError(f"Expected sqlite dialect, got {sqlite_engine.dialect.name!r}")

    with log_ingestion._db_lock:
        if log_ingestion._active_engine is not sqlite_engine:
            raise RuntimeError("log_ingestion is not bound to the isolated sqlite_engine.")
        if log_ingestion._active_engine is app_db.engine:
            raise RuntimeError("Refusing to seed when log_ingestion points to default_engine.")

    with sqlite_engine.connect() as conn:
        anchor_ts = conn.execute(
            select(AiopsIncident.timestamp_utc)
            .order_by(AiopsIncident.id.asc())
            .limit(1)
        ).scalar_one_or_none()
        if anchor_ts is None:
            raise RuntimeError(
                "Cross-service trace seeding requires the baseline QA incident to exist first."
            )

        existing_events = set(
            conn.execute(
                select(AiopsLog.event).where(
                    AiopsLog.request_id == CROSS_SERVICE_TRACE_REQUEST_ID,
                    AiopsLog.event.in_(CROSS_SERVICE_TRACE_EVENTS),
                )
            )
            .scalars()
            .all()
        )

    candidates = build_cross_service_trace_entries(anchor_ts)
    missing_entries = [
        entry for entry in candidates if entry["event"] not in existing_events
    ]
    already_present = len(candidates) - len(missing_entries)
    inserted = 0

    if missing_entries:
        batch_res = log_ingestion.ingest_log_batch(missing_entries)
        if (
            batch_res.get("persisted") != len(missing_entries)
            or batch_res.get("failed", 0) != 0
            or batch_res.get("storage_backend") != "sqlite"
        ):
            raise RuntimeError(
                "Cross-service trace persistence verification failed: "
                f"persisted={batch_res.get('persisted')!r}, "
                f"failed={batch_res.get('failed')!r}, "
                f"storage_backend={batch_res.get('storage_backend')!r}"
            )
        inserted = int(batch_res["persisted"])

    with sessionmaker(bind=sqlite_engine, expire_on_commit=False)() as session:
        total_logs = len(session.execute(select(AiopsLog.log_id)).scalars().all())
        shared_rows = session.execute(
            select(AiopsLog)
            .where(AiopsLog.request_id == CROSS_SERVICE_TRACE_REQUEST_ID)
            .order_by(AiopsLog.timestamp_utc.asc(), AiopsLog.id.asc())
        ).scalars().all()

    if total_logs != 204:
        raise RuntimeError(
            f"Cross-service trace mode expected 204 total logs (202 baseline + 2 trace), found {total_logs}."
        )
    if len(shared_rows) != 3:
        raise RuntimeError(
            f"Expected exactly 3 logs for {CROSS_SERVICE_TRACE_REQUEST_ID}, found {len(shared_rows)}."
        )

    services_found = sorted({str(row.service) for row in shared_rows})
    if services_found != sorted(EXPECTED_CROSS_SERVICE_TRACE_SERVICES):
        raise RuntimeError(
            f"Expected services {list(EXPECTED_CROSS_SERVICE_TRACE_SERVICES)}, got {services_found}."
        )

    events_found = {str(row.event) for row in shared_rows}
    missing_trace_events = [
        ev for ev in CROSS_SERVICE_TRACE_EVENTS if ev not in events_found
    ]
    if missing_trace_events:
        raise RuntimeError(
            f"Missing cross-service trace event marker(s): {missing_trace_events}."
        )

    # Ensure pre-seeded logs precede lifespan AiopsLogPipelineCheckpoint.activated_at_utc.
    time.sleep(0.02)
    return {
        "inserted": inserted,
        "already_present": already_present,
        "total_logs": total_logs,
        "shared_request_id": CROSS_SERVICE_TRACE_REQUEST_ID,
        "shared_log_count": len(shared_rows),
        "services": services_found,
    }


def _seed_demo_mode_dataset(db_path: Path, sqlite_engine: Engine) -> dict[str, int]:
    """
    Opt-in Demo Mode seeding before Uvicorn starts:
    1. Runs the existing unmodified `seed_isolated_dashboard.py` (1 incident + 2 QA logs).
    2. Runs `seed_demo_logs.py` in-process (200 realistic demo logs, 0 incidents/users).
    3. Verifies 202 total logs in SQLite and waits briefly so lifespan activation
       checkpoint is strictly newer than pre-seeded `ingested_at` timestamps.
    """
    if not incident_store.init_incident_store() or not log_ingestion.init_log_store():
        raise RuntimeError("Failed to initialize incident/log stores before demo seeding.")

    qa_seeder_script = ECOMMERCE_ROOT / "scripts" / "seed_isolated_dashboard.py"
    if not qa_seeder_script.is_file():
        raise RuntimeError(f"Expected QA seeder script not found: {qa_seeder_script}")

    qa_proc = subprocess.run(
        [sys.executable, str(qa_seeder_script), "--db-path", str(db_path)],
        cwd=str(ECOMMERCE_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    if qa_proc.returncode != 0:
        raise RuntimeError(
            f"QA baseline seeding failed (exit={qa_proc.returncode}): {qa_proc.stderr.strip()}"
        )

    with sqlite_engine.connect() as conn:
        anchor_ts = conn.execute(
            select(AiopsIncident.timestamp_utc)
            .order_by(AiopsIncident.id.asc())
            .limit(1)
        ).scalar_one_or_none()

    import scripts.seed_demo_logs as seed_demo_logs

    demo_result = seed_demo_logs.seed_demo_logs(sqlite_engine, reference_ts=anchor_ts)
    with sqlite_engine.connect() as conn:
        total_logs = len(conn.execute(select(AiopsLog.log_id)).scalars().all())
        total_incidents = len(conn.execute(select(AiopsIncident.incident_id)).scalars().all())

    if total_logs != 202:
        raise RuntimeError(
            f"Demo Mode expected 202 total logs (2 QA + 200 demo), found {total_logs}."
        )

    # Ensure pre-seeded logs precede lifespan AiopsLogPipelineCheckpoint.activated_at_utc.
    time.sleep(0.02)
    return {
        "qa_logs": total_logs - int(demo_result["inserted"]) - int(demo_result["already_present"]),
        "demo_logs": int(demo_result["inserted"]) + int(demo_result["already_present"]),
        "total_logs": total_logs,
        "incidents": total_incidents,
    }


def main(argv: Optional[list[str]] = None) -> int:
    args = _parse_args(argv)
    tmpdir = tempfile.TemporaryDirectory(prefix="aiops_isolated_dashboard_")
    db_path = Path(tmpdir.name) / "isolated_dashboard.db"
    sqlite_engine: Engine | None = None
    exit_code = 0

    try:
        _assert_path_outside_repo(db_path, REPO_ROOT)
        sqlite_engine = _build_isolated_sqlite_engine(db_path)
        _verify_sqlite_engine(sqlite_engine)

        pg_guard, health_stub = _install_fail_closed_pg_guards()
        _bind_and_verify_stores(sqlite_engine, health_stub, pg_guard)

        auth_cfg = auth.load_auth_config(require_secret=True)
        if not auth_cfg.auth_enabled:
            raise RuntimeError("Authentication must be enabled for isolated dashboard testing.")
        cors_origins = auth.load_cors_origins()
        if not cors_origins:
            raise RuntimeError("CORS origins must not be empty in isolated development mode.")

        operators = _seed_temporary_operators()
        demo_summary: Optional[dict[str, int]] = None
        cross_service_summary: Optional[dict[str, Any]] = None
        if args.include_demo_logs:
            demo_summary = _seed_demo_mode_dataset(db_path, sqlite_engine)
            if args.include_cross_service_trace:
                cross_service_summary = _seed_cross_service_trace_dataset(sqlite_engine)

        print("=" * 72)
        print("EXPLAINABLE-AIOPS ISOLATED DASHBOARD TEST RUNNER")
        print("=" * 72)
        print("Backend URL        : http://127.0.0.1:8000")
        print("Dashboard Dev URL  : http://localhost:5173 (npm run dev in dashboard/)")
        print(f"Temp SQLite DB     : {db_path}")
        print("Auth Mode          : AIOPS_AUTH_ENABLED=true (ephemeral secret active)")
        print("PostgreSQL Guard   : Active (default_engine blocked fail-closed)")
        print("INGESTOR Keys      : None created")
        if demo_summary is not None:
            if cross_service_summary is not None:
                print(
                    "Startup Mode       : Demo Mode + Cross-Service Trace "
                    "(--include-demo-logs --include-cross-service-trace)"
                )
                print(
                    f"Seeded Logs        : {cross_service_summary['total_logs']} total "
                    f"({demo_summary['qa_logs']} QA + {demo_summary['demo_logs']} demo + 2 trace)"
                )
                print(
                    f"Cross-Service Trace: {cross_service_summary['shared_request_id']} -> "
                    f"{', '.join(cross_service_summary['services'])} "
                    f"({cross_service_summary['shared_log_count']} logs)"
                )
            else:
                print("Startup Mode       : Demo Mode (--include-demo-logs)")
                print(
                    f"Seeded Logs        : {demo_summary['total_logs']} total "
                    f"({demo_summary['qa_logs']} QA + {demo_summary['demo_logs']} demo: "
                    "100 INFO, 50 WARNING, 30 ERROR, 20 CRITICAL)"
                )
            print(f"Seeded Incidents   : {demo_summary['incidents']} (from QA baseline)")
        else:
            print("Startup Mode       : Standard QA Mode (no demo logs auto-seeded)")
        print("-" * 72)
        print("Temporary QA Operator Credentials (valid until shutdown):")
        for username, role, temp_password in operators:
            print(f"  {role:<8} | username: {username:<12} | password: {temp_password}")
        print("-" * 72)
        print("Press Ctrl+C to shut down server, stop worker, and delete temp DB.")
        print("=" * 72)

        uvicorn.run(
            app_main.app,
            host="127.0.0.1",
            port=8000,
            workers=1,
            reload=False,
            log_level="info",
        )
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        exit_code = 1
        print(f"[ERROR] Isolated dashboard runner aborted: {exc}", file=sys.stderr)
    finally:
        # Ensure pipeline worker is stopped before disposing SQLite or deleting files.
        cleanup_blocked = False
        worker_status = pipeline.get_pipeline_worker_status()
        if worker_status.get("thread_alive"):
            stopped = pipeline.stop_pipeline_worker(timeout=5.0)
            worker_status = pipeline.get_pipeline_worker_status()
            if not (stopped and not worker_status.get("thread_alive")):
                cleanup_blocked = True
                exit_code = 1
                print(
                    "[WARNING] Pipeline worker remained alive after shutdown; "
                    f"skipping engine dispose and preserving temp directory: {tmpdir.name}",
                    file=sys.stderr,
                )

        if not cleanup_blocked:
            cleanup_succeeded = False
            try:
                if sqlite_engine is not None:
                    sqlite_engine.dispose()
            finally:
                try:
                    tmpdir.cleanup()
                    cleanup_succeeded = True
                except OSError as exc:
                    print(
                        "[WARNING] Could not remove temporary SQLite directory "
                        f"({tmpdir.name}) because a file or database handle is still locked: "
                        f"{type(exc).__name__}: {exc}",
                        file=sys.stderr,
                    )

            if cleanup_succeeded:
                print(
                    "[SHUTDOWN] FastAPI stopped, pipeline worker stopped, SQLite disposed, "
                    f"and temp directory removed ({tmpdir.name})."
                )
            else:
                print(
                    "[SHUTDOWN] FastAPI stopped, pipeline worker stopped, and SQLite disposed; "
                    f"temp directory preserved ({tmpdir.name})."
                )

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
