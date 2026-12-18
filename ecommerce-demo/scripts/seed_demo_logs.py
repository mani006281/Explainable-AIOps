"""
ecommerce-demo/scripts/seed_demo_logs.py
========================================
Safe, idempotent 200-log demonstration dataset seeder for an isolated
Explainable-AIOps SQLite database (`run_isolated_dashboard.py`).

Safety Guarantees:
* Sets dummy `ECOMMERCE_DB_*` env vars BEFORE importing `app.*` so `.env`
  PostgreSQL credentials cannot be loaded or used.
* Attaches fail-closed `"do_connect"` and `"connect"` SQLAlchemy guards on
  `app.database.engine` (`default_engine`) to block any PostgreSQL connection.
* Strictly validates `--db-path` (never guesses or discovers a path) before
  creating any engine or performing writes.
* Binds ONLY `log_ingestion` to the isolated WAL SQLite engine and leaves
  `auth` and `incident_store` records untouched.
* Seeds exactly 200 realistic demo logs (100 INFO, 50 WARNING, 30 ERROR,
  20 CRITICAL) using deterministic `request_id` values in batches of <= 100.
* Disposes the SQLite engine cleanly on exit.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ECOMMERCE_ROOT.parent

REQUIRED_DB_FILENAME = "isolated_dashboard.db"
REQUIRED_PARENT_PREFIX = "aiops_isolated_dashboard_"
DEMO_REQUEST_ID_PREFIX = "req-demo-"
DEMO_CHUNK_SIZE = 100

EXPECTED_SEVERITY_COUNTS: dict[str, int] = {
    "INFO": 100,
    "WARNING": 50,
    "ERROR": 30,
    "CRITICAL": 20,
}


def _configure_isolated_environment() -> None:
    """Populate dummy PostgreSQL env vars BEFORE importing any `app.*` module."""
    if "app.database" in sys.modules or "app.main" in sys.modules:
        return

    dummy_db_env = {
        "ECOMMERCE_DB_USER": "isolated_demo_dummy_user",
        "ECOMMERCE_DB_PASSWORD": "isolated_demo_dummy_password",
        "ECOMMERCE_DB_HOST": "127.0.0.1",
        "ECOMMERCE_DB_PORT": "1",
        "ECOMMERCE_DB_NAME": "isolated_dashboard_demo_only",
    }
    for key, value in dummy_db_env.items():
        os.environ[key] = value


_configure_isolated_environment()

if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

from sqlalchemy import create_engine, event, func, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.pool import NullPool

import app.database as app_db
import app.log_ingestion as log_ingestion
from app.incident_models import (
    AiopsApiKey,
    AiopsIncident,
    AiopsLog,
    AiopsUser,
)


def _install_fail_closed_pg_guards() -> Any:
    """Block any attempt to connect through the default PostgreSQL engine."""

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

    def _blocked_pg_health():
        raise RuntimeError(
            "FAIL-CLOSED ISOLATION GUARD: Blocked direct PostgreSQL health check call."
        )

    app_db.test_database_connection = _blocked_pg_health
    return _block_pg_do_connect


def _validate_db_path(raw_path: str, repo_root: Path) -> Path:
    """Strictly validate `--db-path` before opening any SQLite connection."""
    cleaned = str(raw_path or "").strip()
    if not cleaned:
        raise ValueError("--db-path must not be empty.")

    candidate = Path(cleaned).expanduser()
    if not candidate.exists():
        raise FileNotFoundError(f"Target SQLite database does not exist: {candidate}")
    if not candidate.is_file():
        raise ValueError(f"Target database path must be a regular file: {candidate}")

    resolved = candidate.resolve()
    resolved_repo = repo_root.resolve()

    try:
        resolved.relative_to(resolved_repo)
        inside_repo = True
    except ValueError:
        inside_repo = False

    if inside_repo:
        raise ValueError(
            f"Target SQLite database must reside outside the repository: {resolved}"
        )

    if resolved.name != REQUIRED_DB_FILENAME:
        raise ValueError(
            f"Target database filename must be '{REQUIRED_DB_FILENAME}', got '{resolved.name}'."
        )

    if not resolved.parent.name.startswith(REQUIRED_PARENT_PREFIX):
        raise ValueError(
            f"Target database parent directory must start with '{REQUIRED_PARENT_PREFIX}', "
            f"got '{resolved.parent.name}'."
        )

    return resolved


def _build_sqlite_engine(db_path: Path) -> Engine:
    """Create a NullPool SQLite engine matching the isolated dashboard runner."""
    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn, _connection_record):
        dbapi_conn.isolation_level = None
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn):
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


def _verify_sqlite_db(sqlite_engine: Engine) -> None:
    """Verify WAL mode, PRAGMAs, and required existing AIOps tables on target DB."""
    if sqlite_engine.dialect.name != "sqlite":
        raise RuntimeError(f"Expected sqlite dialect, got {sqlite_engine.dialect.name!r}")

    required_tables = {
        "aiops_incidents",
        "aiops_incident_events",
        "aiops_incident_requests",
        "aiops_logs",
        "aiops_users",
        "aiops_api_keys",
    }
    existing_tables = set(inspect(sqlite_engine).get_table_names())
    missing_tables = sorted(required_tables - existing_tables)
    if missing_tables:
        raise RuntimeError(
            "Target SQLite database is missing expected AIOps tables "
            f"(is run_isolated_dashboard.py running against it?): {missing_tables}"
        )

    with sqlite_engine.begin() as conn:
        fk_enabled = conn.execute(text("PRAGMA foreign_keys")).scalar()
        journal_mode = str(conn.execute(text("PRAGMA journal_mode")).scalar() or "").lower()
        busy_timeout = conn.execute(text("PRAGMA busy_timeout")).scalar()

        if int(fk_enabled or 0) != 1:
            raise RuntimeError(f"PRAGMA foreign_keys failed to enable (got {fk_enabled!r}).")
        if journal_mode != "wal":
            raise RuntimeError(
                f"Target SQLite database journal_mode must be 'wal', got {journal_mode!r}."
            )
        if int(busy_timeout or 0) != 5000:
            raise RuntimeError(
                f"PRAGMA busy_timeout failed to configure 5000ms (got {busy_timeout!r})."
            )


def _bind_and_verify_log_store(
    sqlite_engine: Engine,
    expected_do_connect_guard: Optional[Any] = None,
) -> None:
    """Configure ONLY `log_ingestion` on the isolated SQLite engine and assert safety."""
    log_ingestion.configure_log_store(sqlite_engine)
    with log_ingestion._db_lock:
        active_engine = log_ingestion._active_engine
        log_ingestion._tables_initialized = True

    if active_engine is not sqlite_engine:
        raise RuntimeError("log_ingestion._active_engine is not bound to sqlite_engine.")
    if active_engine is app_db.engine:
        raise RuntimeError("log_ingestion._active_engine is still bound to default_engine.")
    if active_engine.dialect.name != "sqlite":
        raise RuntimeError(
            f"log_ingestion._active_engine has unexpected dialect {active_engine.dialect.name!r}."
        )
    if expected_do_connect_guard is not None and not event.contains(
        app_db.engine, "do_connect", expected_do_connect_guard
    ):
        raise RuntimeError("Fail-closed PostgreSQL do_connect guard is not active.")


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _read_protected_counts(sqlite_engine: Engine) -> dict[str, int]:
    """Read counts of users, API keys, incidents, and logs without mutating identity/incident tables."""
    with sqlite_engine.connect() as conn:
        return {
            "users": int(conn.execute(select(func.count()).select_from(AiopsUser)).scalar_one()),
            "api_keys": int(conn.execute(select(func.count()).select_from(AiopsApiKey)).scalar_one()),
            "incidents": int(conn.execute(select(func.count()).select_from(AiopsIncident)).scalar_one()),
            "logs": int(conn.execute(select(func.count()).select_from(AiopsLog)).scalar_one()),
        }


def build_demo_log_entries(reference_ts: Optional[datetime] = None) -> list[dict[str, Any]]:
    """
    Deterministically construct 200 realistic simulated logs across 7 scenarios:
      - INFO:     100
      - WARNING:   50
      - ERROR:     30
      - CRITICAL:  20
    """
    anchor_ts = _normalize_utc(reference_ts) if reference_ts is not None else datetime.now(timezone.utc)
    entries: list[dict[str, Any]] = []
    seq = 0

    def _next_req_id() -> str:
        nonlocal seq
        seq += 1
        return f"{DEMO_REQUEST_ID_PREFIX}{seq:04d}"

    # 1. INFO (100 logs): Successful API requests across storefront & checkout
    info_templates = [
        ("ecommerce-demo", "ecommerce_app", "http_request", "GET", "/health", 200, 11.4, "Health check succeeded"),
        ("catalog-service", "ecommerce_app", "catalog_fetched", "GET", "/products/", 200, 34.8, "Fetched product catalog page"),
        ("orders-service", "ecommerce_app", "order_created", "POST", "/orders/", 200, 78.2, "Order persisted cleanly"),
        ("payments-service", "cloud_api", "payment_confirmed", "POST", "/payments/", 200, 96.5, "Payment authorization captured"),
        ("ecommerce-demo", "ecommerce_app", "http_request", "GET", "/products/", 200, 29.1, "Product inventory cache hit"),
    ]
    for idx in range(100):
        service, source, event_name, method, path, status_code, base_ms, msg = info_templates[
            idx % len(info_templates)
        ]
        ts = anchor_ts - timedelta(minutes=44) + timedelta(seconds=idx * 24)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": service,
                "source": source,
                "severity": "INFO",
                "event": event_name,
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-ok-{(idx // 5) + 1:03d}",
                "method": method,
                "path": path,
                "status_code": status_code,
                "response_time_ms": round(base_ms + (idx % 9) * 3.5, 2),
                "message": f"{msg} (sample #{idx + 1})",
                "context": {"demo_dataset": "v1", "scenario": "normal_traffic"},
            }
        )

    # 2. WARNING (50 logs): DB connection delays (20), high latency (15), resource warnings (15)
    for idx in range(20):
        ts = anchor_ts - timedelta(minutes=36) + timedelta(seconds=idx * 95)
        wait_ms = round(850.0 + (idx % 6) * 175.0, 2)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "db-pool" if idx % 2 == 0 else "orders-service",
                "source": "ecommerce_app",
                "severity": "WARNING",
                "event": "db_connection_delay",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-dbwarn-{idx + 1:03d}",
                "method": "POST" if idx % 2 else None,
                "path": "/orders/" if idx % 2 else None,
                "status_code": 200 if idx % 2 else None,
                "response_time_ms": wait_ms,
                "message": f"PostgreSQL connection acquisition delayed ({wait_ms} ms; pool utilization elevated)",
                "context": {"demo_dataset": "v1", "scenario": "db_connection_delay", "pool_in_use": 16 + (idx % 4)},
            }
        )

    for idx in range(15):
        ts = anchor_ts - timedelta(minutes=28) + timedelta(seconds=idx * 100)
        lat_ms = round(1120.0 + idx * 82.0, 2)
        path = "/orders/" if idx % 2 == 0 else "/products/"
        method = "POST" if path == "/orders/" else "GET"
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "orders-service" if path == "/orders/" else "catalog-service",
                "source": "ecommerce_app",
                "severity": "WARNING",
                "event": "slow_http_response",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-slow-{idx + 1:03d}",
                "method": method,
                "path": path,
                "status_code": 200,
                "response_time_ms": lat_ms,
                "message": f"High response latency observed on {method} {path}: {lat_ms} ms",
                "context": {"demo_dataset": "v1", "scenario": "high_response_time"},
            }
        )

    resource_msgs = [
        ("compute-node-01", "CPU utilization exceeded 84% threshold on worker node"),
        ("worker-pool", "Memory working set reached 81% of container limit"),
        ("compute-node-02", "Disk I/O queue depth elevated during WAL checkpoint"),
    ]
    for idx in range(15):
        svc, base_msg = resource_msgs[idx % len(resource_msgs)]
        ts = anchor_ts - timedelta(minutes=22) + timedelta(seconds=idx * 75)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": svc,
                "source": "infra_monitor",
                "severity": "WARNING",
                "event": "resource_threshold_warning",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-res-{idx + 1:03d}",
                "message": f"{base_msg} (reading #{idx + 1})",
                "context": {"demo_dataset": "v1", "scenario": "server_resource_warning", "util_pct": 80 + (idx % 12)},
            }
        )

    # 3. ERROR (30 logs): Auth failures (10), DB query timeouts (10), Payment errors (10)
    for idx in range(10):
        ts = anchor_ts - timedelta(minutes=18) + timedelta(seconds=idx * 90)
        is_jwt = idx % 2 == 1
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "auth-gateway",
                "source": "cloud_api",
                "severity": "ERROR",
                "event": "jwt_verification_failed" if is_jwt else "auth_login_failed",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-auth-{idx + 1:03d}",
                "method": "GET" if is_jwt else "POST",
                "path": "/aiops/auth/me" if is_jwt else "/aiops/auth/login",
                "status_code": 401,
                "response_time_ms": round(18.0 + idx * 2.1, 2),
                "error_type": "InvalidTokenError" if is_jwt else "InvalidCredentialsError",
                "message": (
                    "Authentication rejected: expired JWT session detected at edge gateway"
                    if is_jwt
                    else "Authentication rejected: invalid operator login attempt from client gateway"
                ),
                "context": {"demo_dataset": "v1", "scenario": "authentication_failure"},
            }
        )

    for idx in range(10):
        ts = anchor_ts - timedelta(minutes=12) + timedelta(seconds=idx * 65)
        lat_ms = round(1480.0 + idx * 145.0, 2)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "orders-service",
                "source": "ecommerce_app",
                "severity": "ERROR",
                "event": "db_query_timeout",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-dbtimeout-{idx + 1:03d}",
                "method": "POST",
                "path": "/orders/",
                "status_code": 500,
                "response_time_ms": lat_ms,
                "error_type": "TimeoutError",
                "message": f"Database statement timed out persisting order transaction ({lat_ms} ms)",
                "context": {"demo_dataset": "v1", "scenario": "db_connection_delay"},
            }
        )

    for idx in range(10):
        ts = anchor_ts - timedelta(minutes=8) + timedelta(seconds=idx * 42)
        lat_ms = round(740.0 + idx * 75.0, 2)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "payments-service",
                "source": "cloud_api",
                "severity": "ERROR",
                "event": "payment_provider_error",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-payerr-{idx + 1:03d}",
                "method": "POST",
                "path": "/payments/",
                "status_code": 502 if idx % 2 == 0 else 503,
                "response_time_ms": lat_ms,
                "error_type": "GatewayError",
                "message": "Upstream payment processor returned bad gateway response during capture",
                "context": {"demo_dataset": "v1", "scenario": "payment_service_error", "attempt": (idx % 3) + 1},
            }
        )

    # 4. CRITICAL (20 logs): Repeated outages & anomaly burst near anchor_ts
    for idx in range(8):
        ts = anchor_ts - timedelta(minutes=4) + timedelta(seconds=idx * 18)
        lat_ms = round(1650.0 + idx * 320.0, 2)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "payments-service",
                "source": "cloud_api",
                "severity": "CRITICAL",
                "event": "payment_gateway_unavailable",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-payburst-{(idx // 2) + 1:03d}",
                "method": "POST",
                "path": "/payments/",
                "status_code": 503,
                "response_time_ms": lat_ms,
                "error_type": "ServiceUnavailableError",
                "message": "CRITICAL: Payment gateway unreachable; checkout failures cascading across workers",
                "context": {"demo_dataset": "v1", "scenario": "payment_service_error", "burst": True},
            }
        )

    for idx in range(8):
        # Placed within [-24s, -3s] of anchor_ts to match +-30s incident correlation windows
        ts = anchor_ts - timedelta(seconds=24 - idx * 3)
        lat_ms = round(2600.0 + idx * 290.0, 2)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "orders-service",
                "source": "ecommerce_app",
                "severity": "CRITICAL",
                "event": "db_pool_exhausted",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-anomburst-{(idx // 2) + 1:03d}",
                "method": "POST",
                "path": "/orders/",
                "status_code": 500,
                "response_time_ms": lat_ms,
                "error_type": "ConnectionPoolExhausted",
                "message": "CRITICAL: Order service database pool exhausted under anomalous checkout spike",
                "context": {"demo_dataset": "v1", "scenario": "repeated_error_anomaly", "burst": True},
            }
        )

    for idx in range(4):
        ts = anchor_ts - timedelta(seconds=16 - idx * 4)
        lat_ms = round(2100.0 + idx * 480.0, 2)
        entries.append(
            {
                "timestamp_utc": ts.isoformat(),
                "service": "checkout-api",
                "source": "cloud_api",
                "severity": "CRITICAL",
                "event": "upstream_circuit_open",
                "request_id": _next_req_id(),
                "trace_id": f"trace-demo-circuit-{idx + 1:03d}",
                "method": "POST",
                "path": "/orders/",
                "status_code": 500,
                "response_time_ms": lat_ms,
                "error_type": "RuntimeError",
                "message": "CRITICAL: Checkout circuit breaker opened after repeated downstream 5xx failures",
                "context": {"demo_dataset": "v1", "scenario": "repeated_error_anomaly", "circuit_state": "OPEN"},
            }
        )

    counts = Counter(entry["severity"] for entry in entries)
    if len(entries) != 200 or dict(counts) != EXPECTED_SEVERITY_COUNTS:
        raise RuntimeError(
            f"Demo dataset invariant failed: total={len(entries)}, counts={dict(counts)}"
        )

    return entries


def _find_existing_demo_request_ids(sqlite_engine: Engine, candidate_ids: list[str]) -> set[str]:
    existing: set[str] = set()
    with sqlite_engine.connect() as conn:
        for start in range(0, len(candidate_ids), DEMO_CHUNK_SIZE):
            chunk_ids = candidate_ids[start : start + DEMO_CHUNK_SIZE]
            rows = (
                conn.execute(
                    select(AiopsLog.request_id).where(AiopsLog.request_id.in_(chunk_ids))
                )
                .scalars()
                .all()
            )
            existing.update(str(req_id) for req_id in rows if req_id is not None)
    return existing


def seed_demo_logs(
    sqlite_engine: Engine,
    *,
    reference_ts: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Idempotently insert the 200 demo logs into `aiops_logs` on `sqlite_engine`
    in batches of <= 100 entries without modifying incidents, users, or API keys.
    """
    if sqlite_engine.dialect.name != "sqlite":
        raise RuntimeError(f"Expected sqlite dialect, got {sqlite_engine.dialect.name!r}")

    with log_ingestion._db_lock:
        if log_ingestion._active_engine is not sqlite_engine:
            raise RuntimeError("log_ingestion is not bound to the isolated sqlite_engine.")
        if log_ingestion._active_engine is app_db.engine:
            raise RuntimeError("Refusing to seed when log_ingestion points to default_engine.")

    before_counts = _read_protected_counts(sqlite_engine)
    candidates = build_demo_log_entries(reference_ts=reference_ts)
    candidate_ids = [item["request_id"] for item in candidates]
    existing_ids = _find_existing_demo_request_ids(sqlite_engine, candidate_ids)

    missing_entries = [item for item in candidates if item["request_id"] not in existing_ids]
    already_present = len(candidates) - len(missing_entries)
    inserted = 0

    for start in range(0, len(missing_entries), DEMO_CHUNK_SIZE):
        chunk = missing_entries[start : start + DEMO_CHUNK_SIZE]
        batch_res = log_ingestion.ingest_log_batch(chunk)
        if (
            batch_res.get("persisted") != len(chunk)
            or batch_res.get("failed", 0) != 0
            or batch_res.get("storage_backend") != "sqlite"
        ):
            raise RuntimeError(
                "Demo log batch persistence verification failed: "
                f"persisted={batch_res.get('persisted')!r}, "
                f"failed={batch_res.get('failed')!r}, "
                f"storage_backend={batch_res.get('storage_backend')!r}"
            )
        inserted += int(batch_res["persisted"])

    after_counts = _read_protected_counts(sqlite_engine)
    if after_counts["users"] != before_counts["users"]:
        raise RuntimeError(
            f"Demo seeding altered AiopsUser count unexpectedly: {before_counts['users']} -> {after_counts['users']}"
        )
    if after_counts["api_keys"] != before_counts["api_keys"]:
        raise RuntimeError(
            f"Demo seeding altered AiopsApiKey count unexpectedly: {before_counts['api_keys']} -> {after_counts['api_keys']}"
        )
    if after_counts["incidents"] != before_counts["incidents"]:
        raise RuntimeError(
            f"Demo seeding altered AiopsIncident count unexpectedly: {before_counts['incidents']} -> {after_counts['incidents']}"
        )

    return {
        "inserted": inserted,
        "already_present": already_present,
        "total_logs": after_counts["logs"],
        "severity_counts": dict(EXPECTED_SEVERITY_COUNTS),
        "users": after_counts["users"],
        "api_keys": after_counts["api_keys"],
        "incidents": after_counts["incidents"],
    }


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Idempotently seed 200 realistic demo logs into an isolated "
            "Explainable-AIOps SQLite database."
        )
    )
    parser.add_argument(
        "--db-path",
        required=True,
        help="Explicit path to the isolated_dashboard.db file printed by run_isolated_dashboard.py.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    sqlite_engine: Optional[Engine] = None
    try:
        args = _parse_args(argv)
        pg_guard = _install_fail_closed_pg_guards()
        db_path = _validate_db_path(args.db_path, REPO_ROOT)

        sqlite_engine = _build_sqlite_engine(db_path)
        _verify_sqlite_db(sqlite_engine)
        _bind_and_verify_log_store(sqlite_engine, pg_guard)

        result = seed_demo_logs(sqlite_engine)

        print("=" * 72)
        print("EXPLAINABLE-AIOPS ISOLATED DEMO LOG SEEDING REPORT")
        print("=" * 72)
        print(f"Validated SQLite DB : {db_path}")
        print("Store Binding       : log_ingestion=sqlite (PostgreSQL blocked)")
        print(
            f"Demo Logs           : inserted={result['inserted']}, "
            f"already_present={result['already_present']}"
        )
        print(
            "Dataset Breakdown   : INFO=100, WARNING=50, ERROR=30, CRITICAL=20"
        )
        print(
            f"Protected Counts    : users={result['users']}, "
            f"api_keys={result['api_keys']}, incidents={result['incidents']}"
        )
        print(f"Total Logs in DB    : {result['total_logs']}")
        print("=" * 72)
        return 0
    except Exception as exc:
        print(f"[ERROR] Isolated demo log seeding failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if sqlite_engine is not None:
            sqlite_engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
