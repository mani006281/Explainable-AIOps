"""
ecommerce-demo/scripts/seed_isolated_dashboard.py
=================================================
Safe, idempotent QA data seeding script for an already-running isolated
Explainable-AIOps dashboard SQLite database (`run_isolated_dashboard.py`).

Safety Guarantees:
* Sets dummy `ECOMMERCE_DB_*` env vars BEFORE importing `app.*` so `.env`
  PostgreSQL credentials cannot be loaded or used.
* Attaches fail-closed `"do_connect"` and `"connect"` SQLAlchemy guards on
  `app.database.engine` (`default_engine`) to block any PostgreSQL connection.
* Strictly validates `--db-path` (never guesses or discovers a path) before
  creating any engine or performing writes.
* Binds only `incident_store` and `log_ingestion` to the isolated WAL SQLite
  engine and leaves `auth` tables/records untouched.
* Uses `incident_store.record_incident()` and `log_ingestion.ingest_log_batch()`
  idempotently without calling HTTP `/aiops/logs/ingest`, creating INGESTOR
  API keys, invoking LSTM inference, or modifying/deleting the server DB.
"""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ECOMMERCE_ROOT.parent

REQUIRED_DB_FILENAME = "isolated_dashboard.db"
REQUIRED_PARENT_PREFIX = "aiops_isolated_dashboard_"
SEED_INCIDENT_REQUEST_ID = "req-qa-seed-0001"
SEED_PROXIMITY_REQUEST_ID = "req-qa-seed-0002"


def _configure_isolated_environment() -> None:
    """Populate dummy PostgreSQL env vars BEFORE importing any `app.*` module."""
    if "app.database" in sys.modules or "app.main" in sys.modules:
        raise RuntimeError(
            "App modules were imported before isolated environment setup."
        )

    dummy_db_env = {
        "ECOMMERCE_DB_USER": "isolated_seed_dummy_user",
        "ECOMMERCE_DB_PASSWORD": "isolated_seed_dummy_password",
        "ECOMMERCE_DB_HOST": "127.0.0.1",
        "ECOMMERCE_DB_PORT": "1",
        "ECOMMERCE_DB_NAME": "isolated_dashboard_seed_only",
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
import app.incident_store as incident_store
import app.log_ingestion as log_ingestion
from app.incident_models import (
    AiopsApiKey,
    AiopsIncident,
    AiopsIncidentRequest,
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


def _bind_and_verify_stores(
    sqlite_engine: Engine,
    expected_do_connect_guard: Any,
) -> None:
    """Configure ONLY incident_store and log_ingestion and verify SQLite binding."""
    incident_store.configure_incident_store(sqlite_engine)
    log_ingestion.configure_log_store(sqlite_engine)

    for store_name, store_mod in (
        ("incident_store", incident_store),
        ("log_ingestion", log_ingestion),
    ):
        with store_mod._db_lock:
            active_engine = store_mod._active_engine
            # Tables were already verified on the running server's DB.
            store_mod._tables_initialized = True
        if active_engine is not sqlite_engine:
            raise RuntimeError(f"{store_name}._active_engine is not bound to sqlite_engine.")
        if active_engine is app_db.engine:
            raise RuntimeError(f"{store_name}._active_engine is still bound to default_engine.")
        if active_engine.dialect.name != "sqlite":
            raise RuntimeError(
                f"{store_name}._active_engine has unexpected dialect {active_engine.dialect.name!r}."
            )

    if not event.contains(app_db.engine, "do_connect", expected_do_connect_guard):
        raise RuntimeError("Fail-closed PostgreSQL do_connect guard is not active.")


def _normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _read_identity_and_data_counts(sqlite_engine: Engine) -> dict[str, int]:
    """Read table counts without creating, modifying, or exposing identity rows."""
    with sqlite_engine.connect() as conn:
        user_count = int(conn.execute(select(func.count()).select_from(AiopsUser)).scalar_one())
        api_key_count = int(conn.execute(select(func.count()).select_from(AiopsApiKey)).scalar_one())
        incident_count = int(conn.execute(select(func.count()).select_from(AiopsIncident)).scalar_one())
        log_count = int(conn.execute(select(func.count()).select_from(AiopsLog)).scalar_one())
    return {
        "users": user_count,
        "api_keys": api_key_count,
        "incidents": incident_count,
        "logs": log_count,
    }


def _find_existing_seed_incident(sqlite_engine: Engine) -> Optional[tuple[str, str, datetime]]:
    with sqlite_engine.connect() as conn:
        row = conn.execute(
            select(AiopsIncident.incident_id, AiopsIncident.status, AiopsIncident.timestamp_utc)
            .join(
                AiopsIncidentRequest,
                AiopsIncident.incident_id == AiopsIncidentRequest.incident_id,
            )
            .where(AiopsIncidentRequest.request_id == SEED_INCIDENT_REQUEST_ID)
            .limit(1)
        ).first()
    if row is None:
        return None
    return str(row.incident_id), str(row.status), _normalize_utc(row.timestamp_utc)


def _find_existing_seed_log_request_ids(sqlite_engine: Engine) -> set[str]:
    with sqlite_engine.connect() as conn:
        rows = conn.execute(
            select(AiopsLog.request_id).where(
                AiopsLog.request_id.in_(
                    (SEED_INCIDENT_REQUEST_ID, SEED_PROXIMITY_REQUEST_ID)
                )
            )
        ).scalars().all()
    return {str(req_id) for req_id in rows if req_id is not None}


def _seed_incident_if_missing(sqlite_engine: Engine) -> tuple[str, str, datetime, bool]:
    """Seed one sample Open Critical incident via `incident_store.record_incident` if missing."""
    existing = _find_existing_seed_incident(sqlite_engine)
    if existing is not None:
        inc_id, status, inc_ts = existing
        return inc_id, status, inc_ts, False

    created = incident_store.record_incident(
        path="/orders/",
        status_code=500,
        response_time_ms=1450.0,
        reconstruction_error=0.185,
        threshold=0.025899,
        per_feature_errors=[
            {"feature": "response_time_ms", "mse": 0.112},
            {"feature": "status_5xx", "mse": 0.051},
            {"feature": "path_orders", "mse": 0.022},
        ],
        severity="Critical",
        request_id=SEED_INCIDENT_REQUEST_ID,
    )
    if created.get("persisted") is not True:
        raise RuntimeError(
            "Incident seeding did not persist to SQLite "
            f"(persisted={created.get('persisted')!r}, storage_backend={created.get('storage_backend')!r})."
        )
    if created.get("status") != "Open":
        raise RuntimeError(
            f"Expected seeded incident status 'Open', got {created.get('status')!r}."
        )

    parsed_ts = _normalize_utc(datetime.fromisoformat(str(created["timestamp_utc"])))
    return str(created["incident_id"]), str(created["status"]), parsed_ts, True


def _seed_logs_if_missing(sqlite_engine: Engine, incident_ts: datetime) -> tuple[int, int]:
    """Seed missing QA logs via `log_ingestion.ingest_log_batch` without creating duplicates."""
    existing_req_ids = _find_existing_seed_log_request_ids(sqlite_engine)

    candidates: list[tuple[str, dict[str, Any]]] = [
        (
            SEED_INCIDENT_REQUEST_ID,
            {
                "timestamp_utc": incident_ts.isoformat(),
                "service": "orders-service",
                "source": "ecommerce_app",
                "severity": "ERROR",
                "event": "order_db_timeout",
                "request_id": SEED_INCIDENT_REQUEST_ID,
                "method": "POST",
                "path": "/orders/",
                "status_code": 500,
                "response_time_ms": 1450.0,
                "error_type": "TimeoutError",
                "message": "Order persistence timed out waiting for transaction slot",
                "context": {"order_step": "commit", "qa_seed": True},
            },
        ),
        (
            SEED_PROXIMITY_REQUEST_ID,
            {
                "timestamp_utc": (incident_ts - timedelta(seconds=4)).isoformat(),
                "service": "payments-service",
                "source": "cloud_api",
                "severity": "CRITICAL",
                "event": "payment_gateway_unavailable",
                "request_id": SEED_PROXIMITY_REQUEST_ID,
                "method": "POST",
                "path": "/payments/",
                "status_code": 503,
                "response_time_ms": 890.0,
                "error_type": "ServiceUnavailableError",
                "message": "Upstream payment gateway returned 503 during checkout burst",
                "context": {"provider": "sandbox_gw", "qa_seed": True},
            },
        ),
    ]

    missing_entries = [
        payload for req_id, payload in candidates if req_id not in existing_req_ids
    ]
    already_present_count = len(candidates) - len(missing_entries)

    if not missing_entries:
        return 0, already_present_count

    batch_result = log_ingestion.ingest_log_batch(missing_entries)
    if (
        batch_result.get("persisted") != len(missing_entries)
        or batch_result.get("failed", 0) != 0
        or batch_result.get("storage_backend") != "sqlite"
    ):
        raise RuntimeError(
            "Log batch seeding failed SQLite persistence verification: "
            f"persisted={batch_result.get('persisted')!r}, "
            f"failed={batch_result.get('failed')!r}, "
            f"storage_backend={batch_result.get('storage_backend')!r}"
        )

    return int(batch_result["persisted"]), already_present_count


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Idempotently seed one Open incident and two correlated logs into an "
            "already-running isolated Explainable-AIOps SQLite database."
        )
    )
    parser.add_argument(
        "--db-path",
        required=True,
        help=(
            "Explicit path to the isolated_dashboard.db file printed by "
            "run_isolated_dashboard.py."
        ),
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
        _bind_and_verify_stores(sqlite_engine, pg_guard)

        before_counts = _read_identity_and_data_counts(sqlite_engine)

        incident_id, incident_status, incident_ts, incident_inserted = _seed_incident_if_missing(
            sqlite_engine
        )
        logs_inserted, logs_existing = _seed_logs_if_missing(sqlite_engine, incident_ts)

        after_counts = _read_identity_and_data_counts(sqlite_engine)
        if after_counts["users"] != before_counts["users"]:
            raise RuntimeError(
                f"QA user count changed unexpectedly: {before_counts['users']} -> {after_counts['users']}"
            )
        if after_counts["api_keys"] != before_counts["api_keys"]:
            raise RuntimeError(
                f"API key count changed unexpectedly: {before_counts['api_keys']} -> {after_counts['api_keys']}"
            )

        print("=" * 72)
        print("EXPLAINABLE-AIOPS ISOLATED DASHBOARD SEEDING REPORT")
        print("=" * 72)
        print(f"Validated SQLite DB : {db_path}")
        print("Store Bindings      : incident_store=sqlite, log_ingestion=sqlite (PostgreSQL blocked)")
        print(
            f"Incident ({incident_id}) : "
            f"{'Inserted (status=' + incident_status + ')' if incident_inserted else 'Already existed (status=' + incident_status + ')'}"
        )
        print(
            f"Sample Logs         : inserted={logs_inserted}, already_present={logs_existing}"
        )
        print(
            f"QA Identity Check   : unchanged (users={after_counts['users']}, api_keys={after_counts['api_keys']})"
        )
        print(
            f"Final Table Counts  : aiops_incidents={after_counts['incidents']}, aiops_logs={after_counts['logs']}"
        )
        print("=" * 72)
        return 0
    except Exception as exc:
        print(f"[ERROR] Isolated dashboard seeding failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if sqlite_engine is not None:
            sqlite_engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
