"""
ecommerce-demo/scripts/test_isolated_dashboard_seeding.py
=========================================================
Isolated verification suite for `run_isolated_dashboard.py` demo-mode and
opt-in `--include-cross-service-trace` seeding.

Safety:
* Imports `scripts.run_isolated_dashboard` BEFORE any `app.*` module so dummy
  DB credentials and fail-closed PostgreSQL guards initialize first.
* Uses ONLY temporary WAL SQLite databases created under system temp dirs.
* Patches `uvicorn.run` to verify full startup/seeding/shutdown without opening
  network sockets or connecting to `ecommerce_db`.
* Restores store bindings, patches, and environment variables in `finally`.
"""

from __future__ import annotations

import contextlib
import io
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ECOMMERCE_ROOT = Path(__file__).resolve().parents[1]
if str(ECOMMERCE_ROOT) not in sys.path:
    sys.path.insert(0, str(ECOMMERCE_ROOT))

# Import runner BEFORE `app.*` to preserve its fail-closed startup environment check.
import scripts.run_isolated_dashboard as runner
import scripts.seed_demo_logs as seed_demo_logs
import app.database as app_db
import app.incident_store as incident_store
import app.log_ingestion as log_ingestion
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from app.incident_models import AiopsIncident, AiopsLog


_passed = 0
_failed = 0
_failed_names: list[str] = []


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


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _snapshot_runner_state():
    saved_env = os.environ.copy()
    saved_db_health = app_db.test_database_connection
    saved_main_health = runner.app_main.test_database_connection
    return saved_env, saved_db_health, saved_main_health


def _restore_runner_state(snapshot) -> None:
    saved_env, saved_db_health, saved_main_health = snapshot
    os.environ.clear()
    os.environ.update(saved_env)
    app_db.test_database_connection = saved_db_health
    runner.app_main.test_database_connection = saved_main_health
    incident_store.configure_incident_store(None)
    log_ingestion.configure_log_store(None)
    runner.pipeline.configure_pipeline_store(None)
    runner.auth.configure_auth_store(None)


def test_cli_flag_parsing() -> None:
    print("\n[1] CLI Argument Parsing & Fail-Closed Flag Dependencies")
    ns_default = runner._parse_args([])
    _assert(
        ns_default.include_demo_logs is False
        and ns_default.include_cross_service_trace is False,
        "Default startup leaves both demo and cross-service flags disabled",
    )

    ns_demo = runner._parse_args(["--include-demo-logs"])
    _assert(
        ns_demo.include_demo_logs is True
        and ns_demo.include_cross_service_trace is False,
        "--include-demo-logs enables demo mode while keeping cross-service trace opt-in",
    )

    ns_both = runner._parse_args(
        ["--include-demo-logs", "--include-cross-service-trace"]
    )
    _assert(
        ns_both.include_demo_logs is True
        and ns_both.include_cross_service_trace is True,
        "Both --include-demo-logs and --include-cross-service-trace parse together",
    )

    rejected = False
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            runner._parse_args(["--include-cross-service-trace"])
        except SystemExit as exc:
            rejected = exc.code == 2
    _assert(
        rejected,
        "--include-cross-service-trace without --include-demo-logs fails closed",
    )


def test_baseline_202_and_demo_invariants() -> None:
    print("\n[2] Baseline Demo Mode (Flag Disabled -> 202 Logs & Severity Invariants)")
    demo_entries = seed_demo_logs.build_demo_log_entries()
    counts: dict[str, int] = {}
    for entry in demo_entries:
        sev = entry["severity"]
        counts[sev] = counts.get(sev, 0) + 1
    _assert(
        len(demo_entries) == 200
        and counts == {"INFO": 100, "WARNING": 50, "ERROR": 30, "CRITICAL": 20},
        "seed_demo_logs invariant remains 200 logs (100 INFO, 50 WARNING, 30 ERROR, 20 CRITICAL)",
    )

    captured: dict[str, object] = {}

    def _fake_uvicorn_run(_app, **_kwargs):
        with log_ingestion._db_lock:
            engine = log_ingestion._active_engine
        with sessionmaker(bind=engine, expire_on_commit=False)() as session:
            logs = session.execute(select(AiopsLog)).scalars().all()
            incidents = session.execute(select(AiopsIncident)).scalars().all()
        captured["total_logs"] = len(logs)
        captured["incident_count"] = len(incidents)
        captured["shared_count"] = sum(
            1 for r in logs if r.request_id == runner.CROSS_SERVICE_TRACE_REQUEST_ID
        )
        captured["shared_services"] = sorted(
            {
                str(r.service)
                for r in logs
                if r.request_id == runner.CROSS_SERVICE_TRACE_REQUEST_ID
            }
        )

        pg_blocked = False
        try:
            with app_db.engine.connect():
                pass
        except RuntimeError:
            pg_blocked = True
        captured["pg_blocked"] = pg_blocked

    with patch.object(runner.uvicorn, "run", side_effect=_fake_uvicorn_run):
        exit_code = runner.main(["--include-demo-logs"])

    _assert(exit_code == 0, "Demo mode runner exits cleanly with code 0")
    _assert(
        captured.get("total_logs") == 202 and captured.get("incident_count") == 1,
        "Flag disabled produces exactly 202 baseline logs and 1 QA incident",
        f"captured={captured}",
    )
    _assert(
        captured.get("shared_count") == 1
        and captured.get("shared_services") == ["orders-service"],
        "Baseline req-qa-seed-0001 has only the single orders-service QA log",
        f"captured={captured}",
    )
    _assert(
        captured.get("pg_blocked") is True,
        "PostgreSQL default_engine remains blocked fail-closed during demo startup",
    )


def test_cross_service_trace_204_and_idempotency() -> None:
    print("\n[3] Opt-In Cross-Service Trace (204 Logs, 3 Services, Timestamps & Idempotency)")
    captured: dict[str, object] = {}

    def _fake_uvicorn_run(_app, **_kwargs):
        with log_ingestion._db_lock:
            engine = log_ingestion._active_engine

        with sessionmaker(bind=engine, expire_on_commit=False)() as session:
            all_logs = session.execute(select(AiopsLog)).scalars().all()
            inc_ts = _to_utc(
                session.execute(
                    select(AiopsIncident.timestamp_utc)
                    .order_by(AiopsIncident.id.asc())
                    .limit(1)
                ).scalar_one()
            )

        shared_rows = sorted(
            [
                row
                for row in all_logs
                if row.request_id == runner.CROSS_SERVICE_TRACE_REQUEST_ID
            ],
            key=lambda r: _to_utc(r.timestamp_utc),
        )
        captured["total_logs"] = len(all_logs)
        captured["shared_rows"] = shared_rows
        captured["incident_ts"] = inc_ts

        # Verify query_logs chronological cross-service retrieval
        query_res = log_ingestion.query_logs(
            request_id=runner.CROSS_SERVICE_TRACE_REQUEST_ID,
            sort_by="timestamp_utc",
            sort_order="asc",
            limit=50,
            offset=0,
        )
        captured["query_total"] = query_res["total_count"]
        captured["query_services"] = [item["service"] for item in query_res["logs"]]

        # Verify idempotency: run optional seeder a second time on same isolated DB
        second_run = runner._seed_cross_service_trace_dataset(engine)
        captured["second_run"] = second_run

        with sessionmaker(bind=engine, expire_on_commit=False)() as session:
            all_logs_after = session.execute(select(AiopsLog)).scalars().all()
        captured["total_after_rerun"] = len(all_logs_after)
        captured["demo_preserved"] = sum(
            1 for r in all_logs_after if str(r.request_id or "").startswith("req-demo-")
        )
        captured["qa2_preserved"] = sum(
            1 for r in all_logs_after if r.request_id == "req-qa-seed-0002"
        )

        # Verify PostgreSQL fail-closed protections remain intact
        pg_engine_blocked = False
        try:
            with app_db.engine.connect():
                pass
        except RuntimeError:
            pg_engine_blocked = True

        pg_health_blocked = False
        try:
            app_db.test_database_connection()
        except RuntimeError:
            pg_health_blocked = True

        captured["pg_engine_blocked"] = pg_engine_blocked
        captured["pg_health_blocked"] = pg_health_blocked

    with patch.object(runner.uvicorn, "run", side_effect=_fake_uvicorn_run):
        exit_code = runner.main(
            ["--include-demo-logs", "--include-cross-service-trace"]
        )

    _assert(
        exit_code == 0,
        "Demo + cross-service trace runner exits cleanly with code 0",
    )
    _assert(
        captured.get("total_logs") == 204,
        "Flag enabled produces exactly 204 logs (202 baseline + 2 trace)",
        f"got {captured.get('total_logs')}",
    )

    shared_rows = captured.get("shared_rows") or []
    inc_ts = captured.get("incident_ts")
    _assert(
        len(shared_rows) == 3,
        "Shared request_id req-qa-seed-0001 has exactly 3 matching records",
        f"got {len(shared_rows)}",
    )
    _assert(
        captured.get("query_total") == 3
        and captured.get("query_services")
        == ["auth-gateway", "orders-service", "payments-service"],
        "query_logs returns all 3 distinct services in chronological order",
        f"got {captured.get('query_services')}",
    )

    if len(shared_rows) == 3 and inc_ts is not None:
        upstream, origin, downstream = shared_rows
        _assert(
            upstream.service == "auth-gateway"
            and upstream.path == "/gateway/checkout"
            and upstream.status_code == 200
            and upstream.severity == "INFO"
            and upstream.event == "gateway_request_forwarded"
            and _to_utc(upstream.timestamp_utc) == inc_ts - timedelta(seconds=90),
            "Upstream auth-gateway log matches endpoint, status, severity, event, and incident_ts - 90s",
        )
        _assert(
            origin.service == "orders-service"
            and origin.path == "/orders/"
            and origin.status_code == 500
            and origin.event == "order_db_timeout"
            and _to_utc(origin.timestamp_utc) == inc_ts,
            "Baseline orders-service QA log preserved at incident_ts",
        )
        _assert(
            downstream.service == "payments-service"
            and downstream.path == "/payments/"
            and downstream.status_code == 502
            and downstream.severity == "ERROR"
            and downstream.event == "payment_downstream_timeout"
            and _to_utc(downstream.timestamp_utc) == inc_ts + timedelta(seconds=45),
            "Downstream payments-service log matches endpoint, status, severity, event, and incident_ts + 45s",
        )

    second_run = captured.get("second_run") or {}
    _assert(
        second_run.get("inserted") == 0
        and second_run.get("already_present") == 2
        and captured.get("total_after_rerun") == 204,
        "Running optional cross-service seeder twice creates zero duplicates (stays at 204)",
        f"second_run={second_run}, total_after_rerun={captured.get('total_after_rerun')}",
    )
    _assert(
        captured.get("demo_preserved") == 200 and captured.get("qa2_preserved") == 1,
        "All 200 demo logs and req-qa-seed-0002 QA log remain preserved",
    )
    _assert(
        captured.get("pg_engine_blocked") is True
        and captured.get("pg_health_blocked") is True,
        "PostgreSQL fail-closed guards remain intact after cross-service seeding",
    )


def run_all_tests() -> int:
    print("=" * 72)
    print("  ISOLATED DASHBOARD & CROSS-SERVICE TRACE SEEDING VERIFICATION")
    print("=" * 72)

    snapshot = _snapshot_runner_state()
    try:
        test_cli_flag_parsing()
        test_baseline_202_and_demo_invariants()
        test_cross_service_trace_204_and_idempotency()
    finally:
        _restore_runner_state(snapshot)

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
