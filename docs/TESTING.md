# Testing Guide

This document describes the isolated test suites, environment configuration, SQL/memory-fallback comparison methodology, and verification procedures for **Explainable-AIOps** across **Stage B4–Stage 3.3.7**.

---

## 1. Stage 3.2–3.3 Backend Coverage Scope

Isolated backend verification suites cover the log monitoring, analytics, priority scoring, historical patterns, investigation, and hardening stages in [incident_store.py](../ecommerce-demo/app/incident_store.py), [log_ingestion.py](../ecommerce-demo/app/log_ingestion.py), [auth.py](../ecommerce-demo/app/auth.py), [admin_routes.py](../ecommerce-demo/app/admin_routes.py), and [main.py](../ecommerce-demo/app/main.py):

1. **Stage 3.2.2 Log Monitoring & Summary (`test_log_monitoring_stage3.py`):** Structured log filtering (`status_code`, `status_class`, `error_type`, `source`, `method`, `min_response_time_ms`), multi-severity filtering, `GET /aiops/logs/summary`, SQL/`memory_fallback` (`maxlen=500`) parity, NUL-byte/SQLi rejection, JWT/RBAC boundaries, and 300-log scale pagination.
2. **Stage 3.2.3/3.2.4 Isolated Demo & Trace Seeding (`test_isolated_dashboard_seeding.py`):** Isolated SQLite startup and deterministic seeding for `run_isolated_dashboard.py` (`--include-demo-logs`, `--include-cross-service-trace`) with `uvicorn.run` patched out.
3. **Stage 3.3.1–3.3.2 Incident Summary, Filtering & Triage (`test_stage_3_3_2_incident_api.py`):** `GET /aiops/pipeline/status`, `GET /aiops/incidents/summary`, extended server-side `GET /aiops/incidents` filtering/pagination, and `PATCH /aiops/incidents/{incident_id}/triage` (`rca_summary`, `response_action`).
4. **Stage 3.3.3C Incident Analytics (`test_stage_3_3_3c_incident_analytics.py`):** `GET /aiops/incidents/analytics` overview KPIs, bounded UTC trends, top affected endpoints, resolution metrics, aging (including Stage 3.3.7A M2 corrupted SQLite timestamp tolerance and keyset-paginated aging scans), and `memory_fallback` parity.
5. **Stage 3.3.4.1 Explainable Priority Scoring (`test_stage_3_3_4_1_priority.py`):** `GET /aiops/incidents` chronological (`timestamp_utc`) vs bounded priority (`sort_by=priority`, `include_priority=true`) modes, `0–100` scoring and `P1`–`P4` tiers (`P1 >= 80`, `P2 >= 55`, `P3 >= 30`, `P4 < 30`), resolved dampening, factor attribution (`priority_reasons`, `evidence_missing`), recurrence bounds (`cutoff_24h <= dt <= now_utc`), unresolved age tolerance on corrupted timestamps, `MAX_PRIORITY_CANDIDATES = 500` SQL bound, `bounded_candidates` vs `page_only` `priority_coverage` metadata, `evaluated_count` / `has_more` pagination, and SQL/`memory_fallback` recurrence/coverage parity (the `MAX_INCIDENTS = 100` `memory_fallback` limit is an implementation bound whose direct test coverage is currently missing; see Section 3B for full coverage details and gaps).
6. **Stage 3.3.4.2 Historical Incident Patterns (`test_stage_3_3_4_2_patterns.py`, `test_stage_3_3_4_2_api.py`):** Signature clustering, recurrence intervals, anomaly ratio sanitization, baseline period comparisons, chunked service attribution, strict UTC bounds, and `GET /aiops/incidents/patterns` RBAC/validation.
7. **Stage 3.3.5 Incident Investigation & Correlation (`test_stage_3_3_5_investigation_api.py`):** `GET /aiops/incidents/{incident_id}/investigation` route coexistence, bounded 200-candidate correlation, timeline construction (excluding invalid/future logs without consuming `timeline_limit`), target/event corrupted-timestamp hardening, redaction, and non-causal advisory summaries.
8. **Stage 3.3.7 L2 Concurrency Serialization & Incident Store (`test_incident_store.py`):** PostgreSQL dialect SQL compilation verification confirming `update_incident_status()` issues `SELECT ... FOR UPDATE` (`.with_for_update()`) without eager-loading `aiops_incident_events`, plus sequential duplicate `409` transition tests ensuring zero duplicate audit events.
9. **Stage 3.3.6B / 3.3.7A RBAC & Zero-Write / Zero-DDL Guards (`test_auth_rbac.py`, `test_log_search.py`, `test_log_ingestion.py`):** Read-only `GET` verification ensuring uninitialized `GET` paths do not run `create_all()` DDL (M1) and `VIEWER` / non-`ANALYST`/`ADMIN` roles do not persist lazy log-correlation links (`allow_lazy_persist=False`, L1).

---

## 2. Isolated Test Environment Configuration

All isolated backend scripts run **without PostgreSQL** and **without mutating persistent schemas or `.env` configuration**:

- **Database Engine:** Temporary directory (`tempfile.TemporaryDirectory`) with file-backed SQLite (`WAL`, `PRAGMA foreign_keys=ON`, `NullPool`, `BEGIN IMMEDIATE`) or in-memory `StaticPool` SQLite.
- **Fail-Closed Guard:** Stage 3.2.2–3.3.5 integration suites (`test_log_monitoring_stage3.py` and `test_stage_3_3_*`) as well as `test_admin_routes.py`, `test_database_lifecycle.py`, and `test_isolated_dashboard_seeding.py` (via `run_isolated_dashboard.py`) register a SQLAlchemy `do_connect` listener on `app.database.engine` (raising `AssertionError` or `RuntimeError`) to fail closed if any code attempts to connect to the default PostgreSQL engine (`ecommerce_db`).

  Earlier store/auth suites (`test_incident_store.py`, `test_log_search.py`, `test_log_ingestion.py`, `test_auth_*`, `test_log_pipeline_integration.py`) isolate via SQLite `configure_*_store()` bindings and mocks without a `do_connect` listener.
- **Store Isolation:** Binds `_active_engine` across `app.auth`, `app.incident_store`, `app.log_ingestion`, and `app.log_anomaly_pipeline` inside `try`/`finally` blocks (setting `AIOPS_AUTH_ENABLED` explicitly where needed and restoring `os.environ`, original engine bindings, and temporary directories on cleanup).
- **Python Environment Prerequisite:** Run using the repository virtual environment (`.\venv\Scripts\python.exe` on Windows). Real credentials, `.env` secrets, API keys, and JWT secrets are never printed or persisted.

---

## 3. Execution Commands

From the repository root (`Explainable-AIOps`):

### Stage 3.3 Incident Analytics, Priority, Patterns & Investigation Suites
```powershell
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_incident_store.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_stage_3_3_2_incident_api.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_stage_3_3_3c_incident_analytics.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_stage_3_3_4_1_priority.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_stage_3_3_4_2_patterns.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_stage_3_3_4_2_api.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_stage_3_3_5_investigation_api.py
```

### Log Monitoring, Seeding, Auth, Pipeline & Core Regression Suites
```powershell
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_log_monitoring_stage3.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_isolated_dashboard_seeding.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_log_search.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_log_ingestion.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_auth_models.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_auth_module.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_auth_admin_service.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_auth_rbac.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_admin_routes.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_database_lifecycle.py
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_log_pipeline_integration.py
```

### Frontend Verification (from `dashboard/`)
```powershell
cd dashboard
npm run lint
npm run build
```
- **Stage 3.3.7 Finding L4 Validation:** There is no separate automated JavaScript unit-test runner (e.g., Jest/Vitest) for dashboard priority sorting or tooltip interactions. Verification is split between `npm run lint` / `npm run build` + manual browser QA for the dashboard UI and backend automated tests for `memory_fallback` behavior:
  - **A. Manual Browser QA:**
    - Chronological (`timestamp_utc`) vs advisory priority (`priority`) sorting (`sort_by=priority&include_priority=true`).
    - Sort change resets pagination `offset` to `0`.
    - SQL `bounded_candidates` pagination using `evaluated_count`.
    - `PriorityBadge` tooltip mouse-hover opening (`pointer-events: auto`) and hover persistence when moving across the `8px` gap into the tooltip (closing when leaving both trigger and tooltip).
    - Click-to-pin (without triggering row navigation) and outside-click dismissal.
    - Keyboard `Tab` focus opening and `Escape` dismissal while retaining trigger focus.
    - `role="tooltip"` and `aria-describedby` accessibility linkage.
  - **B. Backend Automated Test Coverage (`test_stage_3_3_4_1_priority.py`):** Memory-fallback priority behavior is scoped to backend tests rather than manual browser QA, with the following verified coverage and documented gaps:
    - **Implementation bounds (design vs. verified coverage):** In `incident_store.py`, `memory_fallback` priority evaluation is bounded by `_fallback_history` (`MAX_INCIDENTS = 100`, vs `MAX_PRIORITY_CANDIDATES = 500` in SQL mode) without persisted cross-service log-link enrichment. `test_stage_3_3_4_1_priority.py` directly verifies the `500`-candidate SQL bound (`test_group_11_bounded_candidate_evaluation()`).
    - **Memory-fallback API coverage (`test_group_9_recurrence_timestamp_boundaries()`):** Verifies on the `memory_fallback` `GET /aiops/incidents?sort_by=priority` response that `partial_coverage=True`, `is_complete=False`, and `cross_service_impact` is recorded in `evidence_missing`. This test does not directly assert that SQL log-link enrichment is bypassed in memory fallback.
    - **`correlated_service_count` coverage (unit vs. API fallback):**
      - *Unit-level (`test_group_5_and_6_recurrence_and_cross_service()`):* Verifies that missing/invalid cross-service input (`correlated_service_count` in `(None, 0, -2, False)`) produces `cross_service_impact` with `status="missing"`, `points=0`, and records `"cross_service_impact"` in `evidence_missing`.
      - *API fallback (`test_group_9_recurrence_timestamp_boundaries()`):* Verifies `"cross_service_impact"` appears in `evidence_missing` on the `memory_fallback` API response, but does not directly assert the API factor's `raw_value`, `points`, or `status`.
    - **Documented test gaps in `test_stage_3_3_4_1_priority.py`:**
      - No test verifies the `MAX_INCIDENTS = 100` memory-fallback evaluation bound.
      - No direct API fallback assertion verifies the complete missing cross-service factor fields (`raw_value`, `points`, `status`).
      - No direct test proves the absence/bypass of persisted SQL log-link enrichment in memory fallback (e.g., against an incident seeded with SQL log links or by unit-testing `_load_priority_enrichment_fallback()`).

---

## 4. SQL/Fallback Parity & Corrupted Timestamp Testing Methodology

- **SQL vs. `memory_fallback` Parity:** Suites such as `test_log_monitoring_stage3.py`, `test_stage_3_3_2_incident_api.py`, `test_stage_3_3_3c_incident_analytics.py`, `test_stage_3_3_4_1_priority.py`, and `test_stage_3_3_4_2_patterns.py` seed equivalent fixtures into isolated WAL SQLite and `memory_fallback` buffers (simulating DB unavailability via `_SessionLocal` `OperationalError` patches or uninitialized `_tables_initialized=False` state), asserting parity across filtering, totals, counts, bounds, and partial-coverage metadata.
- **SQLite Timestamp Hardening Checks:** Tests inject malformed/corrupted ISO strings and future timestamps directly into SQLite `aiops_incidents`, `aiops_incident_events`, and `aiops_logs` columns, verifying `503` fail-closed handling on single-target detail/investigation lookups alongside clean exclusion/degradation in aggregate analytics, aging keyset pagination, priority scoring, and timeline scans.
- **PostgreSQL `FOR UPDATE` SQL Compilation Check (`test_incident_store.py`):** Spies on `Session.execute` during `update_incident_status()`, verifies only one pre-commit query runs (no `aiops_incident_events` join), and compiles the SQLAlchemy statement with `postgresql.dialect()` to assert `FOR UPDATE` row locking is emitted.

---

## 5. Known Limitations & Environmental Notes

- **SQLite vs. PostgreSQL Concurrency & Dialect Semantics:** Isolated suites validate SQLAlchemy expressions, bound parameters, and PostgreSQL dialect `FOR UPDATE` compilation, but SQLite itself does not enforce PostgreSQL `SELECT ... FOR UPDATE` row locking, `ILIKE` collation/trigram internals, or PostgreSQL network pool exhaustion. Verify database concurrency and smoke health manually against staging/production PostgreSQL using [PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md) and [DATABASE_AND_MIGRATIONS.md](DATABASE_AND_MIGRATIONS.md).
- **In-Memory Fallback & Priority Bounds:** `_fallback_history` and `_log_fallback` are intentionally bounded (`MAX_INCIDENTS = 100`, `MAX_FALLBACK_LOGS = 500`), and `memory_fallback` priority scoring does not have persisted cross-service log-link enrichment (`correlated_service_count` is omitted and recorded in `evidence_missing`). In SQL mode, `sort_by=priority` evaluates up to `MAX_PRIORITY_CANDIDATES = 500` newest matching candidates (`scope="bounded_candidates"`), whereas `sort_by=timestamp_utc` with `include_priority=true` scores only the returned page (`scope="page_only"`). During prolonged PostgreSQL outages exceeding fallback capacities, older in-memory records are evicted FIFO and responses report `partial_coverage` where applicable.
- **Post-Restart / Engine-Swap Store Initialization:** Because Stage 3.3.7A M1 removed automatic DDL execution (`_ensure_tables_ready()`) from `GET` endpoints, isolated tests that swap or dispose engines must call `init_incident_store()` / `init_log_store()` before asserting `GET` DB-backed queries.
