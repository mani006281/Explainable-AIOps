# Testing Guide

This document describes the isolated test suites, environment configuration, SQL/memory-fallback comparison methodology, and verification procedures for **Explainable-AIOps**, including **Stage 3.2.2 — Advanced Log Monitoring Backend Verification**.

---

## 1. Stage 3.2.2 Objectives

The Stage 3.2.2 isolated backend test suite ([ecommerce-demo/scripts/test_log_monitoring_stage3.py](../ecommerce-demo/scripts/test_log_monitoring_stage3.py)) verifies the Stage 3.2.1 additions in [log_ingestion.py](../ecommerce-demo/app/log_ingestion.py) and [main.py](../ecommerce-demo/app/main.py):

1. Structured log filtering (`status_code`, `status_class`, `error_type`, `source`, `method`, `min_response_time_ms`) alongside all existing filters, sorting, and bounded pagination.
2. Multi-severity filtering (`severities` repeatable or comma-separated) while preserving `severity=ERROR` backward compatibility.
3. Log aggregation summary (`GET /aiops/logs/summary`) accuracy, empty-dataset zero counts, and bounded `service_limit` (`1..50`, default `20`).
4. Behavioral parity between the SQLAlchemy query/aggregation paths and the in-memory `memory_fallback` deque (`maxlen=500`).
5. Security hardening (NUL-byte `\x00` rejection, SQL injection resistance, expired/malformed/revoked JWT checks, and `VIEWER`/`ANALYST`/`ADMIN` vs. `INGESTOR` isolation).
6. Strict data isolation without touching production PostgreSQL (`ecommerce_db`).

---

## 2. Isolated Test Environment Configuration

All isolated backend scripts run **without PostgreSQL** and **without mutating persistent schemas or `.env` configuration**:

- **Database Engine:** Temporary directory (`tempfile.TemporaryDirectory`) with file-backed SQLite (`WAL`, `PRAGMA foreign_keys=ON`, `NullPool`, `BEGIN IMMEDIATE`) or in-memory `StaticPool` SQLite.
- **Fail-Closed Guard:** `test_log_monitoring_stage3.py` registers a SQLAlchemy `do_connect` listener on `app.database.engine` that raises `AssertionError` if any code attempts to open a default PostgreSQL connection.
- **Store Isolation:** Binds `_active_engine` across `app.auth`, `app.incident_store`, `app.log_ingestion`, and `app.log_anomaly_pipeline` inside context managers and restores original state + disposes the temporary engine + removes temporary directories in `finally`.
- **Environment Isolation:** Uses `_isolated_env_vars` to isolate `APP_ENV`, `AIOPS_AUTH_ENABLED`, `AIOPS_AUTH_SECRET`, and `AIOPS_AUTO_ANALYZE_LOGS` per test and restore `os.environ` afterward.
- **Python Environment Prerequisite:** Run using the repository virtual environment (`.\venv\Scripts\python.exe` on Windows). Real credentials, `.env` secrets, API keys, and JWT secrets are never printed or persisted.

---

## 3. Execution Commands

From the repository root (`Explainable-AIOps`):

### Focused Stage 3.2.2 Suite
```powershell
.\venv\Scripts\python.exe ecommerce-demo\scripts\test_log_monitoring_stage3.py
```

### Existing Isolated Regression Suites
```powershell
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

---

## 4. Test Scenarios & SQL/Fallback Parity Methodology

### Test Scenarios in `test_log_monitoring_stage3.py`
1. **Filtering & Summary (`test_filtering_and_summary_sql`):** Empty-DB zeroed summary, preserved `severity=ERROR`, comma/repeatable/unioned `severities`, individual + combined triage filters, bounded `service_limit=2` with `distinct_services=6`, time-range + severity-filtered summary vs. independent Python reference expectations, and non-mutation verification of `AiopsUser`/`AiopsIncident` rows.
2. **SQL vs. Fallback Parity (`test_sql_and_fallback_parity`):** Seeds equivalent 10-log fixtures into isolated SQLite and `memory_fallback` (triggered by patching `app.log_ingestion._SessionLocal` to raise `OperationalError`), executes 17 search queries and 6 summary queries against both backends, and asserts identical ordered `log_id` lists, counts, pagination flags, severity distributions, 4xx/5xx totals, and bounded service stats.
3. **Authentication & RBAC (`test_auth_rbac_and_lstm_isolation`):** Verifies `200` for `VIEWER`/`ANALYST`/`ADMIN` on `/aiops/logs` and `/aiops/logs/summary`, `401` for unauthenticated requests, malformed JWTs, expired JWTs, `INGESTOR` `X-API-Key`, and post-logout revoked JWTs, plus `0` observations added to the LSTM window.
4. **Negative & Security Probes (`test_negative_validation_and_security_hardening`):** Tests 14 NUL-byte (`%00`) payloads -> `400`, invalid `severities`/`status_class`/`method`/timestamps -> `400`, out-of-range numeric/pagination bounds -> `422`, `NaN`/`Inf` latency rejection, SQL injection payloads across all text filters, and `aiops_logs` table/row integrity.
5. **Scale & Pagination Boundaries (`test_large_dataset_scale_and_boundaries`):** Batch-ingests 300 logs across 30 services, verifying `service_limit=20` capping with `distinct_services=30`, `limit=200` pagination, and exact 4xx/5xx counts.

---

## 5. Authorization, Regression Status & Known Limitations

- **Runtime Execution Status:** Automated execution via the assistant's `run_command` tool in this Windows sandbox failed prior to invoking Python (`exec: "...\\powershell": executable file not found in %PATH%`), so runtime pass/fail counts must be confirmed by running the PowerShell commands above locally.
- **SQLite vs. PostgreSQL Semantics:** Isolated suites validate SQLAlchemy expressions, bound parameters, and application behavior on SQLite (`WAL`). SQLite does not enforce PostgreSQL `FOR UPDATE` row locking, `ILIKE` collation/trigram internals, or PostgreSQL network pool exhaustion; final production smoke verification against PostgreSQL requires running manually outside production peak load using the documented migration/preflight guides.
- **In-Memory Fallback Bounds:** `_log_fallback` is intentionally bounded to `MAX_FALLBACK_LOGS = 500` records (`deque(maxlen=500)`). During prolonged PostgreSQL outages exceeding 500 new logs, older fallback entries are evicted FIFO.
