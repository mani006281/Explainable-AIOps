# Explainable-AIOps

Production-style e-commerce FastAPI backend, LSTM Autoencoder anomaly detection and explainability pipeline, persistent PostgreSQL incident/log store, and React monitoring dashboard.

## Architecture Overview

| Component | Location | Responsibility |
|---|---|---|
| Backend API & Middleware | [ecommerce-demo/app/main.py](ecommerce-demo/app/main.py), [ecommerce-demo/app/admin_routes.py](ecommerce-demo/app/admin_routes.py) | FastAPI application, e-commerce routes, HTTP observation middleware, AIOps/auth/admin endpoints, lifespan worker management |
| Anomaly Detector | [ecommerce-demo/app/anomaly_detection.py](ecommerce-demo/app/anomaly_detection.py) | Thread-safe 10-step rolling window and pure `evaluate_observation_window()` inference using pre-trained LSTM Autoencoder artifacts |
| ML Artifacts | `ml/artifacts_normal_extended_v1/` | Saved Keras model (`lstm_autoencoder.keras`), feature scaler (`feature_scaler.joblib`), and threshold config (`anomaly_threshold.json`) |
| Persistent Models & Stores | [ecommerce-demo/app/](ecommerce-demo/app/) | SQLAlchemy 2.x models (`AiopsBase`), incident lifecycle/triage/analytics/pattern/investigation store (`incident_store.py`), structured log ingestion/search/correlation store (`log_ingestion.py`), background log anomaly pipeline (`log_anomaly_pipeline.py`), and Argon2id/HS256 RBAC & admin module (`auth.py`) |
| Database Migrations | [ecommerce-demo/migrations/](ecommerce-demo/migrations/) | Versioned additive PostgreSQL migration scripts (`001_stage_b4_auth_and_audit_attribution.sql`, `002_stage_2_admin_audit_events.sql`, `003_stage_3_log_monitoring_indexes.sql`) |
| React Dashboard | [dashboard/](dashboard/) | Vite + React operator UI covering all 7 pages (**Overview**, **Anomaly Monitor**, **Incident History**, **Explainability**, **Log Explorer**, **System Health**, and `ADMIN`-only **Admin Console**) with role-aware controls |

## Key Capabilities (Through Stage 3.3.7)

- **Pipeline Observability:** `GET /aiops/status` and `GET /aiops/pipeline/status` report LSTM Autoencoder artifact/window readiness, background `LogPipelineWorker` state, checkpoint activation, and persisted inference backlog counts.
- **Incident Lifecycle & Triage Workbench:** `PATCH /aiops/incidents/{incident_id}/status` and `PATCH /aiops/incidents/{incident_id}/triage` support audit-attributed status transitions (`Open` -> `Acknowledged` -> `Resolved`) alongside persistent `rca_summary` and `response_action` notes (`ANALYST`/`ADMIN` only).
- **Incident Summary, Analytics & Historical Patterns:** `GET /aiops/incidents/summary`, `GET /aiops/incidents/analytics`, and `GET /aiops/incidents/patterns` deliver aggregated KPIs, resolution-time & aging metrics, UTC trends, top affected endpoints, signature-based pattern clustering, historical period comparisons, and service attribution.
- **Explainable Incident Investigation & Deep Linking:** `GET /aiops/incidents/{incident_id}/investigation` combines related-incident discovery, cross-service activity, chronological UTC timeline reconstruction, and non-causal advisory investigation summaries (`observed_facts`, `statistical_signals`, `investigation_hypotheses`, `evidence_gaps`, `recommended_checks` with `is_causal_proof: false`). The dashboard supports URL deep linking (`?page=explainability&incident_id=...`) and direct incident lookup.
- **Explainable Incident Priority Scoring & Dashboard Sorting (Stage 3.3.4.1 / Finding L4):** `GET /aiops/incidents` and the **Incident History** dashboard page support chronological (`timestamp_utc`, default) and advisory priority (`priority`, sending `sort_by=priority&include_priority=true`) sorting for `VIEWER`, `ANALYST`, and `ADMIN` users. Incidents receive a deterministic `0–100` advisory attention score (`P1 >= 80`, `P2 >= 55`, `P3 >= 30`, `P4 < 30`) with per-factor reasons, explicit missing-evidence tracking, and non-causal disclaimers (`advisory_only: true` — investigation leads only, not proven causal root causes). In SQL mode, `sort_by=priority` evaluates up to `500` newest matching candidates (`MAX_PRIORITY_CANDIDATES = 500`, `bounded_candidates`); in `memory_fallback` mode, evaluation is bounded to retained in-memory history (up to `100` incidents) without persisted cross-service log links.
- **Log Explorer & Correlated Log Analysis:** `POST /aiops/logs/ingest`, `GET /aiops/logs`, `GET /aiops/logs/summary`, and `GET /aiops/incidents/{incident_id}/logs` provide privacy-redacted structured log ingestion, multi-facet filtering, cross-service `request_id` trace pivoting, and bounded correlation analysis.

## RBAC & Operational Safety Guarantees

- **Role-Based Access Control:**
  - `ADMIN`: Full operator read/write access plus Admin Console user/role/status/password-reset management, `INGESTOR` API-key provisioning/revocation, and administrative audit log inspection (`/aiops/admin/*`).
  - `ANALYST`: Read access to telemetry/incidents/logs plus incident status updates, triage edits, and correlated log refresh/persistence.
  - `VIEWER`: Strictly read-only operator access across telemetry, incidents, analytics, patterns, investigation, and logs; Admin Console and mutation controls are unavailable.
  - `INGESTOR`: API-key-only (`X-API-Key`) log ingestion via `POST /aiops/logs/ingest`; blocked from operator routes.
- **Read-Only `GET` DDL Safety (Stage 3.3.7A M1):** Incident, log, and pipeline data-query paths inspect `_tables_initialized` instead of invoking `_ensure_tables_ready()`, preventing these query paths from triggering `metadata.create_all()` DDL on `GET` requests. Authentication/admin `GET` paths can still initialize the auth store through `auth.py` `_open_session()` when `auth._tables_initialized` is `False`; see [docs/LOGGING_AND_TROUBLESHOOTING.md](docs/LOGGING_AND_TROUBLESHOOTING.md) for the exception details.
- **`VIEWER` Zero-Write Enforcement (Stage 3.3.6B / 3.3.7A L1):** `GET /aiops/incidents/{incident_id}/logs` rejects `refresh=true` with `403` for `VIEWER` and sets `allow_lazy_persist=False` outside `ANALYST`/`ADMIN` (or auth-disabled local mode), preventing unintended `AiopsIncidentLogLink` database writes during `GET` reads.
- **SQLite Timestamp Hardening & Fallback Parity (Stage 3.3.7A M2):** List, summary, analytics (including unbounded keyset-paginated SQLite aging scans), pattern, and investigation queries project and validate strict UTC timestamps cleanly while failing closed (`503`) on corrupted single-incident target lookups (`GET /aiops/incidents/{incident_id}` and `GET /aiops/incidents/{incident_id}/investigation`). Read endpoints degrade to bounded `memory_fallback` buffers (`maxlen=100` incidents, `maxlen=500` logs) where supported.
- **Concurrent Status & Triage Update Serialization (Stage 3.3.7 L2):** `update_incident_status()` acquires a row-level lock via `.with_for_update()` before reading `status`, validating `ALLOWED_STATUS_TRANSITIONS`, and appending `status_changed` events, preventing duplicate or inconsistent lifecycle audit events under concurrent PostgreSQL `PATCH` requests. `update_incident_triage()` likewise acquires `.with_for_update()` before reading `status` and updating `rca_summary`/`response_action` for `triage_updated` audit events.

## Local Development Quick Start

> **Local Development vs. Production:** The commands below are for **local development only** (`APP_ENV=development`, Uvicorn `--reload`, and Vite `npm run dev`). Production deployments must follow [docs/PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md) (`APP_ENV=production`, `AIOPS_AUTH_ENABLED=true`, Uvicorn `--workers 1` without `--reload`, static `npm run build`, and TLS proxy termination).

1. **Create a Python virtual environment** (from repository root, if `venv/` does not already exist):
   ```powershell
   python -m venv venv
   ```
2. **Install Python dependencies and verify consistency** (from repository root):
   ```powershell
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   .\venv\Scripts\python.exe -m pip check
   ```
3. **Configure local environment variables and PostgreSQL schema**:
   - Copy [ecommerce-demo/.env.example](ecommerce-demo/.env.example) to `ecommerce-demo/.env` (excluded from Git) and set your local PostgreSQL credentials (`ECOMMERCE_DB_USER`, `ECOMMERCE_DB_PASSWORD`, `ECOMMERCE_DB_HOST`, `ECOMMERCE_DB_PORT`, `ECOMMERCE_DB_NAME`) with `APP_ENV=development`.
   - Ensure required PostgreSQL e-commerce and AIOps tables are initialized and migrations `001`–`003` are applied before serving traffic; see [docs/DATABASE_AND_MIGRATIONS.md](docs/DATABASE_AND_MIGRATIONS.md) for schema prerequisites and setup instructions.
   - *(Optional QA/demo without PostgreSQL)*: For isolated local browser/RBAC testing against a temporary SQLite database, run [ecommerce-demo/scripts/run_isolated_dashboard.py](ecommerce-demo/scripts/run_isolated_dashboard.py) from `ecommerce-demo/` (for local testing only; **not** equivalent to production PostgreSQL):
     ```powershell
     cd ecommerce-demo
     # Standard isolated QA (no demo logs auto-seeded)
     ..\venv\Scripts\python.exe scripts\run_isolated_dashboard.py

     # Demo Mode: 2 QA logs + 200 demo logs (202 logs total)
     ..\venv\Scripts\python.exe scripts\run_isolated_dashboard.py --include-demo-logs

     # Demo Mode + Optional Cross-Service Trace Dataset (204 logs total)
     # Adds 2 deterministic logs (auth-gateway /gateway/checkout at -90s and
     # payments-service /payments/ at +45s) sharing Request ID req-qa-seed-0001
     # with orders-service /orders/ so Log Explorer Request ID tracing can be
     # verified across all 3 services (if venv is active: python scripts\run_isolated_dashboard.py --include-demo-logs --include-cross-service-trace)
     ..\venv\Scripts\python.exe scripts\run_isolated_dashboard.py --include-demo-logs --include-cross-service-trace
     ```
4. **Start the FastAPI backend (local development only)**:
   ```powershell
   cd ecommerce-demo
   ..\venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
5. **Start the React dashboard**:
   - Follow [dashboard/README.md](dashboard/README.md) for the exact Node/Vite startup (`npm install`, `npm run dev`), lint (`npm run lint`), and production build (`npm run build`) commands in `dashboard/`.

## Production & Operations Documentation

- **[Production Deployment & Preflight Guide](docs/PRODUCTION_DEPLOYMENT.md)** - Required environment variables, `APP_ENV` fail-closed rules, single-worker Uvicorn startup/shutdown, `ADMIN`/`INGESTOR` provisioning (CLI + Admin API/UI), TLS/CORS, health checks, deployment checklist, rollback, and security checklist.
- **[Database Prerequisites & Migrations](docs/DATABASE_AND_MIGRATIONS.md)** - PostgreSQL prerequisites, fresh vs existing database setup, schema verification, migrations `001`–`003` execution order, and `pg_dump`/`pg_restore` backup & recovery procedures.
- **[Logging & Troubleshooting](docs/LOGGING_AND_TROUBLESHOOTING.md)** - Structured JSON logging (`ecommerce-demo/logs/ecommerce.log`), log rotation requirements, `X-Request-ID` tracing, M1 read-only initialization safety, M2 SQLite timestamp handling, `VIEWER` zero-write restrictions, degraded `memory_fallback` mode, and `503` diagnostics.
- **[Testing Guide](docs/TESTING.md)** - Isolated SQLite test configuration, Stage 3.2–3.3 execution commands, SQL/fallback parity methodology, L2 `FOR UPDATE` SQL compilation verification, RBAC checks, and known limitations.
- **[Dashboard Documentation](dashboard/README.md)** - All seven dashboard pages, active `/aiops/*` client endpoints, RBAC controls (`VIEWER` zero-write behavior), Incident History advisory priority sorting (`timestamp_utc` vs `priority`) and accessible `PriorityBadge` tooltips, local development commands, and production static build.
