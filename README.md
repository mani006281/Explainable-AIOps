# Explainable-AIOps

Production-style e-commerce FastAPI backend, LSTM Autoencoder anomaly detection and explainability pipeline, persistent PostgreSQL incident/log store, and React monitoring dashboard.

## Architecture Overview

| Component | Location | Responsibility |
|---|---|---|
| Backend API & Middleware | [ecommerce-demo/app/main.py](ecommerce-demo/app/main.py) | FastAPI application, e-commerce routes, HTTP observation middleware, AIOps/auth endpoints, lifespan worker management |
| Anomaly Detector | [ecommerce-demo/app/anomaly_detection.py](ecommerce-demo/app/anomaly_detection.py) | Thread-safe 10-step rolling window and pure `evaluate_observation_window()` inference using pre-trained LSTM Autoencoder artifacts |
| ML Artifacts | `ml/artifacts_normal_extended_v1/` | Saved Keras model (`lstm_autoencoder.keras`), feature scaler (`feature_scaler.joblib`), and threshold config (`anomaly_threshold.json`) |
| Persistent Models & Stores | [ecommerce-demo/app/](ecommerce-demo/app/) | SQLAlchemy 2.x models (`AiopsBase`), incident lifecycle store, structured log ingestion/correlation store, background log anomaly pipeline, and Argon2id/HS256 auth module |
| Database Migrations | [ecommerce-demo/migrations/](ecommerce-demo/migrations/) | Versioned additive PostgreSQL migration scripts (`001_stage_b4_auth_and_audit_attribution.sql`, `002_stage_2_admin_audit_events.sql`, `003_stage_3_log_monitoring_indexes.sql`) |
| React Dashboard | [dashboard/](dashboard/) | Vite + React operator UI (Overview, Anomaly Monitor, Incident History, Explainability, Log Explorer, System Health) with role-aware controls |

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
   - Ensure required PostgreSQL e-commerce and AIOps tables are initialized before serving traffic; see [docs/DATABASE_AND_MIGRATIONS.md](docs/DATABASE_AND_MIGRATIONS.md) for schema prerequisites and setup instructions.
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
   - Follow [dashboard/README.md](dashboard/README.md) for the exact Node/Vite startup commands (`npm install` and `npm run dev` in `dashboard/`).

## Production & Operations Documentation

- **[Production Deployment & Preflight Guide](docs/PRODUCTION_DEPLOYMENT.md)** - Required environment variables, `APP_ENV` fail-closed rules, single-worker Uvicorn startup/shutdown, `ADMIN`/`INGESTOR` provisioning, TLS/CORS, health checks, deployment checklist, rollback, and security checklist.
- **[Database Prerequisites & Migrations](docs/DATABASE_AND_MIGRATIONS.md)** - PostgreSQL prerequisites, fresh vs existing database setup, schema verification, migrations `001`–`003` execution order, and `pg_dump`/`pg_restore` backup & recovery procedures.
- **[Logging & Troubleshooting](docs/LOGGING_AND_TROUBLESHOOTING.md)** - Structured JSON logging (`ecommerce-demo/logs/ecommerce.log`), log rotation requirements, `X-Request-ID` tracing, degraded `memory_fallback` mode, and error diagnostics.
- **[Testing Guide](docs/TESTING.md)** - Isolated SQLite test configuration, execution commands, SQL/fallback parity methodology, RBAC verification, and known limitations.
- **[Dashboard Documentation](dashboard/README.md)** - Dashboard pages, authentication/log endpoints, local development commands, and production static build.
