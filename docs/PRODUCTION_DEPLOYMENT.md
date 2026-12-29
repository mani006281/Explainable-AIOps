# Production Deployment & Preflight Guide

This guide covers deploying **Explainable-AIOps** (`ecommerce-demo` backend + `dashboard` frontend) safely in production or staging.

---

## 1. Mandatory Production Constraints

| Requirement | Reason (Verified in Source) |
|---|---|
| `APP_ENV=production` (or `staging`) | Enforces authentication fail-closed validation in `load_auth_config()` ([auth.py](../ecommerce-demo/app/auth.py#L393-L428)) and disables `/debug/test-latency` (`404`) in [main.py](../ecommerce-demo/app/main.py#L1409-L1448). Unknown/misspelled `APP_ENV` values fail startup with `AuthConfigurationError`. |
| `AIOPS_AUTH_ENABLED=true` | Required by `load_auth_config()` ([auth.py](../ecommerce-demo/app/auth.py#L393-L428)) when `APP_ENV` is `staging`, `production`, or `prod`. |
| Strong `AIOPS_AUTH_SECRET` | Must be at least 32 non-whitespace characters with no leading or trailing whitespace (`_validate_secret_value()` in [auth.py](../ecommerce-demo/app/auth.py#L357-L373)). |
| Explicit HTTPS `AIOPS_CORS_ORIGINS` | When unset outside `APP_ENV=development`, `load_cors_origins()` ([auth.py](../ecommerce-demo/app/auth.py#L431-L469)) fails closed to `[]`. Wildcard `*` is always rejected. Set explicit `https://` origins if the dashboard is served from another origin. |
| Uvicorn `--workers 1` and **no `--reload`** | `anomaly_detection._window` and `LogPipelineWorker` ([log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L1892-L1900)) are process-local. Multiple workers split the LSTM rolling window and spawn duplicate pipeline workers. |
| HTTPS/TLS termination at proxy | Reverse proxy (or ingress/load balancer) must terminate client-side HTTPS/TLS so `POST /aiops/auth/login` credentials, Bearer JWTs, and `X-API-Key` headers are never transmitted in plaintext over external networks. Uvicorn listens over local HTTP on `127.0.0.1:8000` behind the proxy (add a private encrypted tunnel/TLS hop if proxy and backend run on separate hosts). |
| Initial `ADMIN` & `INGESTOR` provisioning | Startup initializes `aiops_users` and `aiops_api_keys` only if absent (`checkfirst=True`; existing records are never deleted or overwritten) and creates no default `ADMIN` users or `INGESTOR` API keys. Bootstrap an initial `ADMIN` user via Python, then manage additional operators and `INGESTOR` keys via the Admin Console or `/aiops/admin/*` API. |
| External log rotation / log collection | [logger.py](../ecommerce-demo/app/logging/logger.py#L88-L95) uses `logging.FileHandler` (`ecommerce-demo/logs/ecommerce.log`) without built-in rotation. Configure `logrotate` or container stdout collection. |

---

## 2. Environment Configuration

Copy [ecommerce-demo/.env.example](../ecommerce-demo/.env.example) to `ecommerce-demo/.env` (excluded from Git via `.gitignore`) or inject variables via your process manager/secret store. Never commit `.env` or real secrets.

### Backend Variables (`ecommerce-demo/.env`)

| Variable | Required | Default | Valid Range / Allowed Values | Source |
|---|---|---|---|---|
| `ECOMMERCE_DB_USER` | **Yes** | None | Non-empty PostgreSQL username | [database.py](../ecommerce-demo/app/database.py#L104-L112) |
| `ECOMMERCE_DB_PASSWORD` | **Yes** | None | Non-empty PostgreSQL password | [database.py](../ecommerce-demo/app/database.py#L105-L112) |
| `ECOMMERCE_DB_HOST` | No | `localhost` | PostgreSQL hostname/IP | [database.py](../ecommerce-demo/app/database.py#L106) |
| `ECOMMERCE_DB_PORT` | No | `5432` | PostgreSQL TCP port | [database.py](../ecommerce-demo/app/database.py#L107) |
| `ECOMMERCE_DB_NAME` | No | `ecommerce_db` | Target PostgreSQL database name | [database.py](../ecommerce-demo/app/database.py#L108) |
| `ECOMMERCE_DB_POOL_RECYCLE` | No | `1800` | Integer `60..86400` (seconds) | [database.py](../ecommerce-demo/app/database.py#L14-L16) |
| `ECOMMERCE_DB_POOL_SIZE` | No | `10` | Integer `1..100` | [database.py](../ecommerce-demo/app/database.py#L18-L20) |
| `ECOMMERCE_DB_MAX_OVERFLOW` | No | `20` | Integer `0..100` | [database.py](../ecommerce-demo/app/database.py#L22-L24) |
| `ECOMMERCE_DB_POOL_TIMEOUT` | No | `15` | Integer `1..120` (seconds) | [database.py](../ecommerce-demo/app/database.py#L26-L28) |
| `ECOMMERCE_DB_CONNECT_TIMEOUT` | No | `10` | Integer `1..60` (seconds) | [database.py](../ecommerce-demo/app/database.py#L30-L32) |
| `APP_ENV` | **Yes** (Prod) | `""` | `""`, `development`, `test`, `testing`, `staging`, `production`, `prod` | [auth.py](../ecommerce-demo/app/auth.py#L62-L70) |
| `AIOPS_AUTH_ENABLED` | **Yes** (Prod/Staging) | `false` | `true` (`1/yes/on`) or `false` (`0/no/off`); must be `true` in `staging`/`production`/`prod` | [auth.py](../ecommerce-demo/app/auth.py#L321-L412) |
| `AIOPS_AUTH_SECRET` | **Yes** (when auth enabled) | None | `>= 32` non-whitespace chars; no leading/trailing whitespace | [auth.py](../ecommerce-demo/app/auth.py#L357-L373) |
| `AIOPS_AUTH_TOKEN_TTL_MINUTES` | No | `480` | Integer `5..10080` (minutes) | [auth.py](../ecommerce-demo/app/auth.py#L68-L70) |
| `AIOPS_CORS_ORIGINS` | When cross-origin | `[]` (outside dev) | Comma-separated `http://` or `https://` origins (`*` forbidden) | [auth.py](../ecommerce-demo/app/auth.py#L431-L469) |
| `AIOPS_AUTO_ANALYZE_LOGS` | No | `true` | Boolean (`true` / `false`) | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L133-L135) |
| `AIOPS_LOG_MAX_STEP_GAP_SECONDS` | No | `3600` | Integer `>= 1` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L136-L140) |
| `AIOPS_LOG_MAX_EVENT_AGE_SECONDS` | No | `3600` | Integer `>= 1` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L141-L145) |
| `AIOPS_LOG_STALE_TTL_SECONDS` | No | `120` | Integer `>= 10` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L146-L150) |
| `AIOPS_LOG_MAX_ATTEMPTS` | No | `3` | Integer `1..10` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L151-L156) |
| `AIOPS_LOG_MAX_PERSISTENCE_ATTEMPTS` | No | `5` | Integer `1..20` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L157-L162) |
| `AIOPS_LOG_MAX_WINDOW_REEVALS` | No | `3` | Integer `0..10` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L163-L168) |
| `AIOPS_LOG_DEDUP_COOLDOWN_SECONDS` | No | `300` | Integer `>= 0` | [log_anomaly_pipeline.py](../ecommerce-demo/app/log_anomaly_pipeline.py#L169-L173) |

### Frontend Build Variable (`dashboard/`)

| Variable | Required | Behavior | Source |
|---|---|---|---|
| `VITE_API_BASE_URL` | When frontend and API are on different origins | Set at build time (e.g., `https://api.example.com`). Leave unset only if a reverse proxy routes `/health` and `/aiops` on the same origin as the static dashboard. | [dashboard/.env.example](../dashboard/.env.example), [client.js](../dashboard/src/api/client.js#L1-L6) |

Generate a cryptographically random `AIOPS_AUTH_SECRET` locally on the target host without logging it:
```powershell
.\venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## 3. Build & Dependency Installation

### Backend (from repository root)
```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m pip check
```
Verify ML artifacts exist (read-only; never retrain or alter):
- `ml/artifacts_normal_extended_v1/lstm_autoencoder.keras`
- `ml/artifacts_normal_extended_v1/feature_scaler.joblib`
- `ml/artifacts_normal_extended_v1/anomaly_threshold.json`

### Frontend (from `dashboard/`)
```powershell
cd dashboard
npm ci
npm run build
```
Serve `dashboard/dist/` behind your TLS-terminating web server or reverse proxy (`sourcemap: false` is configured in [vite.config.js](../dashboard/vite.config.js#L21-L24)).

---

## 4. Database Preparation & Account / API-Key Provisioning

1. Complete PostgreSQL prerequisites, backup, schema checks, and migrations `001`–`003` (`001_stage_b4_auth_and_audit_attribution.sql`, `002_stage_2_admin_audit_events.sql`, `003_stage_3_log_monitoring_indexes.sql`) as documented in [DATABASE_AND_MIGRATIONS.md](DATABASE_AND_MIGRATIONS.md).
2. Bootstrap the initial `ADMIN` operator using `app.auth.create_user()` (prompts securely via `getpass` so passwords never enter command history):
   ```powershell
   cd ecommerce-demo
   ..\venv\Scripts\python.exe -c "import getpass; from app.auth import create_user, init_auth_store; init_auth_store(); pw = getpass.getpass('Admin password: '); u = create_user('ops_admin', 'Operations Admin', pw, 'ADMIN'); print({'user_id': u['user_id'], 'username': u['username'], 'role': u['role']})"
   ```
3. Manage additional operators and `INGESTOR` API keys (`POST /aiops/logs/ingest` accepts `X-API-Key` only) via the **Admin Console** (`admin` tab in the dashboard) or the `ADMIN`-only API routes in [admin_routes.py](../ecommerce-demo/app/admin_routes.py#L220-L502):
   - **Dashboard / Admin API (`ADMIN` JWT required):**
     - `POST /aiops/admin/api-keys` (calls `create_api_key()` in `admin_routes.py`) — returns the plaintext `api_key` once on creation (only the `sha256:` hash is persisted).
     - `GET /aiops/admin/api-keys` — lists safe key metadata (never raw keys or hashes).
     - `POST /aiops/admin/api-keys/{key_id}/revoke` (calls `revoke_api_key_record()`) — revokes a key and records an append-only `aiops_admin_audit_events` entry.
     - `GET /aiops/admin/users`, `POST /aiops/admin/users`, `PATCH /aiops/admin/users/{user_id}`, `PATCH .../role`, `PATCH .../status`, `POST .../password-reset`, and `GET /aiops/admin/audit-events` — manage operators and inspect administrative audit logs.
   - *(Optional CLI fallback for automated bootstrapping before the first `ADMIN` login)*:
     ```powershell
     cd ecommerce-demo
     ..\venv\Scripts\python.exe -c "from app.auth import generate_api_key, init_auth_store; init_auth_store(); k = generate_api_key('prod-log-shipper'); print('key_id:', k['key_id'], 'key_prefix:', k['key_prefix'], 'api_key:', k['api_key'])"
     ```

---

## 5. Production Startup & Graceful Shutdown

### Startup (Single-Worker Uvicorn, No `--reload`)
From `ecommerce-demo/` (bind `127.0.0.1` behind a TLS reverse proxy, or your restricted internal interface):
```powershell
cd ecommerce-demo
..\venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```
During startup, `lifespan()` ([main.py](../ecommerce-demo/app/main.py#L128-L178)):
1. Validates `APP_ENV`, `AIOPS_AUTH_ENABLED`, `AIOPS_AUTH_SECRET`, `AIOPS_AUTH_TOKEN_TTL_MINUTES`, and `AIOPS_CORS_ORIGINS` (failing closed immediately if invalid).
2. Initializes `incident_store`, `log_ingestion`, `auth`, and `log_anomaly_pipeline` stores (`init_*_store()`).
3. Starts the single background `LogPipelineWorker` daemon thread (if `AIOPS_AUTO_ANALYZE_LOGS=true`).

### Graceful Shutdown
Send `SIGINT` (Ctrl+C) or `SIGTERM` to the Uvicorn process. FastAPI's `lifespan` cleanup:
1. Calls `stop_pipeline_worker()` and checks `get_pipeline_worker_status()["thread_alive"]`.
2. Calls `default_engine.dispose()` only after the worker thread stops cleanly (skipping disposal with a warning log if the worker remained alive past timeout).

---

## 6. Health-Check Verification & Post-Deploy Smoke Checks

1. **Liveness (`GET /health`)** — Public:
   - Expected: `200 OK`, body `{"status": "healthy"}`.
2. **Database readiness (`GET /health/database`)** — Public:
   - Expected when connected: `200 OK`, body `{"database": "postgresql", "status": "connected"}`.
   - Expected when PostgreSQL is unreachable: `503 Service Unavailable`, body `{"database": "postgresql", "status": "unavailable"}`.
3. **Debug endpoint disabled (`GET /debug/test-latency`)**:
   - Expected: `401 Unauthorized` (unauthenticated) and `404 Not Found` (authenticated as `ADMIN` when `APP_ENV=production` or `staging`).
4. **Authentication & AIOps enforcement (`GET /aiops/status`, `GET /aiops/pipeline/status`, `GET /aiops/incidents`)**:
   - Unauthenticated expected: `401 Unauthorized`.
   - Authenticated (`POST /aiops/auth/login` -> Bearer token):
     - `GET /aiops/auth/me` -> `200 OK` with expected `role`.
     - `GET /aiops/status` -> `200 OK` with `"artifacts_loaded": true`.
     - `GET /aiops/pipeline/status` -> `200 OK` with pipeline worker/checkpoint diagnostics.
     - `GET /aiops/incidents` -> `200 OK` with `"storage_mode": "postgresql"` (confirming no `memory_fallback`).
     - `GET /aiops/incidents/analytics`, `GET /aiops/incidents/patterns` -> `200 OK` with `"storage_mode": "postgresql"`.
   - `POST /aiops/auth/logout` -> `200 OK`, and reusing the prior Bearer token on `/aiops/auth/me` returns `401`.
5. **Log ingestion (`POST /aiops/logs/ingest`)** (if using `INGESTOR` key):
   - Bearer JWT expected: `401`.
   - Valid `X-API-Key` expected: `200 OK` with `"storage_backend": "postgresql"`.

---

## 7. Deployment Preflight Checklist

- [ ] Isolated backend test suites (`test_incident_store.py`, `test_stage_3_3_*`, `test_log_monitoring_stage3.py`, `test_database_lifecycle.py`, `test_auth_*`, `test_admin_routes.py`, `test_log_*`) and frontend `npm run lint` / `npm run build` executed cleanly.
- [ ] `python -m pip check` passes with no broken dependencies.
- [ ] PostgreSQL pre-upgrade backup completed and verified (`pg_restore --list`); migrations `001`–`003` applied and verified ([DATABASE_AND_MIGRATIONS.md](DATABASE_AND_MIGRATIONS.md)).
- [ ] `ecommerce-demo/.env` configured: `APP_ENV=production`, `AIOPS_AUTH_ENABLED=true`, valid `AIOPS_AUTH_SECRET`, explicit HTTPS `AIOPS_CORS_ORIGINS` (if cross-origin).
- [ ] `dashboard/dist` built cleanly (`npm ci && npm run build`) with `VITE_API_BASE_URL` configured if cross-origin.
- [ ] TLS reverse proxy and external log rotation (`ecommerce-demo/logs/ecommerce.log`) configured.
- [ ] Initial `ADMIN` user (and `INGESTOR` key if needed) provisioned.
- [ ] Uvicorn launched with `--workers 1` and without `--reload`.
- [ ] All post-deploy smoke checks passed.

---

## 8. Rollback Procedure

1. **Stop traffic / stop Uvicorn cleanly** (`SIGTERM` / `SIGINT`).
2. **Application & Frontend rollback:**
   - Check out or redeploy the previous known-good release commit and rebuild/redeploy `dashboard/dist` (`npm ci && npm run build`).
   - Re-verify `pip install -r requirements.txt` and `pip check` if Python dependencies changed.
3. **Database considerations (additive schema — no routine DB rollback):**
   - Migrations `001`–`003` are strictly additive (for example, migration `001` adds `aiops_users`, `aiops_api_keys`, and nullable `actor_id`/`actor_role` on `aiops_incident_events`; `002` adds `aiops_admin_audit_events`; `003` adds monitoring indexes), and there is no automatic down-migration. Standard application rollback keeps these additive schema changes in place rather than restoring a backup.
   - Restoring a database backup is **not** a routine or automatic rollback step—it discards incidents, logs, and audit events written since the snapshot was taken. Reserve `pg_restore` (first into an isolated recovery database, then approved maintenance-window switchover per [DATABASE_AND_MIGRATIONS.md](DATABASE_AND_MIGRATIONS.md)) strictly for verified data corruption or unrecoverable failure.
4. **Emergency token/credential revocation:**
   - Individual user: call `bump_token_version(user_id)` or `set_user_active(user_id, False)` in `app.auth`, or deactivate / reset password in the Admin Console.
   - API key: revoke via `POST /aiops/admin/api-keys/{key_id}/revoke` (or `revoke_api_key(key_id)` in `app.auth`).
   - All active JWTs globally: rotate `AIOPS_AUTH_SECRET` to a new >= 32-char random value and restart the backend.

---

## 9. Security Checklist

- [ ] `APP_ENV=production` (or `staging`) and `AIOPS_AUTH_ENABLED=true`.
- [ ] `AIOPS_AUTH_SECRET` is unique, cryptographically random, >= 32 non-whitespace characters, with no leading/trailing whitespace.
- [ ] `.env` files are excluded from Git, readable only by the service account, and never copied to `dashboard/dist/`.
- [ ] `AIOPS_CORS_ORIGINS` contains only explicit `https://` dashboard origins (never `*`).
- [ ] Client-to-proxy HTTPS/TLS termination is enforced by the reverse proxy, and proxy-to-backend HTTP is restricted to `127.0.0.1:8000` (or an encrypted private link if on separate hosts).
- [ ] `/debug/test-latency` returns `404` when authenticated as `ADMIN`.
- [ ] `INGESTOR` API keys use `expires_at` where appropriate and are never shared across unrelated shippers; inactive operators are deactivated via Admin Console / `set_user_active(user_id, False)`.
- [ ] `GET /users/` (`ADMIN`-only) and `GET /orders/{order_id}` (`ADMIN`/`ANALYST`) verified to return `401` unauthenticated and `403` for `VIEWER`.
- [ ] `VIEWER` verified read-only across `PATCH /aiops/incidents/*/status`, `PATCH /aiops/incidents/*/triage`, `GET /aiops/incidents/*/logs` (`refresh=true` returns `403`; `refresh=false` runs zero-write), and `/aiops/admin/*`.
