# Explainable AIOps — React Monitoring Dashboard

React 18 + Vite + Recharts dashboard for the Explainable-AIOps project.

## Quick Start (Local Development Only)

> **Warning:** `--reload` is strictly for **local development only**. For production/staging, run Uvicorn with `--workers 1` and **no `--reload`**, and build the static dashboard bundle (`npm run build`). See [../docs/PRODUCTION_DEPLOYMENT.md](../docs/PRODUCTION_DEPLOYMENT.md).

```powershell
# 1. Start FastAPI backend (local development only)
cd C:\Users\penug\Desktop\Explainable-AIOps\ecommerce-demo
..\venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# 2. Install dashboard dependencies (first time only)
cd C:\Users\penug\Desktop\Explainable-AIOps\dashboard
npm install

# 3. Start dashboard development server (Vite proxies /health and /aiops)
npm run dev
# → Open http://localhost:5173
```

## Build & Verification

For cross-origin production deployments, set `VITE_API_BASE_URL` before building (see [dashboard/.env.example](.env.example)); omit it only when a reverse proxy serves the dashboard and `/health` + `/aiops` on the same origin. Full deployment preflight and TLS/CORS instructions are in [../docs/PRODUCTION_DEPLOYMENT.md](../docs/PRODUCTION_DEPLOYMENT.md).

```powershell
cd C:\Users\penug\Desktop\Explainable-AIOps\dashboard
npm ci
npm run lint
npm run build
npm run preview
```

> **Important:** `npm run preview` is intended only for local verification of the generated production bundle. Do not use Vite Preview as the production web server. Deploy the generated `dist/` directory using a production web server or reverse proxy.

## Pages

Navigation uses React `activePage` state (`Sidebar` + URL deep-linking support for Explainability):

| Page | Tab ID | Description |
|---|---|---|
| Overview | `overview` | System health cards, latest anomaly decision, pipeline status highlights, and recent incidents |
| Anomaly Monitor | `anomaly` | Real-time reconstruction error gauge and LSTM detector state |
| Incident History | `incidents` | Server-filtered, server-paginated incident history table (`status`, `severity`, `start_time`, `end_time`, `q`), **Incident Analytics** (KPIs, trends, endpoints, resolution time, aging), **Historical Incident Patterns** (`window_days`, `limit`, `min_occurrences`, analytics filters), plus explainability and Log Explorer trace pivots |
| Explainability | `explainability` | Per-feature reconstruction error breakdown, direct incident-ID resolution, URL deep linking (`?page=explainability&incident_id=...`), **Incident Triage Workbench** (`rca_summary`, `response_action` for `ANALYST`/`ADMIN`), lifecycle status controls (`ANALYST`/`ADMIN`), correlated logs, and **Incident Investigation & Correlation** panel (related incidents, cross-service activity, UTC timeline, non-causal advisory guidance) |
| Log Explorer | `logs` | Aggregated log summary KPIs, multi-facet filtering, time presets, configurable auto-refresh, sorting, pagination, and cross-page trace pivoting (`aiops_logs`) |
| System Health | `health` | Full component readiness, database status, configuration checks, and `LogPipelineWorker` status (`GET /aiops/pipeline/status`) |
| Admin Console | `admin` | `ADMIN`-only user management (create, edit profile, role, active status, password reset), `INGESTOR` API-key provisioning/revocation, and append-only admin audit log inspection (`VIEWER`/`ANALYST` have no access) |

### RBAC & Deferred UI Scope

- **Read-Only `VIEWER` Enforcement:** `VIEWER` operators cannot see or invoke incident status/triage mutations, correlated log `refresh=true`, or the Admin Console. On `GET /aiops/incidents/{incident_id}/logs`, the backend also disables lazy correlation link persistence (`allow_lazy_persist=False`) for `VIEWER` so `GET` reads perform zero database writes.
- **Priority Sorting Scope (Finding L4 Deferred):** While the backend `GET /aiops/incidents` endpoint supports `sort_by=priority` and `include_priority=true`, [client.js](src/api/client.js) (`INCIDENT_QUERY_KEYS`) and `IncidentsPage` currently expose chronological filtering/pagination only (`limit`, `offset`, `status`, `severity`, `start_time`, `end_time`, `q`). UI priority sorting is not yet exposed.

## API Endpoints Used

All active requests are defined in [dashboard/src/api/client.js](src/api/client.js):

### Health, Pipeline & Auth
- `GET /health` — FastAPI liveness check
- `GET /health/database` — PostgreSQL connectivity (`200` connected / `503` unavailable)
- `POST /aiops/auth/login` — Operator login (returns HS256 Bearer JWT)
- `GET /aiops/auth/me` — Current authenticated operator profile (`VIEWER`/`ANALYST`/`ADMIN`)
- `POST /aiops/auth/logout` — Revoke active operator JWTs by incrementing `token_version`
- `POST /aiops/auth/password` — Authenticated operator self-service password change (invalidates prior JWTs)
- `GET /aiops/status` — LSTM detector state and latest result (`VIEWER`/`ANALYST`/`ADMIN`)
- `GET /aiops/pipeline/status` — Read-only `LogPipelineWorker` health, checkpoint activation, and queue counts (`VIEWER`/`ANALYST`/`ADMIN`)

### Incidents, Analytics, Patterns & Investigation
- `GET /aiops/incidents` — Server-filtered, paginated anomaly incident history (`VIEWER`/`ANALYST`/`ADMIN`; UI sends `limit`, `offset`, `status`, `severity`, `start_time`, `end_time`, `q`)
- `GET /aiops/incidents/summary` — Aggregated incident counts by status, severity, and triage completion (`VIEWER`/`ANALYST`/`ADMIN`; `status`, `severity`, `start_time`, `end_time`, `q`)
- `GET /aiops/incidents/analytics` — Overview KPIs, UTC trends (`granularity`: `auto`/`hour`/`day`), top affected endpoints (`path`, `endpoint_limit` `1..50`), resolution metrics, and aging (`VIEWER`/`ANALYST`/`ADMIN`)
- `GET /aiops/incidents/patterns` — Historical recurring incident signatures, feature drivers, baseline comparison, and service attribution (`VIEWER`/`ANALYST`/`ADMIN`; `window_days` `1..90`, `limit` `1..50`, `min_occurrences` `1..20`, plus shared incident filters)
- `GET /aiops/incidents/{incident_id}` — Single incident details and audit events (`VIEWER`/`ANALYST`/`ADMIN`)
- `PATCH /aiops/incidents/{incident_id}/status` — Incident lifecycle transition (`ANALYST`/`ADMIN`)
- `PATCH /aiops/incidents/{incident_id}/triage` — Persistent `rca_summary`, `response_action`, and optional `operator_note` triage updates (`ANALYST`/`ADMIN`)
- `GET /aiops/incidents/{incident_id}/logs` — Correlated incident logs (`VIEWER`/`ANALYST`/`ADMIN`; `refresh=true` requires `ANALYST`/`ADMIN`; `VIEWER` runs with `allow_lazy_persist=False`, performing zero DB writes)
- `GET /aiops/incidents/{incident_id}/investigation` — Read-only investigation workbench payload: related incidents, cross-service activity, chronological UTC timeline, and non-causal advisory guidance (`VIEWER`/`ANALYST`/`ADMIN`; `window_minutes` `1..1440`, `related_limit` `1..20`, `timeline_limit` `1..100`)

### Logs
- `GET /aiops/logs` — Structured log search, filtering, sorting, and pagination (`VIEWER`/`ANALYST`/`ADMIN`)
- `GET /aiops/logs/summary` — Bounded aggregated log monitoring statistics (`VIEWER`/`ANALYST`/`ADMIN`; `service`, `severity`, `severities`, `start_time`, `end_time`, `service_limit` `1..50` / default `20`; used by Log Explorer for KPI cards, `4xx`/`5xx` counts, Top Services chips, and autocomplete)

### Admin Console (`ADMIN` Only)
- `GET /aiops/admin/users` & `GET /aiops/admin/users/{user_id}` — List/inspect operator accounts without password hashes
- `POST /aiops/admin/users` & `PATCH /aiops/admin/users/{user_id}` — Create operators and update `display_name`
- `PATCH /aiops/admin/users/{user_id}/role` & `PATCH /aiops/admin/users/{user_id}/status` — Update operator role or activate/deactivate account
- `POST /aiops/admin/users/{user_id}/password-reset` — Admin-initiated password reset (invalidates existing JWTs)
- `GET /aiops/admin/api-keys`, `POST /aiops/admin/api-keys`, & `POST /aiops/admin/api-keys/{key_id}/revoke` — Manage `INGESTOR` API keys (created via `create_api_key()`; plaintext returned once on creation)
- `GET /aiops/admin/audit-events` — Read-only append-only administrative audit trail (`limit`, `offset`, `action`, `target_type`, `target_id`, `actor_id`)
