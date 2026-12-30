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
| Incident History | `incidents` | Server-filtered, server-paginated incident history table (`status`, `severity`, `start_time`, `end_time`, `q`), **Sort by** order (`timestamp_utc` newest-first default vs `priority` advisory score), `PriorityBadge` (`P1`–`P4`, `score/100`, unmeasured indicator, accessible tooltip), **Incident Analytics**, **Historical Incident Patterns**, plus explainability and Log Explorer trace pivots |
| Explainability | `explainability` | Per-feature reconstruction error breakdown, direct incident-ID resolution, URL deep linking (`?page=explainability&incident_id=...`), **Incident Triage Workbench** (`rca_summary`, `response_action` for `ANALYST`/`ADMIN`), lifecycle status controls (`ANALYST`/`ADMIN`), correlated logs, and **Incident Investigation & Correlation** panel (related incidents, cross-service activity, UTC timeline, non-causal advisory guidance) |
| Log Explorer | `logs` | Aggregated log summary KPIs, multi-facet filtering, time presets, configurable auto-refresh, sorting, pagination, and cross-page trace pivoting (`aiops_logs`) |
| System Health | `health` | Full component readiness, database status, configuration checks, and `LogPipelineWorker` status (`GET /aiops/pipeline/status`) |
| Admin Console | `admin` | `ADMIN`-only user management (create, edit profile, role, active status, password reset), `INGESTOR` API-key provisioning/revocation, and append-only admin audit log inspection (`VIEWER`/`ANALYST` have no access) |

### RBAC & Incident Priority Sorting (Stage 3.3.7 L4)

- **Read-Only `VIEWER` Enforcement:** `VIEWER` operators cannot see or invoke incident status/triage mutations, correlated log `refresh=true`, or the Admin Console. On `GET /aiops/incidents/{incident_id}/logs`, the backend also disables lazy correlation link persistence (`allow_lazy_persist=False`) for `VIEWER` so `GET` reads perform zero database writes. All read-only operator roles (`VIEWER`, `ANALYST`, `ADMIN`) can use Incident History priority sorting.
- **Chronological vs. Priority Sorting (`IncidentsPage.jsx` & `client.js`):** The Incident Log **Sort by** selector switches between **Newest first (UTC)** (`timestamp_utc`, default, preserving existing chronological requests without `sort_by`/`include_priority`) and **Priority score (advisory)** (`priority`, sending `sort_by=priority&include_priority=true` and validated in `client.js`). Changing sort order resets `offset` to `0` and re-fetches only the incidents table without re-fetching analytics.
- **Advisory Priority Tiers, Evidence & Accessible Tooltip (`PriorityBadge`):**
  - Displays `P1`–`P4` tier badges and `score/100` on a `0–100` scale (`P1 >= 80`, `P2 >= 55`, `P3 >= 30`, `P4 < 30`; resolved incidents are dampened to `min(18, round(raw_score * 0.20))`), plus an inline `({N} unmeasured)` indicator when `evidence_missing` is non-empty.
  - Both the **Advisory Priority** banner and tooltip warn that priority scores rank investigation attention only and are deterministic investigation leads—**not** proven causal root causes (`advisory_only: true`).
  - The portaled `role="tooltip"` (`aria-describedby`-linked) opens on mouse hover (with `pointer-events: auto` and a `120ms` close grace delay across the `8px` trigger-to-tooltip gap) or keyboard `Tab` focus, shows `Priority Reasons`, `Missing evidence` (or `None (all priority factors measured)`), and the non-causal warning, pins on click without triggering incident-row navigation (`stopPropagation()`), dismisses on `Escape` while keeping focus on the trigger button, and unpins on pointer clicks outside both the trigger and tooltip.
- **Coverage Modes (`bounded_candidates` vs. `page_only`) & Pagination:**
  - `bounded_candidates` (active when `sort_by=priority`): In SQL mode, scores and ranks up to `500` newest matching incidents (`MAX_PRIORITY_CANDIDATES = 500`, `is_complete = total_matching_count <= 500`). In `memory_fallback` mode, ranks only the retained in-memory buffer (up to `100` incidents, `is_complete = false`) without persisted cross-service log links.
  - `page_only` (active when `sort_by=timestamp_utc` with `include_priority=true`): Scores only the currently displayed page of incidents rather than ranking across candidates.
  - When `priority_coverage.scope === 'bounded_candidates'`, pagination computes `totalPages` from `priority_coverage.evaluated_count` (displaying `Showing X–Y of N ranked`, `(M total matching)` when truncated, and `Ranked: N` in the footer) and honors server `has_more` and `max_offset`.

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
- `GET /aiops/incidents` — Server-filtered, paginated anomaly incident history with optional advisory priority scoring/sorting (`VIEWER`/`ANALYST`/`ADMIN`; UI sends `limit`, `offset`, `status`, `severity`, `start_time`, `end_time`, `q`, plus `sort_by=priority` and `include_priority=true` when priority sorting is selected)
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
