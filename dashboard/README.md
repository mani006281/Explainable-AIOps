# Explainable AIOps — React Monitoring Dashboard

React + Vite dashboard for the Explainable AIOps project.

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

## Build for Production

For cross-origin production deployments, set `VITE_API_BASE_URL` before building (see [dashboard/.env.example](.env.example)); omit it only when a reverse proxy serves the dashboard and `/health` + `/aiops` on the same origin. Full deployment preflight and TLS/CORS instructions are in [../docs/PRODUCTION_DEPLOYMENT.md](../docs/PRODUCTION_DEPLOYMENT.md).

```powershell
cd C:\Users\penug\Desktop\Explainable-AIOps\dashboard
npm ci
npm run build
npm run preview
```

> **Important:** `npm run preview` is intended only for local verification of the generated production bundle. Do not use Vite Preview as the production web server. Deploy the generated `dist/` directory using a production web server or reverse proxy.

## Pages

| Page | Tab ID | Description |
|---|---|---|
| Overview | `overview` | System health cards, latest anomaly decision, recent incidents |
| Anomaly Monitor | `anomaly` | Real-time reconstruction error gauge, detector state |
| Incident History | `incidents` | Filterable table of all recorded anomaly incidents |
| Explainability | `explainability` | Per-feature reconstruction error charts, incident lifecycle controls (`ANALYST`/`ADMIN`), and correlated logs |
| Log Explorer | `logs` | Search, filter, sort, and paginate persisted structured logs (`aiops_logs`) |
| System Health | `health` | Full component and configuration status |

## API Endpoints Used

- `GET /health` — FastAPI liveness check
- `GET /health/database` — PostgreSQL connectivity (`200` connected / `503` unavailable)
- `POST /aiops/auth/login` — Operator login (returns HS256 Bearer JWT)
- `GET /aiops/auth/me` — Current authenticated operator profile (`VIEWER`/`ANALYST`/`ADMIN`)
- `POST /aiops/auth/logout` — Revoke active operator JWTs by incrementing `token_version`
- `GET /aiops/status` — LSTM detector state and latest result (`VIEWER`/`ANALYST`/`ADMIN`)
- `GET /aiops/incidents` — Bounded anomaly incident history (`VIEWER`/`ANALYST`/`ADMIN`)
- `GET /aiops/incidents/{incident_id}` — Single incident details and audit events (`VIEWER`/`ANALYST`/`ADMIN`)
- `PATCH /aiops/incidents/{incident_id}/status` — Incident lifecycle transition (`ANALYST`/`ADMIN`)
- `GET /aiops/incidents/{incident_id}/logs` — Correlated incident logs (`VIEWER`/`ANALYST`/`ADMIN`; `refresh=true` requires `ANALYST`/`ADMIN`)
- `GET /aiops/logs` — Structured log search and pagination (`VIEWER`/`ANALYST`/`ADMIN`)
