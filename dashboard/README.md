# Explainable AIOps — React Monitoring Dashboard

React + Vite dashboard for the Explainable AIOps project.

## Quick Start

```powershell
# 1. Start FastAPI backend (from project root)
cd C:\Users\penug\Desktop\Explainable-AIOps\ecommerce-demo
..\venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# 2. Install dashboard dependencies (first time only)
cd C:\Users\penug\Desktop\Explainable-AIOps\dashboard
npm install

# 3. Start dashboard development server
npm run dev
# → Open http://localhost:5173
```

## Build for Production

```powershell
cd C:\Users\penug\Desktop\Explainable-AIOps\dashboard
npm run build
npm run preview
```

## Pages

| Page | Route | Description |
|---|---|---|
| Overview | Default | System health cards, latest anomaly decision, recent incidents |
| Anomaly Monitor | anomaly | Real-time reconstruction error gauge, detector state |
| Incident History | incidents | Filterable table of all recorded anomaly incidents |
| Explainability | explainability | Per-feature reconstruction error charts and disclaimers |
| System Health | health | Full component and configuration status |

## API Endpoints Used

- `GET /health` — FastAPI availability
- `GET /health/database` — PostgreSQL connectivity
- `GET /aiops/status` — LSTM detector state and latest result
- `GET /aiops/incidents` — Bounded anomaly incident history
