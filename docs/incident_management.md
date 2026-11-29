# Persistent Incident Management (Phase 2)

## Overview

Phase 2 replaces the in-memory-only incident buffer in `ecommerce-demo/app/incident_store.py` with PostgreSQL persistence (`ecommerce_db`) while preserving full backward compatibility with the React dashboard (`dashboard/`) and keeping a thread-safe in-memory fallback when PostgreSQL is unreachable.

---

## Database Tables

Defined in `ecommerce-demo/app/incident_models.py` using a dedicated `AiopsBase` (`DeclarativeBase`) so schema initialization (`create_all(..., checkfirst=True)`) **never touches or alters existing e-commerce tables** (`products`, `users`, `orders`, `order_items`, `payments`).

### 1. `aiops_incidents`

| Column | Type | Nullable | Description |
|---|---|---|---|
| `id` | `INTEGER` (PK) | No | Auto-incrementing primary key |
| `incident_id` | `VARCHAR(64)` (Unique, Indexed) | No | Public unique ID (`INC-<12HEX>`) |
| `timestamp_utc` | `TIMESTAMPTZ` (Indexed) | No | UTC creation timestamp |
| `updated_at` | `TIMESTAMPTZ` | No | UTC last-updated timestamp |
| `severity` | `VARCHAR(16)` (Indexed) | No | `Low`, `Medium`, `High`, or `Critical` |
| `path` | `VARCHAR(255)` | No | Affected HTTP endpoint path |
| `status_code` | `INTEGER` | No | HTTP status code (`0` for connection errors) |
| `response_time_ms` | `FLOAT` | No | Measured response latency in ms |
| `reconstruction_error` | `FLOAT` | No | LSTM Autoencoder MSE |
| `threshold` | `FLOAT` | No | Anomaly threshold used at detection time |
| `top_contributing_features` | `JSON` | No | Top 3 features ranked by per-feature MSE |
| `status` | `VARCHAR(20)` (Indexed) | No | `Open`, `Acknowledged`, or `Resolved` |
| `rca_summary` | `TEXT` | Yes | Reserved for Phase 4 RCA summary |
| `response_action` | `TEXT` | Yes | Reserved for Phase 5 automated response |

### 2. `aiops_incident_events`

| Column | Type | Nullable | Description |
|---|---|---|---|
| `id` | `INTEGER` (PK) | No | Auto-incrementing primary key |
| `event_id` | `VARCHAR(64)` (Unique, Indexed) | No | Unique event ID (`EVT-<12HEX>`) |
| `incident_id` | `VARCHAR(64)` (FK, Indexed) | No | References `aiops_incidents.incident_id` (`ON DELETE RESTRICT`) |
| `event_type` | `VARCHAR(50)` | No | `incident_created` or `status_changed` |
| `previous_status` | `VARCHAR(20)` | Yes | Prior lifecycle status (`null` on creation) |
| `new_status` | `VARCHAR(20)` | No | Resulting lifecycle status |
| `event_timestamp` | `TIMESTAMPTZ` (Indexed) | No | UTC timestamp of the event |
| `description` | `TEXT` | Yes | Optional operator/system note |

---

## Incident Lifecycle

Supported forward-only transitions:

```
Open ──▶ Acknowledged ──▶ Resolved
  │                          ▲
  └──────────────────────────┘
```

- Invalid status names return `400 Bad Request`.
- Disallowed transitions (e.g., `Resolved -> Open`) return `409 Conflict`.
- Every creation and status change is recorded atomically in `aiops_incident_events`.

---

## API Endpoints

### 1. `GET /aiops/incidents`
Query parameters: `limit` (`1..100`, default `100`), `offset` (`>=0`), `status`, `severity`.

Preserves all keys expected by `dashboard/`:
```json
{
  "service": "ecommerce-aiops",
  "incident_count": 1,
  "total_count": 1,
  "limit": 100,
  "offset": 0,
  "max_capacity": 100,
  "storage_mode": "postgresql",
  "explanation_disclaimer": "Feature contributions represent reconstruction-error contributions from the LSTM Autoencoder, not proven causal root causes.",
  "incidents": [
    {
      "incident_id": "INC-A1B2C3D4E5F6",
      "timestamp_utc": "2026-11-29T06:15:00+00:00",
      "updated_at": "2026-11-29T06:15:00+00:00",
      "severity": "High",
      "status": "Open",
      "path": "/debug/test-latency",
      "status_code": 200,
      "response_time_ms": 1520.5,
      "reconstruction_error": 0.145,
      "threshold": 0.025899,
      "top_contributing_features": [],
      "rca_summary": null,
      "response_action": null,
      "explanation": "Top contributing features ordered by per-feature reconstruction error...",
      "persisted": true,
      "storage_backend": "postgresql"
    }
  ]
}
```

### 2. `GET /aiops/incidents/{incident_id}`
Returns the incident record along with its chronological `events` audit history.

### 3. `PATCH /aiops/incidents/{incident_id}/status`
Request body:
```json
{
  "status": "Acknowledged",
  "description": "Investigating elevated latency on /debug/test-latency"
}
```
Response (`200 OK`):
```json
{
  "service": "ecommerce-aiops",
  "message": "Incident INC-A1B2C3D4E5F6 updated to Acknowledged",
  "incident": {
    "incident_id": "INC-A1B2C3D4E5F6",
    "status": "Acknowledged",
    "updated_at": "2026-11-29T06:18:10+00:00",
    "events": [
      {
        "event_id": "EVT-111122223333",
        "event_type": "incident_created",
        "previous_status": null,
        "new_status": "Open",
        "event_timestamp": "2026-11-29T06:15:00+00:00"
      },
      {
        "event_id": "EVT-444455556666",
        "event_type": "status_changed",
        "previous_status": "Open",
        "new_status": "Acknowledged",
        "event_timestamp": "2026-11-29T06:18:10+00:00",
        "description": "Investigating elevated latency on /debug/test-latency"
      }
    ]
  }
}
```

---

## Persistence, Fallback & Error Handling

- **Normal Mode:** Incidents are committed to PostgreSQL via `asyncio.to_thread(record_incident, ...)` so DB I/O never blocks FastAPI's event loop.
- **Degraded Mode:** If PostgreSQL is unavailable during `record_incident` or `query_incidents`, the error is logged as structured JSON (`incident_db_write_error` / `incident_db_read_error`) and the store falls back to a thread-safe bounded `deque(maxlen=100)` with `"persisted": false` and `"storage_backend": "memory_fallback"`. Ordinary e-commerce HTTP requests never fail due to incident-store errors.
- **Explicit Lookup/Update Errors:** `GET /aiops/incidents/{id}` and `PATCH /aiops/incidents/{id}/status` return `400` (invalid ID/status), `404` (not found), `409` (invalid transition), or `503` (database unavailable).

---

## Testing Instructions

Run the isolated Phase 2 test suite (uses in-memory SQLite; does not touch `ecommerce_db`):

```powershell
python ecommerce-demo/scripts/test_incident_store.py
```
