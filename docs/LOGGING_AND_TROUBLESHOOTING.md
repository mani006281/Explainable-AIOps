# Logging & Troubleshooting Guide

This guide documents runtime logging, request tracing, read-only/timestamp hardening behavior, degraded fallback modes, and error diagnostics for **Explainable-AIOps**.

---

## 1. Structured Application Logging

Configured in [ecommerce-demo/app/logging/logger.py](../ecommerce-demo/app/logging/logger.py):
- **Destinations & Level:** Logs at `INFO` level and above (`logger.propagate = False`) to **both** console (`logging.StreamHandler()`, which defaults to `stderr`) and `ecommerce-demo/logs/ecommerce.log` (`logging.FileHandler`, `encoding="utf-8"`).
- **Format (`JsonFormatter`):** Each log line is a JSON object:
  - Always present: `timestamp` (UTC ISO-8601), `level`, `service` (`"ecommerce-demo"`), `event` (defaults to `"application_event"`), `request_id`, `method`, `path`, `status_code`, `response_time_ms`, `message`, and `context` (HTTP metadata fields default to `None` outside `http_request` logs).
  - Conditional: `exception` is included only when `record.exc_info` is present.
- **Request ID correlation:** Incoming `X-Request-ID` headers matching `^[A-Za-z0-9._-]{4,64}$` (after `.strip()`) are accepted as-is; missing or non-matching headers are **replaced** (not character-sanitized) with `req-<16hex>` and returned in the `X-Request-ID` response header, including on `422` and `500` responses (`_resolve_request_id()` in [main.py](../ecommerce-demo/app/main.py#L254-L267)).
- **Sensitive-data protection (scope and limits):**
  - `log_ingestion.py` applies pattern and key-name redaction (`sanitize_log_text()`, `sanitize_value()`, `sanitize_context()`) **before** persisting ingested logs to `aiops_logs` or `memory_fallback`: DB URI credentials, JWTs, `Bearer`/`Basic` auth values, `cookie`/`set-cookie` headers, key=value secret fields, emails, card-like digit sequences, phone-like numbers, and matching dict keys (e.g., `password`, `secret`, `api_key`, `token`, `authorization`, `cookie`, `session_id`, `ssn`, `credit_card`, `cvv`, `email`, `phone`). This is pattern/key-based rather than exhaustive for arbitrary unstructured PII (such as names or street addresses).
  - `main.py` sanitizes Pydantic `422` validation errors (`_sanitize_validation_errors()`).
  - `auth.py` and `/health/database` avoid logging passwords, password hashes, JWTs, raw API keys, signing secrets, DSNs, or raw exception messages (`error_type` only). Note that unhandled exceptions caught by `global_exception_handler` in `main.py` and store initialization/fallback DB errors in `incident_store.py` / `log_ingestion.py` still log `str(exc)` (plus traceback on unhandled `500` errors).

> **Operational Requirement:** `logging.FileHandler` in [logger.py](../ecommerce-demo/app/logging/logger.py#L88-L95) does **not** perform automatic file rotation. Configure external log rotation or container `stderr` log collection to prevent `ecommerce-demo/logs/ecommerce.log` from filling disk. Note that external `copytruncate` rotation has a known limitation: lines written during the brief copy-then-truncate window can be lost (and on Windows an open `FileHandler` handle may block file rename-based rotation).

---

## 2. Common Issues & Troubleshooting

### Startup Aborts Immediately
- **`RuntimeError: E-commerce database credentials are not configured`**
  - `ECOMMERCE_DB_USER` or `ECOMMERCE_DB_PASSWORD` is missing/empty in `ecommerce-demo/.env` or process environment ([database.py](../ecommerce-demo/app/database.py#L104-L112)).
- **`RuntimeError: Invalid integer environment variable ECOMMERCE_DB_*` / `must be between ...`**
  - One of the five `ECOMMERCE_DB_POOL_*` / `CONNECT_TIMEOUT` variables is non-integer or outside its allowed range ([database.py](../ecommerce-demo/app/database.py#L14-L65)).
- **`AuthConfigurationError: Invalid APP_ENV value...`**
  - `APP_ENV` is misspelled or outside `""`, `development`, `test`, `testing`, `staging`, `production`, `prod` ([auth.py](../ecommerce-demo/app/auth.py#L376-L390)).
- **`AuthConfigurationError: Authentication must be enabled when APP_ENV is 'staging', 'production', or 'prod'`**
  - `AIOPS_AUTH_ENABLED` is unset or `false`. Set `AIOPS_AUTH_ENABLED=true` and provide a valid `AIOPS_AUTH_SECRET`.
- **`AuthConfigurationError` on `AIOPS_AUTH_SECRET` or `AIOPS_CORS_ORIGINS`**
  - `AIOPS_AUTH_SECRET` must be >= 32 non-whitespace chars with no leading/trailing whitespace. `AIOPS_CORS_ORIGINS` rejects `*` and non-`http://`/`https://` values.

### `/health/database` Returns HTTP `503`
- Response body: `{"database": "postgresql", "status": "unavailable"}` when `test_database_connection()` raises `SQLAlchemyError` (such as `OperationalError` or `TimeoutError`; non-`SQLAlchemyError` exceptions return HTTP `500` via `global_exception_handler`).
- Check logs for `"event": "database_health_check_failed"` and `context.error_type`.
- Verify PostgreSQL service health, credentials, `ECOMMERCE_DB_HOST`/`PORT`/`NAME`, network firewall rules, and `ECOMMERCE_DB_CONNECT_TIMEOUT`.

### M1 Read-Only `GET` Initialization Safety, `memory_fallback`, and `503` Responses
- **Read-only `GET` initialization guard for incident, log, and pipeline queries (Stage 3.3.7A M1):** Incident, log, and pipeline `GET` query handlers (`query_incidents_page()`, `get_incident_summary()`, `get_incident_analytics()`, `get_incident_patterns()`, `get_incident_by_id()`, `get_incident_investigation()`, `query_logs()`, `get_log_summary()`, `get_incident_logs()`, and `get_pipeline_status_snapshot()`) inspect `_tables_initialized` instead of calling `_ensure_tables_ready()`, so these data-query paths do not invoke `metadata.create_all()` DDL on `GET` requests (for example, after DB initialization failure or engine swaps).

  Store initialization (`init_incident_store()`, `init_log_store()`, `init_pipeline_store()`) occurs at startup/write paths.

  Exception: `auth.py` `_open_session()` can still call `init_auth_store()` when `auth._tables_initialized` is `False` during live JWT verification and `GET /aiops/auth/me` or `GET /aiops/admin/*` queries. The internal helper `get_incident_count()` also retains `_ensure_tables_ready()` and is not called by any `GET` route.
- **When `memory_fallback` activates:**
  - Symptoms: `GET /aiops/incidents`, `/summary`, `/analytics`, `/patterns`, or `POST /aiops/logs/ingest` / `GET /aiops/logs` / `/aiops/logs/summary` report `"storage_mode": "memory_fallback"` or `"storage_backend": "memory_fallback"`.
  - Cause: `_tables_initialized` is `False` on `GET` read paths, `_ensure_tables_ready()` failed on startup/writes, or a DB query raised `SQLAlchemyError`. Supported paths degrade to bounded in-memory buffers (`maxlen=100` incidents, `maxlen=500` logs).
- **Endpoints that fail closed with HTTP `503` (no silent empty fabrication):**
  - `GET /aiops/incidents/{incident_id}` (`IncidentDatabaseError` when DB/tables are unavailable or `timestamp_utc` is corrupted).
  - `PATCH /aiops/incidents/{incident_id}/status` and `PATCH /aiops/incidents/{incident_id}/triage` (`IncidentDatabaseError` when DB is unavailable; concurrency-safe `FOR UPDATE` row locking applies on PostgreSQL).
  - `GET /aiops/incidents/{incident_id}/logs` (`LogDatabaseError` when persistent log store is uninitialized or unreachable).
  - `GET /aiops/incidents/{incident_id}/investigation` (`IncidentDatabaseError` when SQL fails and target is missing from `_fallback_history`, or when the target incident has a missing/invalid/future `timestamp_utc`). Note: if the incident exists in `_fallback_history`, investigation degrades cleanly to `storage_mode="memory_fallback"` with `partial_coverage=true`.
  - Authentication & Admin endpoints (`AuthDatabaseError` in `auth.py` / `admin_routes.py`).
- **Resolution:** Restore PostgreSQL availability and verify schema setup ([DATABASE_AND_MIGRATIONS.md](DATABASE_AND_MIGRATIONS.md)).

### M2 Corrupted SQLite Timestamp Handling
- **Single-target lookups fail closed (`503`):** `get_incident_by_id()` and `get_incident_investigation()` project SQLite timestamps safely (`_select_safe_utc_timestamp()`) to avoid ORM `DateTime` hydration crashes, and explicitly raise `IncidentDatabaseError` (`503`) if the target incident's `timestamp_utc` is missing, malformed, or in the future.
- **Aggregate, list, priority, pattern, & timeline paths degrade cleanly:** `query_incidents_page()`, `get_incident_summary()`, `get_incident_analytics()` (including unbounded keyset-paginated SQLite scans in `_find_oldest_valid_unresolved_dt_sqlite()`), `get_incident_patterns()`, and investigation timeline/lifecycle queries ignore malformed or future auxiliary timestamps without failing the entire `200` response (for example, priority factor `unresolved_age` is reported missing or invalid correlated logs are skipped without consuming `timeline_limit`).

### Browser Dashboard Fails with CORS or Connection Errors
- Outside `APP_ENV=development`, `load_cors_origins()` returns `[]` if `AIOPS_CORS_ORIGINS` is unset ([auth.py](../ecommerce-demo/app/auth.py#L431-L469)).
- Resolution: Either serve the dashboard and API behind the same origin (reverse proxy routing `/health` and `/aiops`), or build the dashboard with `VITE_API_BASE_URL` and configure the exact dashboard `https://` origin in `AIOPS_CORS_ORIGINS`.

### Authentication, RBAC & `VIEWER` Zero-Write Errors (`401` / `403` / `503`)
- **`401 Unauthorized` on `/aiops/auth/login`:** Invalid username/password or `is_active = false` (`InactiveAccountError`).
- **`401 Unauthorized` on `/aiops/*` with Bearer token:** Missing/expired JWT, `token_version` mismatch after `POST /aiops/auth/logout`, self-service `POST /aiops/auth/password`, admin password reset, or user deactivation in DB.
- **`401 Unauthorized` on `POST /aiops/logs/ingest`:** Requires `X-API-Key` with role `INGESTOR`; Bearer operator JWTs are rejected on ingestion, and `X-API-Key` is rejected on operator routes.
- **`403 Forbidden`:** Authenticated role lacks permission (e.g., `VIEWER` attempting `PATCH /aiops/incidents/{id}/status`, `PATCH /aiops/incidents/{id}/triage`, or `GET /aiops/incidents/{id}/logs?refresh=true`; non-`ADMIN` attempting `/aiops/admin/*` or `GET /users/`).
- **`VIEWER` lazy-persistence restriction (Stage 3.3.6B / L1):** On `GET /aiops/incidents/{id}/logs` with `refresh=false`, `main.py` sets `allow_lazy_persist = principal is None or principal.role in ("ANALYST", "ADMIN")` ([main.py](../ecommerce-demo/app/main.py#L1056)). For `VIEWER` (and any role outside `ANALYST`/`ADMIN`), missing correlation links (`existing_link is None`) are **not** computed or persisted via `GET` — `VIEWER` reads are strictly zero-write and return `200` with existing links only.
- **`503 Service Unavailable`:** `AuthDatabaseError` (PostgreSQL unreachable) or `AuthConfigurationError`.

### Background Pipeline Worker Events
- Search logs for `"event"`:
  - `"log_pipeline_invalid_config"` - `AIOPS_AUTO_ANALYZE_LOGS` or `AIOPS_LOG_*` has an invalid value; automatic background processing stayed disabled safely.
  - `"log_pipeline_worker_error"` - Unexpected worker pass error recorded in `last_error`; the worker thread stays alive and schedules a retry after `retry_poll_seconds` (`15.0s`, or wakes earlier on `notify()`).
  - `"log_pipeline_worker_shutdown_timeout"` / `"lifespan_engine_dispose_skipped"` - Worker did not exit within `shutdown_timeout_seconds` (`5.0s`) on shutdown, so `default_engine.dispose()` was skipped safely; inspect slow DB or inference calls in logs.
