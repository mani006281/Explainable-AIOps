# Logging & Troubleshooting Guide

This guide documents runtime logging, request tracing, degraded fallback modes, and error diagnostics for **Explainable-AIOps**.

---

## 1. Structured Application Logging

Configured in [ecommerce-demo/app/logging/logger.py](../ecommerce-demo/app/logging/logger.py):
- **Destinations & Level:** Logs at `INFO` level and above (`logger.propagate = False`) to **both** console (`logging.StreamHandler()`, which defaults to `stderr`) and `ecommerce-demo/logs/ecommerce.log` (`logging.FileHandler`, `encoding="utf-8"`).
- **Format (`JsonFormatter`):** Each log line is a JSON object:
  - Always present: `timestamp` (UTC ISO-8601), `level`, `service` (`"ecommerce-demo"`), `event` (defaults to `"application_event"`), `request_id`, `method`, `path`, `status_code`, `response_time_ms`, `message`, and `context` (HTTP metadata fields default to `None` outside `http_request` logs).
  - Conditional: `exception` is included only when `record.exc_info` is present.
- **Request ID correlation:** Incoming `X-Request-ID` headers matching `^[A-Za-z0-9._-]{4,64}$` (after `.strip()`) are accepted as-is; missing or non-matching headers are **replaced** (not character-sanitized) with `req-<16hex>` and returned in the `X-Request-ID` response header, including on `422` and `500` responses ([main.py](../ecommerce-demo/app/main.py#L223-L257)).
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
  - `APP_ENV` is misspelled or outside `""`, `development`, `test`, `testing`, `staging`, `production`, `prod` ([auth.py](../ecommerce-demo/app/auth.py#L274-L288)).
- **`AuthConfigurationError: Authentication must be enabled when APP_ENV is 'staging', 'production', or 'prod'`**
  - `AIOPS_AUTH_ENABLED` is unset or `false`. Set `AIOPS_AUTH_ENABLED=true` and provide a valid `AIOPS_AUTH_SECRET`.
- **`AuthConfigurationError` on `AIOPS_AUTH_SECRET` or `AIOPS_CORS_ORIGINS`**
  - `AIOPS_AUTH_SECRET` must be >= 32 non-whitespace chars with no leading/trailing whitespace. `AIOPS_CORS_ORIGINS` rejects `*` and non-`http://`/`https://` values.

### `/health/database` Returns HTTP `503`
- Response body: `{"database": "postgresql", "status": "unavailable"}` when `test_database_connection()` raises `SQLAlchemyError` (such as `OperationalError` or `TimeoutError`; non-`SQLAlchemyError` exceptions return HTTP `500` via `global_exception_handler`).
- Check logs for `"event": "database_health_check_failed"` and `context.error_type`.
- Verify PostgreSQL service health, credentials, `ECOMMERCE_DB_HOST`/`PORT`/`NAME`, network firewall rules, and `ECOMMERCE_DB_CONNECT_TIMEOUT`.

### `memory_fallback` Active on Incidents or Logs
- Symptoms: `GET /aiops/incidents` reports `"storage_mode": "memory_fallback"` or `POST /aiops/logs/ingest` reports `"storage_backend": "memory_fallback"`.
- Cause: Table initialization (`_ensure_tables_ready()`) failed or a DB operation raised `SQLAlchemyError` during incident recording/listing, log ingestion/search, or correlation; these paths degrade to bounded in-memory deques (`maxlen=100` incidents, `maxlen=500` logs).
- Note: Explicit incident detail/status updates (`GET /aiops/incidents/{incident_id}`, `PATCH /aiops/incidents/{incident_id}/status`), `GET /aiops/incidents/{incident_id}/logs` on `LogDatabaseError`, and authentication (`auth.py`, `AuthDatabaseError`) do **not** fall back - they fail with HTTP `503`.
- Resolution: Restore PostgreSQL availability and verify schema setup ([DATABASE_AND_MIGRATIONS.md](DATABASE_AND_MIGRATIONS.md)).

### Browser Dashboard Fails with CORS or Connection Errors
- Outside `APP_ENV=development`, `load_cors_origins()` returns `[]` if `AIOPS_CORS_ORIGINS` is unset ([auth.py](../ecommerce-demo/app/auth.py#L329-L343)).
- Resolution: Either serve the dashboard and API behind the same origin (reverse proxy routing `/health` and `/aiops`), or build the dashboard with `VITE_API_BASE_URL` and configure the exact dashboard `https://` origin in `AIOPS_CORS_ORIGINS`.

### Authentication & Authorization Errors (`401` / `403` / `503`)
- **`401 Unauthorized` on `/aiops/auth/login`:** Invalid username/password or `is_active = false` (`InactiveAccountError`).
- **`401 Unauthorized` on `/aiops/*` with Bearer token:** Missing/expired JWT, `token_version` mismatch after `POST /aiops/auth/logout` or `bump_token_version()`, or user deactivated in DB.
- **`401 Unauthorized` on `POST /aiops/logs/ingest`:** Requires `X-API-Key` with role `INGESTOR`; Bearer operator JWTs are rejected on ingestion, and `X-API-Key` is rejected on operator routes.
- **`403 Forbidden`:** Authenticated role lacks permission (e.g., `VIEWER` attempting `PATCH /aiops/incidents/{id}/status` or `GET /aiops/incidents/{id}/logs?refresh=true`; `ANALYST` attempting `GET /users/`).
- **`503 Service Unavailable`:** `AuthDatabaseError` (PostgreSQL unreachable) or `AuthConfigurationError`.

### Background Pipeline Worker Events
- Search logs for `"event"`:
  - `"log_pipeline_invalid_config"` - `AIOPS_AUTO_ANALYZE_LOGS` or `AIOPS_LOG_*` has an invalid value; automatic background processing stayed disabled safely.
  - `"log_pipeline_worker_error"` - Unexpected worker pass error recorded in `last_error`; the worker thread stays alive and schedules a retry after `retry_poll_seconds` (`15.0s`, or wakes earlier on `notify()`).
  - `"log_pipeline_worker_shutdown_timeout"` / `"lifespan_engine_dispose_skipped"` - Worker did not exit within `shutdown_timeout_seconds` (`5.0s`) on shutdown, so `default_engine.dispose()` was skipped safely; inspect slow DB or inference calls in logs.
