-- ============================================================================
-- Explainable-AIOps - Stage 3.1 Log Monitoring Index Migration (003)
-- ============================================================================
-- Purpose:
--   Add additive PostgreSQL B-tree indexes on aiops_logs to accelerate
--   Stage 3 log monitoring queries by ingestion time, request_id trace
--   timeline, and service/severity time-window filtering.
--
-- Safety guarantees:
--   1. Idempotent (uses CREATE INDEX IF NOT EXISTS).
--   2. Additive-only (no columns added/dropped, no tables altered or dropped).
--   3. Compatible with existing Stage 1 and Stage 2 schemas and SQLite models.
--   4. Does NOT install PostgreSQL extensions, GIN, or trigram indexes.
--
-- Execution (manual, only after taking a backup and getting approval):
--   psql -v ON_ERROR_STOP=1 -h <host> -U <user> -d <db> -f ecommerce-demo/migrations/003_stage_3_log_monitoring_indexes.sql
-- ============================================================================

BEGIN;

CREATE INDEX IF NOT EXISTS ix_aiops_logs_ingested_at
    ON aiops_logs (ingested_at);

CREATE INDEX IF NOT EXISTS ix_aiops_logs_request_ts
    ON aiops_logs (request_id, timestamp_utc);

CREATE INDEX IF NOT EXISTS ix_aiops_logs_service_sev_ts
    ON aiops_logs (service, severity, timestamp_utc);

COMMIT;
