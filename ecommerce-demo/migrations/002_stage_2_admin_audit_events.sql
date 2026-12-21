-- =============================================================================
-- Explainable-AIOps - Stage 2.1 Versioned Database Migration
-- File: ecommerce-demo/migrations/002_stage_2_admin_audit_events.sql
-- =============================================================================
-- Purpose:
--   Create `aiops_admin_audit_events` table (if missing) for persistent,
--   non-sensitive administrative audit logging of user and API-key operations.
--
-- Safety:
--   * Fully idempotent (IF NOT EXISTS on table and all indexes).
--   * Strictly additive: never alters or drops existing e-commerce or AIOps
--     tables, and omits foreign-key constraints so audit logs survive user or
--     API-key deactivation or removal.
--   * Never stores passwords, password hashes, JWTs, secrets, or plaintext
--     API keys.
--
-- Execution Procedure (PostgreSQL / ecommerce_db):
--   1. Back up database before applying DDL:
--        pg_dump -U postgres -d ecommerce_db -F c -f ecommerce_db_pre_stage_2_1.dump
--   2. Inspect this script carefully prior to running.
--   3. Execute atomically via psql with ON_ERROR_STOP:
--        psql -U postgres -d ecommerce_db -v ON_ERROR_STOP=1 -f ecommerce-demo/migrations/002_stage_2_admin_audit_events.sql
--   4. Verify table and indexes:
--        psql -U postgres -d ecommerce_db -c "\d aiops_admin_audit_events"
-- =============================================================================

BEGIN;

-- Persistent Administrative Audit Trail (`AiopsAdminAuditEvent`)
CREATE TABLE IF NOT EXISTS aiops_admin_audit_events (
    audit_id VARCHAR(64) PRIMARY KEY,
    action VARCHAR(64) NOT NULL,
    actor_id VARCHAR(64) NULL,
    actor_role VARCHAR(24) NULL,
    target_type VARCHAR(32) NOT NULL,
    target_id VARCHAR(64) NOT NULL,
    details_json JSON NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_aiops_admin_audit_events_created_at
    ON aiops_admin_audit_events (created_at);

CREATE INDEX IF NOT EXISTS ix_aiops_admin_audit_events_actor_id
    ON aiops_admin_audit_events (actor_id);

CREATE INDEX IF NOT EXISTS ix_aiops_admin_audit_events_target_id
    ON aiops_admin_audit_events (target_id);

CREATE INDEX IF NOT EXISTS ix_aiops_admin_audit_events_action
    ON aiops_admin_audit_events (action);

COMMIT;
