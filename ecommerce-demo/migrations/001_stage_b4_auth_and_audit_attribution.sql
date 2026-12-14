-- =============================================================================
-- Explainable-AIOps — Stage B4.2.2 Versioned Database Migration
-- File: ecommerce-demo/migrations/001_stage_b4_auth_and_audit_attribution.sql
-- =============================================================================
-- Purpose:
--   1. Create `aiops_users` table (if missing) for AIOps operator principals.
--   2. Create `aiops_api_keys` table (if missing) for hashed INGESTOR API keys.
--   3. Add nullable `actor_id` and `actor_role` columns + actor index to
--      existing `aiops_incident_events` table without altering historical rows.
--
-- Safety:
--   * Fully idempotent (IF NOT EXISTS on all tables, columns, and indexes).
--   * Strictly additive: preserves every existing database row and table.
--   * Never alters e-commerce tables (`users`, `products`, `orders`,
--     `order_items`, `payments`).
--
-- Execution Procedure (PostgreSQL / ecommerce_db):
--   1. Back up database before applying DDL:
--        pg_dump -U postgres -d ecommerce_db -F c -f ecommerce_db_pre_b4_2_2.dump
--   2. Inspect this script carefully prior to running.
--   3. Execute atomically via psql with ON_ERROR_STOP:
--        psql -U postgres -d ecommerce_db -v ON_ERROR_STOP=1 -f ecommerce-demo/migrations/001_stage_b4_auth_and_audit_attribution.sql
--   4. Verify new tables and nullable columns:
--        psql -U postgres -d ecommerce_db -c "\d aiops_users" -c "\d aiops_api_keys" -c "\d aiops_incident_events"
-- =============================================================================

BEGIN;

-- 1. Persistent AIOps Operator Principals (`AiopsUser`)
CREATE TABLE IF NOT EXISTS aiops_users (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    username VARCHAR(64) NOT NULL,
    display_name VARCHAR(128) NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(24) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    token_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ NULL,
    CONSTRAINT uq_aiops_users_user_id UNIQUE (user_id),
    CONSTRAINT uq_aiops_users_username UNIQUE (username),
    CONSTRAINT ck_aiops_users_role CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER'))
);

CREATE INDEX IF NOT EXISTS ix_aiops_users_role_active
    ON aiops_users (role, is_active);

-- 2. Hashed Machine API Keys (`AiopsApiKey`)
CREATE TABLE IF NOT EXISTS aiops_api_keys (
    id SERIAL PRIMARY KEY,
    key_id VARCHAR(64) NOT NULL,
    name VARCHAR(64) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    key_hash VARCHAR(128) NOT NULL,
    role VARCHAR(24) NOT NULL DEFAULT 'INGESTOR',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ NULL,
    created_by VARCHAR(64) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NULL,
    CONSTRAINT uq_aiops_api_keys_key_id UNIQUE (key_id),
    CONSTRAINT uq_aiops_api_keys_key_hash UNIQUE (key_hash),
    CONSTRAINT ck_aiops_api_keys_role CHECK (role = 'INGESTOR')
);

CREATE INDEX IF NOT EXISTS ix_aiops_api_keys_key_prefix
    ON aiops_api_keys (key_prefix);

CREATE INDEX IF NOT EXISTS ix_aiops_api_keys_active_prefix
    ON aiops_api_keys (is_active, key_prefix);

-- 3. Additive Nullable Operator Attribution on `aiops_incident_events`
ALTER TABLE aiops_incident_events
    ADD COLUMN IF NOT EXISTS actor_id VARCHAR(64);

ALTER TABLE aiops_incident_events
    ADD COLUMN IF NOT EXISTS actor_role VARCHAR(24);

CREATE INDEX IF NOT EXISTS ix_aiops_incident_events_actor_id
    ON aiops_incident_events (actor_id);

COMMIT;
