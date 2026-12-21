# PostgreSQL Prerequisites, Schema Management & Migrations

This document covers PostgreSQL prerequisites, schema compatibility checks, fresh vs. existing database setup, versioned migrations (`001`–`003`), and backup/restore procedures for **Explainable-AIOps**.

---

## 1. PostgreSQL Prerequisites & Privileges

- Target database defaults to `ecommerce_db` (`ECOMMERCE_DB_NAME`), accessed via SQLAlchemy's `postgresql+psycopg://` driver ([database.py](../ecommerce-demo/app/database.py#L117-L132)).
- Distinguish between **runtime application privileges** and **schema migration / ownership privileges**:
  - **Runtime application role (`ECOMMERCE_DB_USER`):** Requires standard data read/write access (`SELECT`, `INSERT`, `UPDATE`, and sequence `USAGE` for auto-increment `SERIAL` primary keys) on the e-commerce tables (`users`, `products`, `orders`, `order_items`, `payments`) and the `aiops_*` tables. A runtime role does not need DDL ownership once tables are initialized.
  - **Schema migration / initialization role:** Creating new `aiops_*` tables (`AiopsBase.metadata.create_all()`) requires table-creation permission on the target schema, and altering existing tables (`ALTER TABLE aiops_incident_events` in migration `001` and index creation across migrations `001`–`003`) requires **table ownership** of the existing `aiops_*` tables in PostgreSQL (not separate `ALTER`/`INDEX` object privileges). Run DDL migrations using the owning/DBA role configured for your environment (for example, `postgres` as shown in the migration header comments).

---

## 2. Schema Architecture & Compatibility Checks

### E-Commerce Base Tables (Prerequisite)
The e-commerce FastAPI routes ([products.py](../ecommerce-demo/app/routes/products.py), [users.py](../ecommerce-demo/app/routes/users.py), [orders.py](../ecommerce-demo/app/routes/orders.py), [order_items.py](../ecommerce-demo/app/routes/order_items.py), [payments.py](../ecommerce-demo/app/routes/payments.py)) query five base tables:
- `users`
- `products`
- `orders`
- `order_items`
- `payments`

> **Important:** `AiopsBase.metadata.create_all()` never creates, modifies, or drops e-commerce tables ([incident_models.py](../ecommerce-demo/app/incident_models.py#L10-L15)), and no e-commerce base-table DDL script is stored in this repository. Verify these five tables exist in your PostgreSQL database before starting production traffic.

### AIOps Tables (`AiopsBase`)
All 12 `AiopsBase` tables defined in [incident_models.py](../ecommerce-demo/app/incident_models.py#L46-L427):
- `aiops_incidents`
- `aiops_incident_events` (includes `actor_id`, `actor_role`)
- `aiops_logs` (includes Stage 3.1 monitoring indexes)
- `aiops_incident_requests`
- `aiops_incident_log_links`
- `aiops_log_pipeline_checkpoints`
- `aiops_anomaly_operations`
- `aiops_anomaly_dedup_locks`
- `aiops_log_inference_state`
- `aiops_users`
- `aiops_api_keys`
- `aiops_admin_audit_events`

### Pre-Flight Table Verification
Check existing tables before installation or migration:
```powershell
psql -U postgres -d ecommerce_db -c "\dt"
```

---

## 3. Versioned SQL Migrations & Execution Order

All three migration scripts in [ecommerce-demo/migrations/](../ecommerce-demo/migrations/) are wrapped in `BEGIN;` / `COMMIT;`, use additive idempotent `IF NOT EXISTS` DDL, and never alter or drop the five e-commerce base tables.

| Order | Migration File | Purpose | Database Objects Created or Changed |
|---|---|---|---|
| **1** | [001_stage_b4_auth_and_audit_attribution.sql](../ecommerce-demo/migrations/001_stage_b4_auth_and_audit_attribution.sql) | Stage B4 authentication, API keys, and operator attribution on incident events | Creates `aiops_users` (`uq_aiops_users_user_id`, `uq_aiops_users_username`, `ck_aiops_users_role`, `ix_aiops_users_role_active`) and `aiops_api_keys` (`uq_aiops_api_keys_key_id`, `uq_aiops_api_keys_key_hash`, `ck_aiops_api_keys_role`, `ix_aiops_api_keys_key_prefix`, `ix_aiops_api_keys_active_prefix`); adds nullable `actor_id VARCHAR(64)` and `actor_role VARCHAR(24)` plus `ix_aiops_incident_events_actor_id` to existing `aiops_incident_events`. |
| **2** | [002_stage_2_admin_audit_events.sql](../ecommerce-demo/migrations/002_stage_2_admin_audit_events.sql) | Stage 2.1 persistent, non-sensitive audit trail for administrative user and API-key actions | Creates `aiops_admin_audit_events` (`audit_id` PK, `action`, `actor_id`, `actor_role`, `target_type`, `target_id`, `details_json`, `created_at`) without foreign keys (so audit logs survive user/API-key deactivation or deletion), plus indexes `ix_aiops_admin_audit_events_created_at`, `ix_aiops_admin_audit_events_actor_id`, `ix_aiops_admin_audit_events_target_id`, and `ix_aiops_admin_audit_events_action`. |
| **3** | [003_stage_3_log_monitoring_indexes.sql](../ecommerce-demo/migrations/003_stage_3_log_monitoring_indexes.sql) | Stage 3.1 additive PostgreSQL B-tree indexes on `aiops_logs` for ingestion-time queries, request-ID trace timelines, and service/severity time-window filtering | Adds three B-tree indexes on existing `aiops_logs`: `ix_aiops_logs_ingested_at (ingested_at)`, `ix_aiops_logs_request_ts (request_id, timestamp_utc)`, and `ix_aiops_logs_service_sev_ts (service, severity, timestamp_utc)`. Does not install PostgreSQL extensions, GIN, or trigram indexes, and does not alter columns. |

---

## 4. Database Setup & Migration Procedures

### Path A — Fresh Database Installation (No Existing `aiops_*` Tables)

> **Warning:** Do **not** execute migration `001` or `003` on an empty database before `aiops_incident_events` and `aiops_logs` exist, because `001` alters `aiops_incident_events` and `003` indexes `aiops_logs`.

1. Verify `ecommerce_db` and the five e-commerce base tables exist (`psql -U postgres -d ecommerce_db -c "\dt"`).
2. Initialize all 12 `AiopsBase` tables and indexes idempotently (creates `aiops_users`, `aiops_api_keys`, `aiops_admin_audit_events`, `aiops_incident_events` with `actor_id`/`actor_role`, and `aiops_logs` with Stage 3.1 indexes):
   ```powershell
   cd ecommerce-demo
   ..\venv\Scripts\python.exe -c "from app.database import engine; from app.incident_models import AiopsBase; AiopsBase.metadata.create_all(bind=engine, checkfirst=True)"
   ```
3. Verify the created tables and indexes:
   ```powershell
   psql -U postgres -d ecommerce_db -c "\d aiops_users" -c "\d aiops_api_keys" -c "\d aiops_admin_audit_events" -c "\d aiops_incident_events" -c "\d aiops_logs"
   ```

### Path B — Existing Database Upgrade (`001` -> `002` -> `003`)

Use this path when upgrading an existing database where earlier `aiops_*` tables (`aiops_incidents`, `aiops_incident_events`, `aiops_logs`) already exist. Run only the migrations not yet applied, strictly in numeric order:

1. Confirm existing tables (`aiops_incident_events` and `aiops_logs`):
   ```powershell
   psql -U postgres -d ecommerce_db -c "\d aiops_incident_events" -c "\d aiops_logs"
   ```
2. Back up the database **before** running any DDL (Section 5).
3. Inspect each migration file and execute atomically with `ON_ERROR_STOP=1` in order (`001` -> `002` -> `003`):
   ```powershell
   psql -U postgres -d ecommerce_db -v ON_ERROR_STOP=1 -f ecommerce-demo/migrations/001_stage_b4_auth_and_audit_attribution.sql
   psql -U postgres -d ecommerce_db -v ON_ERROR_STOP=1 -f ecommerce-demo/migrations/002_stage_2_admin_audit_events.sql
   psql -U postgres -d ecommerce_db -v ON_ERROR_STOP=1 -f ecommerce-demo/migrations/003_stage_3_log_monitoring_indexes.sql
   ```
4. Verify the updated tables, constraints, and indexes:
   ```powershell
   psql -U postgres -d ecommerce_db -c "\d aiops_users" -c "\d aiops_api_keys" -c "\d aiops_admin_audit_events" -c "\d aiops_incident_events" -c "\d aiops_logs"
   ```
   Expected after migrations `001`–`003`:
   - `aiops_users` exists with unique constraints on `user_id` and `username` and role check `role IN ('ADMIN', 'ANALYST', 'VIEWER')`.
   - `aiops_api_keys` exists with unique constraints on `key_id` and `key_hash` and role check `role = 'INGESTOR'`.
   - `aiops_incident_events` has nullable `actor_id VARCHAR(64)` and `actor_role VARCHAR(24)` columns plus index `ix_aiops_incident_events_actor_id`; historical event rows remain untouched.
   - `aiops_admin_audit_events` exists with primary key `audit_id` and its four indexes (`created_at`, `actor_id`, `target_id`, `action`).
   - `aiops_logs` includes `ix_aiops_logs_ingested_at`, `ix_aiops_logs_request_ts`, and `ix_aiops_logs_service_sev_ts`.

---

## 5. Backup & Restore Procedures

### Pre-Deployment Backup
Create a custom-format PostgreSQL dump (`pg_dump` command documented in [001_stage_b4_auth_and_audit_attribution.sql](../ecommerce-demo/migrations/001_stage_b4_auth_and_audit_attribution.sql#L19)):
```powershell
pg_dump -U postgres -d ecommerce_db -F c -f ecommerce_db_pre_b4_2_2.dump
```
Verify the archive table of contents before proceeding:
```powershell
pg_restore --list ecommerce_db_pre_b4_2_2.dump
```

### Database Restore (Rollback)

> **Warning — Destructive Overwrite Risk:** `pg_restore --clean --if-exists` **drops existing database objects** (tables, constraints, indexes, and all rows written after the dump was taken) before recreating them from the archive. Never run `--clean` directly against an active database without first validating the backup in an isolated recovery database and obtaining explicit operator approval.

1. **Inspect the backup archive** before restoring:
   ```powershell
   pg_restore --list ecommerce_db_pre_b4_2_2.dump
   ```
2. **Restore into a separate, newly created recovery database first** to verify archive integrity without risking active data:
   ```powershell
   createdb -U postgres ecommerce_db_recovery
   pg_restore -U postgres -d ecommerce_db_recovery -v ecommerce_db_pre_b4_2_2.dump
   ```
3. **Run post-restore verification** against the recovery database:
   ```powershell
   psql -U postgres -d ecommerce_db_recovery -c "\dt" -c "SELECT COUNT(*) FROM aiops_incidents;" -c "SELECT COUNT(*) FROM aiops_incident_events;"
   ```
4. **Final recovery / switchover (planned maintenance window + explicit operator approval required):**
   - Stop the backend Uvicorn service first so no pooled connections or background pipeline worker writes occur.
   - Obtain explicit operator approval for the planned maintenance window before cutting over `ECOMMERCE_DB_NAME` to the verified recovery database (or, if restoring in place over `ecommerce_db` during the approved maintenance window, taking a fresh safety dump of the current state first and then running `pg_restore --clean --if-exists` followed by the same `\dt` and `SELECT COUNT(*)` verification before restarting Uvicorn):
     ```powershell
     pg_restore -U postgres -d ecommerce_db --clean --if-exists ecommerce_db_pre_b4_2_2.dump
     psql -U postgres -d ecommerce_db -c "\dt" -c "SELECT COUNT(*) FROM aiops_incidents;" -c "SELECT COUNT(*) FROM aiops_incident_events;"
     ```
