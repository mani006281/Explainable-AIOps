"""
ecommerce-demo/app/incident_models.py
=====================================
SQLAlchemy ORM models for persistent Explainable AIOps incident management.

Tables defined here:
* aiops_incidents       - Persistent anomaly incident records
* aiops_incident_events - Immutable audit log of incident creation & status transitions

Design constraints:
* Uses a dedicated DeclarativeBase (AiopsBase) so schema creation NEVER
  touches, alters, or drops existing e-commerce tables.
* Uses standard SQLAlchemy types (JSON, DateTime(timezone=True), etc.)
  compatible with PostgreSQL (production) and SQLite (isolated tests).
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class AiopsBase(DeclarativeBase):
    """Dedicated SQLAlchemy Base for AIOps-only tables."""


class AiopsIncident(AiopsBase):
    """Persistent record of a detected anomaly incident."""

    __tablename__ = "aiops_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    path: Mapped[str] = mapped_column(String(255), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    response_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    reconstruction_error: Mapped[float] = mapped_column(Float, nullable=False)
    threshold: Mapped[float] = mapped_column(Float, nullable=False)
    top_contributing_features: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="Open")
    rca_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_action: Mapped[str | None] = mapped_column(Text, nullable=True)

    events: Mapped[list["AiopsIncidentEvent"]] = relationship(
        "AiopsIncidentEvent",
        back_populates="incident",
        order_by="AiopsIncidentEvent.event_timestamp.asc(), AiopsIncidentEvent.id.asc()",
        passive_deletes=True,
    )

    __table_args__ = (
        Index("ix_aiops_incidents_timestamp_utc", "timestamp_utc"),
        Index("ix_aiops_incidents_status", "status"),
        Index("ix_aiops_incidents_severity", "severity"),
    )


class AiopsIncidentEvent(AiopsBase):
    """Immutable audit trail for incident creation and lifecycle transitions."""

    __tablename__ = "aiops_incident_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(50), nullable=False)
    previous_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    new_status: Mapped[str] = mapped_column(String(20), nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    actor_role: Mapped[str | None] = mapped_column(String(24), nullable=True)

    incident: Mapped[AiopsIncident] = relationship(
        "AiopsIncident",
        back_populates="events",
    )


class AiopsLog(AiopsBase):
    """Persistent structured log record for cloud and application observability."""

    __tablename__ = "aiops_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    log_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="cloud_api")
    service: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    event: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_type: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    context: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    __table_args__ = (
        Index("ix_aiops_logs_timestamp_utc", "timestamp_utc"),
        Index("ix_aiops_logs_ingested_at", "ingested_at"),
        Index("ix_aiops_logs_severity", "severity"),
        Index("ix_aiops_logs_service", "service"),
        Index("ix_aiops_logs_path", "path"),
        Index("ix_aiops_logs_ts_severity", "timestamp_utc", "severity"),
        Index("ix_aiops_logs_request_ts", "request_id", "timestamp_utc"),
        Index("ix_aiops_logs_service_ts", "service", "timestamp_utc"),
        Index("ix_aiops_logs_service_sev_ts", "service", "severity", "timestamp_utc"),
        Index("ix_aiops_logs_path_ts", "path", "timestamp_utc"),
    )


class AiopsIncidentRequest(AiopsBase):
    """Backward-compatible mapping between incidents and HTTP request_ids."""

    __tablename__ = "aiops_incident_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_incidents.incident_id", ondelete="RESTRICT"),
        unique=True,
        nullable=False,
        index=True,
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AiopsIncidentLogLink(AiopsBase):
    """Persisted correlation links between incidents and structured logs."""

    __tablename__ = "aiops_incident_log_links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    log_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_logs.log_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    correlation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    correlation_score: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    __table_args__ = (
        UniqueConstraint("incident_id", "log_id", name="uq_aiops_incident_log_link"),
    )


class AiopsLogPipelineCheckpoint(AiopsBase):
    """Persistent pipeline activation watermark preventing historical log replay."""

    __tablename__ = "aiops_log_pipeline_checkpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pipeline_name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    activated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AiopsAnomalyOperation(AiopsBase):
    """Deterministic idempotency registry mapping evaluated anomaly windows to incidents."""

    __tablename__ = "aiops_anomaly_operations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    operation_key: Mapped[str] = mapped_column(
        String(160), unique=True, nullable=False, index=True
    )
    anchor_log_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_logs.log_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    service: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dedup_key: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    window_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    incident_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_incidents.incident_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )


class AiopsAnomalyDedupLock(AiopsBase):
    """Transaction-scoped database lock target per service:path deduplication key."""

    __tablename__ = "aiops_anomaly_dedup_locks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dedup_key: Mapped[str] = mapped_column(
        String(320), unique=True, nullable=False, index=True
    )
    last_incident_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )


class AiopsLogInferenceState(AiopsBase):
    """Persistent processing, retry, crash-recovery, and reprocessing state per log."""

    __tablename__ = "aiops_log_inference_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    log_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("aiops_logs.log_id", ondelete="RESTRICT"),
        unique=True,
        nullable=False,
        index=True,
    )
    service: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    persistence_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reprocess_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reprocess_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    skip_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_reeval_outcome: Mapped[str | None] = mapped_column(String(48), nullable=True)
    dedup_key: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    operation_key: Mapped[str | None] = mapped_column(
        String(160), nullable=True, index=True
    )
    window_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    deduplicated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_anomaly: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    reconstruction_error: Mapped[float | None] = mapped_column(Float, nullable=True)
    threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    top_features_json: Mapped[list | None] = mapped_column(JSON, nullable=True)
    initial_incident_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("aiops_incidents.incident_id", ondelete="RESTRICT"),
        nullable=True,
    )
    incident_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("aiops_incidents.incident_id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    correlation_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="not_applicable"
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    claimed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    inference_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    processed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_evaluated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_retry_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        Index("ix_aiops_log_inf_status_retry", "status", "next_retry_at"),
        Index("ix_aiops_log_inf_reprocess", "reprocess_requested", "status"),
        Index("ix_aiops_log_inf_dedup_proc", "dedup_key", "status", "processed_at"),
        Index("ix_aiops_log_inf_corr_status", "status", "correlation_status"),
    )


class AiopsUser(AiopsBase):
    """Persistent AIOps operator principal (strictly separate from e-commerce users)."""

    __tablename__ = "aiops_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    username: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "role IN ('ADMIN', 'ANALYST', 'VIEWER')",
            name="ck_aiops_users_role",
        ),
        Index("ix_aiops_users_role_active", "role", "is_active"),
    )


class AiopsApiKey(AiopsBase):
    """Hashed service API keys for automated AIOps log ingestion clients."""

    __tablename__ = "aiops_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False, default="INGESTOR")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        CheckConstraint("role = 'INGESTOR'", name="ck_aiops_api_keys_role"),
        Index("ix_aiops_api_keys_active_prefix", "is_active", "key_prefix"),
    )


class AiopsAdminAuditEvent(AiopsBase):
    """Persistent audit trail for administrative user and API-key actions."""

    __tablename__ = "aiops_admin_audit_events"

    audit_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_role: Mapped[str | None] = mapped_column(String(24), nullable=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    details_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    __table_args__ = (
        Index("ix_aiops_admin_audit_events_created_at", "created_at"),
        Index("ix_aiops_admin_audit_events_actor_id", "actor_id"),
        Index("ix_aiops_admin_audit_events_target_id", "target_id"),
        Index("ix_aiops_admin_audit_events_action", "action"),
    )
