"""The audit trail: an append-only record of who did what.

``drp_audit_logs`` is read during incidents, exported during reviews, and
streamed to stdout for SIEM ingestion. Retention is bounded by age
(``AUDIT_RETENTION_DAYS``).
"""

import uuid
from datetime import datetime

from sqlalchemy import Integer, func, DateTime, Index, JSON, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base, UUIDMixin


class AuditLog(Base, UUIDMixin):
    __tablename__ = "drp_audit_logs"
    __table_args__ = (
        Index("ix_audit_operation", "operation_id"),
        Index("ix_audit_class_time", "event_class", "timestamp", "id"),
        Index("ix_audit_timestamp_id", "timestamp", "id"),
        # The per-account view of the trail (`GET /audit` filtered by user, in
        # time order). It is declared here as well as in the baseline because the
        # test schema is built from these models: an index only the revision
        # knows about is an access path no test can see.
        Index("ix_drp_audit_logs_user_timestamp", "user_id", "timestamp"),
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
        index=True,
    )
    action: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
        index=True,
    )
    ip_address: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    details: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )

    envelope_version: Mapped[int | None] = mapped_column(Integer)
    operation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    cause_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    recorded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=func.now())
    actor_kind: Mapped[str | None] = mapped_column(String(24))
    stage: Mapped[str | None] = mapped_column(String(32))
    outcome: Mapped[str | None] = mapped_column(String(16))
    event_class: Mapped[str | None] = mapped_column(String(48))
    context: Mapped[dict | None] = mapped_column(JSON)
