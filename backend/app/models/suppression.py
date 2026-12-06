from __future__ import annotations

import uuid

from sqlalchemy import Boolean, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base, TimestampMixin, UUIDMixin


class SuppressionRule(Base, UUIDMixin, TimestampMixin):
    """Operator-managed allowlist / suppression rules for noise reduction.

    Shared across phishing and future brand-abuse modules so CDN domains
    (e.g. ``amazonaws.com``), partner domains, IP CIDRs, and official handles or
    app IDs can be managed from one inventory.
    """

    __tablename__ = "suppression_rules"
    __table_args__ = (
        Index(
            "uq_suppression_rules_scope_type_pattern",
            "scope",
            "match_type",
            "pattern",
            unique=True,
        ),
        Index("ix_suppression_rules_scope_active", "scope", "is_active"),
    )

    scope: Mapped[str] = mapped_column(
        String(32), default="phishing", nullable=False, index=True
    )
    match_type: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )
    pattern: Mapped[str] = mapped_column(String(512), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, nullable=False, index=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
