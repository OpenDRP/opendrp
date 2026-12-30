"""Installation-local evidence. Historical references never cascade from a live actor."""

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    JSON,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base, UUIDMixin


def now() -> datetime:
    return datetime.now(timezone.utc)


class Scope(Base):
    __tablename__ = "audit_scope_state"
    __table_args__ = (
        CheckConstraint("id = 1 AND revision > 0", name="ck_audit_singleton"),
    )
    id: Mapped[int] = mapped_column(primary_key=True, default=1)
    installation: Mapped[UUID]
    epoch: Mapped[UUID] = mapped_column(default=uuid4)
    revision: Mapped[int] = mapped_column(BigInteger, default=1)
    frozen: Mapped[bool] = mapped_column(default=False)
    archive: Mapped[bool] = mapped_column(default=False)
    periods: Mapped[dict] = mapped_column(JSON, default=dict)
    destination: Mapped[str | None] = mapped_column(String(64))
    generation: Mapped[int] = mapped_column(BigInteger, default=0)
    paused: Mapped[bool] = mapped_column(default=True)
    gap: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    checkpoint: Mapped[str | None] = mapped_column(String(64))
    number: Mapped[int] = mapped_column(BigInteger, default=0)


class Operation(UUIDMixin, Base):
    """Immutable preview input and durable intent. Its ID is the idempotency key."""

    __tablename__ = "audit_intents"
    __table_args__ = (Index("ix_evidence_jobs", "state", "expires"),)
    epoch: Mapped[UUID]
    actor: Mapped[UUID]
    family: Mapped[UUID]
    access_version: Mapped[int] = mapped_column(BigInteger)
    policy: Mapped[int] = mapped_column(BigInteger)
    license_version: Mapped[int] = mapped_column(BigInteger)
    revision: Mapped[int] = mapped_column(BigInteger)
    command: Mapped[dict] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(64))
    proof_ref: Mapped[str | None] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(24))
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class Item(Base):
    __tablename__ = "audit_case_items"
    operation: Mapped[UUID] = mapped_column(
        ForeignKey("audit_intents.id"), primary_key=True
    )
    event: Mapped[UUID] = mapped_column(primary_key=True)
    ordinal: Mapped[int]
    __table_args__ = (
        UniqueConstraint("operation", "ordinal", name="uq_audit_position"),
        Index("ix_case_event", "event"),
    )


class Bundle(UUIDMixin, Base):
    __tablename__ = "audit_bundles"
    __table_args__ = (UniqueConstraint("epoch", "number", name="uq_segment_serial"),)
    epoch: Mapped[UUID]
    owner: Mapped[UUID | None]
    number: Mapped[int | None] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(32))
    digest: Mapped[str] = mapped_column(String(64))
    content: Mapped[bytes | None] = mapped_column(LargeBinary)
    expires: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    receipt: Mapped[dict | None] = mapped_column(JSON)


class Member(Base):
    __tablename__ = "audit_segment_items"
    epoch: Mapped[UUID] = mapped_column(primary_key=True)
    event: Mapped[UUID] = mapped_column(primary_key=True)
    segment: Mapped[UUID] = mapped_column(ForeignKey("audit_bundles.id"), index=True)


class Hold(UUIDMixin, Base):
    __tablename__ = "audit_holds"
    category: Mapped[str | None] = mapped_column(String(48))
    start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    released: Mapped[bool] = mapped_column(default=False)
    __table_args__ = (CheckConstraint('"end" > start', name="ck_audit_hold_range"),)


class Approval(Base):
    __tablename__ = "audit_consents"
    hold_id: Mapped[UUID] = mapped_column(
        ForeignKey("audit_holds.id"), primary_key=True
    )
    version: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    actor: Mapped[UUID] = mapped_column(primary_key=True)
    intent: Mapped[UUID] = mapped_column(ForeignKey("audit_intents.id"), unique=True)


class Disposal(UUIDMixin, Base):
    __tablename__ = "audit_purges"
    created: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    revision: Mapped[int] = mapped_column(BigInteger)
    cutoff: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    count: Mapped[int]
    digest: Mapped[str] = mapped_column(String(64))


class Delivery(Base):
    __tablename__ = "audit_deliveries"
    __table_args__ = (Index("ix_delivery_ready", "generation", "state", "available"),)
    epoch: Mapped[UUID] = mapped_column(primary_key=True)
    generation: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event: Mapped[UUID] = mapped_column(primary_key=True)
    state: Mapped[str] = mapped_column(String(32), default="pending")
    available: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    tries: Mapped[int] = mapped_column(default=0)
    reason: Mapped[str | None] = mapped_column(String(40))
    lease: Mapped[UUID | None]
    size: Mapped[int]


class Attempt(UUIDMixin, Base):
    __tablename__ = "audit_attempts"
    event: Mapped[UUID]
    generation: Mapped[int] = mapped_column(BigInteger)
    epoch: Mapped[UUID]
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    result: Mapped[str] = mapped_column(String(32))
