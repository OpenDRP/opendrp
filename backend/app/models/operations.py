"""Per-installation operations ledger. Historical references deliberately survive removal."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    JSON,
    String,
    UniqueConstraint,
    ForeignKeyConstraint,
    text,
)
from sqlalchemy.orm import Mapped as M, mapped_column as col

from app.core.database import Base, UUIDMixin

T = DateTime(timezone=True)


class State(Base):
    __tablename__ = "ops_state"
    __table_args__ = (CheckConstraint("id=1 AND revision>0", name="ck_ops_state"),)
    id: M[int] = col(primary_key=True, autoincrement=False)
    installation: M[UUID]
    epoch: M[UUID]
    revision: M[int] = col(BigInteger, default=1)
    frozen: M[bool] = col(default=True)
    policy: M[UUID | None] = col(ForeignKey("ops_policy.id"))
    routing: M[dict] = col(JSON, default=dict)
    freeze: M[UUID | None]


class Permit(UUIDMixin, Base):
    """Managed supplements require the same live EAM prerequisites independently."""

    __tablename__ = "ops_access"
    __table_args__ = (
        UniqueConstraint("person", "asset", "action", name="uq_ops_access"),
    )
    person: M[UUID]
    mode: M[str] = col(String(12))
    asset: M[UUID]
    action: M[str] = col(String(32))
    employment: M[int] = col(BigInteger)
    revoked: M[bool] = col(default=False)


class Policy(UUIDMixin, Base):
    __tablename__ = "ops_policy"
    version: M[int] = col(unique=True)
    effective: M[datetime] = col(T)
    levels: M[list] = col(JSON)
    author: M[UUID]


class Incident(UUIDMixin, Base):
    __tablename__ = "ops_incident"
    __table_args__ = (
        CheckConstraint(
            "version>=1 AND ordinal>=1 AND priority BETWEEN 1 AND 4",
            name="ck_ops_incident",
        ),
        Index("ix_ops_registry", "phase", "priority", "created", "id"),
        Index("ix_ops_owner", "owner", "created", "id"),
    )
    code: M[str] = col(String(35), unique=True)
    version: M[int] = col(BigInteger, default=1)
    ordinal: M[int] = col(default=1)
    created: M[datetime] = col(T)
    changed: M[datetime] = col(T)
    phase: M[str] = col(String(32), default="declared")
    priority: M[int]
    impact: M[str] = col(String(12))
    urgency: M[str] = col(String(12))
    owner: M[UUID | None]
    employment: M[int | None] = col(BigInteger)
    team: M[UUID | None]
    archived: M[bool] = col(default=False)
    review: M[bool] = col(default=False)
    orphan: M[bool] = col(default=False)
    canonical: M[UUID | None] = col(ForeignKey("ops_incident.id"))
    risk_until: M[datetime | None] = col(T, index=True)
    proposal: M[dict | None] = col(JSON)
    next_check: M[datetime | None] = col(T)


class Cycle(UUIDMixin, Base):
    __tablename__ = "ops_cycle"
    __table_args__ = (
        UniqueConstraint("incident", "ordinal", name="uq_ops_cycle"),
        CheckConstraint(
            "ordinal>0 AND (ack IS NULL OR ack>=opened) AND (started IS NULL OR started>=ack) AND (verified IS NULL OR verified>=accepted)",
            name="ck_ops_order",
        ),
        Index(
            "uq_ops_current",
            "incident",
            unique=True,
            postgresql_where=text("ended IS NULL"),
            sqlite_where=text("ended IS NULL"),
        ),
    )
    incident: M[UUID] = col(ForeignKey("ops_incident.id"))
    ordinal: M[int]
    policy: M[UUID | None] = col(ForeignKey("ops_policy.id"))
    opened: M[datetime] = col(T, index=True)
    next_due: M[datetime | None] = col(T, index=True)
    seen: M[datetime | None] = col(T)
    ack: M[datetime | None] = col(T)
    started: M[datetime | None] = col(T)
    first: M[datetime | None] = col(T)
    submitted: M[datetime | None] = col(T)
    accepted: M[datetime | None] = col(T)
    verified: M[datetime | None] = col(T)
    ended: M[datetime | None] = col(T)
    outcome: M[str | None] = col(String(32))
    peak: M[int]
    rejects: M[int] = col(default=0)
    waited: M[float] = col(default=0)
    waiting: M[datetime | None] = col(T)
    participants: M[list] = col(JSON, default=list)
    limits: M[list] = col(JSON, default=list)
    original: M[list] = col(JSON, default=list)


class Scope(Base):
    __tablename__ = "ops_scope"
    incident: M[UUID] = col(ForeignKey("ops_incident.id"), primary_key=True)
    asset: M[UUID] = col(primary_key=True)
    __table_args__ = (Index("ix_ops_assets", "asset", "incident"),)


class Link(UUIDMixin, Base):
    __tablename__ = "ops_link"
    __table_args__ = (
        UniqueConstraint("incident", "kind", "source", name="uq_ops_link"),
        Index(
            "uq_ops_active",
            "kind",
            "source",
            unique=True,
            postgresql_where=text("active"),
            sqlite_where=text("active"),
        ),
    )
    incident: M[UUID] = col(ForeignKey("ops_incident.id"))
    kind: M[str] = col(String(16))
    source: M[UUID]
    version: M[str] = col(String(64))
    keys: M[list] = col(JSON)
    active: M[bool] = col(default=True)
    missing: M[bool] = col(default=False)
    checked: M[datetime] = col(T, index=True)


class Task(UUIDMixin, Base):
    __tablename__ = "ops_task"
    __table_args__ = (
        UniqueConstraint("cycle", "id", name="uq_ops_task"),
        ForeignKeyConstraint(
            ["cycle", "parent"], ["ops_task.cycle", "ops_task.id"], name="fk_ops_parent"
        ),
        CheckConstraint(
            "id<>parent AND version>=1 AND status IN ('todo','doing','blocked','done','cancelled')",
            name="ck_ops_task",
        ),
    )
    cycle: M[UUID] = col(ForeignKey("ops_cycle.id"))
    version: M[int] = col(default=1)
    status: M[str] = col(String(12), default="todo")
    parent: M[UUID | None]
    required: M[bool]
    owner: M[UUID | None]
    employment: M[int | None] = col(BigInteger)
    due: M[datetime] = col(T)
    code: M[str] = col(String(40))
    review: M[datetime | None] = col(T)


class Edge(Base):
    __tablename__ = "ops_edge"
    __table_args__ = tuple(
        ForeignKeyConstraint(
            ["cycle", k], ["ops_task.cycle", "ops_task.id"], name="fk_ops_" + k
        )
        for k in ["task", "dependency"]
    ) + (CheckConstraint("task<>dependency", name="ck_ops_edge"),)
    cycle: M[UUID] = col(primary_key=True)
    task: M[UUID] = col(primary_key=True)
    dependency: M[UUID] = col(primary_key=True)


class Responsibility(UUIDMixin, Base):
    __tablename__ = "ops_responsibility"
    __table_args__ = (
        Index(
            "uq_ops_responsible",
            "subject",
            unique=True,
            postgresql_where=text("until_at IS NULL"),
            sqlite_where=text("until_at IS NULL"),
        ),
    )
    cycle: M[UUID] = col(ForeignKey("ops_cycle.id"))
    subject: M[UUID]
    person: M[UUID | None]
    team: M[UUID | None]
    employment: M[int | None] = col(BigInteger)
    since: M[datetime] = col(T)
    until_at: M[datetime | None] = col(T)


class Fact(UUIDMixin, Base):
    __tablename__ = "ops_fact"
    __table_args__ = (UniqueConstraint("incident", "seq", name="uq_ops_sequence"),)
    incident: M[UUID] = col(ForeignKey("ops_incident.id"))
    cycle: M[UUID] = col(ForeignKey("ops_cycle.id"))
    seq: M[int] = col(BigInteger)
    actor: M[UUID | None]
    at: M[datetime] = col(T, index=True)
    kind: M[str] = col(String(32))
    decision: M[dict] = col(JSON)
    note: M[str | None] = col(String(2000))


class Command(UUIDMixin, Base):
    __tablename__ = "ops_command"
    __table_args__ = (UniqueConstraint("epoch", "actor", "key", name="uq_ops_key"),)
    epoch: M[UUID]
    actor: M[UUID]
    family: M[UUID]
    key: M[UUID]
    digest: M[str] = col(String(64))
    challenge: M[str] = col(String(64))
    payload: M[dict] = col(JSON)
    expires: M[datetime] = col(T)
    result: M[dict | None] = col(JSON(none_as_null=True))


class Intent(UUIDMixin, Base):
    __tablename__ = "ops_intent"
    __table_args__ = (
        UniqueConstraint("epoch", "cycle", "milestone", name="uq_ops_intent"),
        Index("ix_ops_ready", "status", "due", "id"),
    )
    cycle: M[UUID] = col(ForeignKey("ops_cycle.id"))
    epoch: M[UUID]
    milestone: M[str] = col(String(64))
    due: M[datetime] = col(T)
    status: M[str] = col(String(16), default="ready")
    lease: M[UUID | None]
    attempts: M[int] = col(default=0)
    level: M[int] = col(default=0)


class Inbox(UUIDMixin, Base):
    __tablename__ = "ops_inbox"
    intent: M[UUID] = col(ForeignKey("ops_intent.id"), unique=True)
    recipient: M[UUID | None]
    level: M[int]
    at: M[datetime] = col(T)


class Reconciliation(UUIDMixin, Base):
    __tablename__ = "ops_reconciliation"
    freeze: M[UUID] = col(unique=True)
    epoch: M[UUID]
    digest: M[str] = col(String(64))
    at: M[datetime] = col(T)
    actor: M[UUID]


class ReadClock(Base):
    """Ephemeral write markers. Empty unless explicitly provisioned in isolation."""

    __tablename__ = "ops_read_clock"
    nonce: M[UUID] = col(primary_key=True)
