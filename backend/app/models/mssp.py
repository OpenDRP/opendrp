"""Closed service administration. No customer content is replicated."""

from datetime import datetime
from uuid import UUID, uuid4
import sqlalchemy as sa
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class Runtime(Base):
    __tablename__ = "mf_runtime"
    singleton: Mapped[int] = mapped_column(
        sa.Integer(), nullable=False, primary_key=True
    )
    mode: Mapped[str] = mapped_column(sa.String(10), nullable=False)
    deployment: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    incarnation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    provider: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    revision: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    quarantine: Mapped[bool] = mapped_column(sa.Boolean(), nullable=False)
    checkpoint: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (
        sa.CheckConstraint(
            "singleton=1 AND mode IN ('provider','customer') AND epoch>=1 AND revision>=1",
            name="ck_mf_runtime",
        ),
    )


class Customer(Base):
    __tablename__ = "mf_customer"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    code: Mapped[str] = mapped_column(sa.String(24), nullable=False, unique=True)
    owner: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
    )
    mandate: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (sa.CheckConstraint("version>=1", name="ck_mf_customer"),)


class Link(Base):
    __tablename__ = "mf_link"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    customer: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    provider: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    installation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    incarnation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    profile: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    confirmed: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    accepted: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    closed: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    __table_args__ = (
        sa.CheckConstraint("epoch>=1 AND version>=1 AND profile>=1", name="ck_mf_link"),
        sa.Index(
            "ix_mf_link_installation",
            "installation",
            unique=True,
            postgresql_where=sa.text("closed IS NULL"),
            sqlite_where=sa.text("closed IS NULL"),
        ),
        sa.Index(
            "ix_mf_link_customer",
            "customer",
            unique=True,
            postgresql_where=sa.text("closed IS NULL"),
            sqlite_where=sa.text("closed IS NULL"),
        ),
    )


class Peer(Base):
    __tablename__ = "mf_peer"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    seen: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    pin: Mapped[str] = mapped_column(sa.String(64), nullable=False, unique=True)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(14), nullable=False)
    until: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    __table_args__ = (sa.CheckConstraint("epoch>=1", name="ck_mf_peer"),)


class Offer(Base):
    __tablename__ = "mf_offer"
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False, primary_key=True
    )
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False, unique=True)
    until: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    used: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (sa.CheckConstraint("version>=1", name="ck_mf_offer"),)


class Slot(Base):
    __tablename__ = "mf_slot"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    customer: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_customer.id"), nullable=False
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    installation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    reserved: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    released: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    evidence: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (
        sa.CheckConstraint(
            "version>=1 AND ((released IS NULL) = (evidence IS NULL))",
            name="ck_mf_slot",
        ),
        sa.Index(
            "ix_mf_slot_installation",
            "installation",
            unique=True,
            postgresql_where=sa.text("released IS NULL"),
            sqlite_where=sa.text("released IS NULL"),
        ),
        sa.Index(
            "ix_mf_slot_customer",
            "customer",
            unique=True,
            postgresql_where=sa.text("released IS NULL"),
            sqlite_where=sa.text("released IS NULL"),
        ),
        sa.Index(
            "ix_mf_slot_link",
            "link",
            unique=True,
            postgresql_where=sa.text("released IS NULL"),
            sqlite_where=sa.text("released IS NULL"),
        ),
    )


class Assignment(Base):
    __tablename__ = "mf_assignment"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    person: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
    )
    employment: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    team: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    operator: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False, unique=True)
    permission: Mapped[str] = mapped_column(sa.String(18), nullable=False)
    starts: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    ends: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    revoked: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    __table_args__ = (
        sa.CheckConstraint(
            "ends>starts AND permission IN ('supervisor','operator')",
            name="ck_mf_assignment",
        ),
        sa.Index(
            "ix_mf_assignment_link_person",
            "link",
            "person",
            unique=True,
            postgresql_where=sa.text("revoked IS NULL"),
            sqlite_where=sa.text("revoked IS NULL"),
        ),
    )


class Actor(Base):
    __tablename__ = "mf_actor"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    operator: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    person: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False, unique=True
    )
    employment: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    approval: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(12), nullable=False)
    revoked: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    __table_args__ = (
        sa.CheckConstraint("kind='restricted'", name="ck_mf_actor"),
        sa.Index("ix_mf_actor_link_operator", "link", "operator", unique=True),
    )


class Request(Base):
    __tablename__ = "mf_request"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    operator: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    purpose: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    opened: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    ends: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    minutes: Mapped[int] = mapped_column(sa.Integer(), nullable=False)
    __table_args__ = (
        sa.CheckConstraint(
            "version>=1 AND purpose IN ('review','urgent') AND minutes BETWEEN 1 AND 60 AND (purpose <> 'urgent' OR minutes<=15)",
            name="ck_mf_request",
        ),
    )


class Decision(Base):
    __tablename__ = "mf_decision"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    request: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_request.id"), nullable=False
    )
    actor: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
    )
    stage: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    evidence: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    __table_args__ = (
        sa.CheckConstraint("version>=1", name="ck_mf_decision"),
        sa.Index(
            "ix_mf_decision_request_stage_version",
            "request",
            "stage",
            "version",
            unique=True,
        ),
    )


class Grant(Base):
    __tablename__ = "mf_grant"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    request: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_request.id"), nullable=False, unique=True
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    operator: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    person: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
    )
    family: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    peer_session: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    starts: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    ends: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    policy: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    credential: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    status: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    incident: Mapped[UUID | None] = mapped_column(
        sa.Uuid(), sa.ForeignKey("ops_incident.id"), nullable=True
    )
    shape: Mapped[str | None] = mapped_column(sa.String(64), nullable=True)
    code: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False, unique=True)
    __table_args__ = (
        sa.CheckConstraint("ends>starts AND version>=1", name="ck_mf_grant"),
        sa.Index(
            "ix_mf_grant_link_person_ends", "link", "person", "ends", unique=False
        ),
    )


class Meeting(Base):
    __tablename__ = "mf_meeting"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    grant_id: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_grant.id"), nullable=False
    )
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False, unique=True)
    until: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    used: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    family: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    __table_args__ = (sa.CheckConstraint("until IS NOT NULL", name="ck_mf_meeting"),)


class Command(Base):
    __tablename__ = "mf_command"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    actor: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
    )
    family: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    link: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    key: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    target: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    revision: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    license_version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    until: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    result: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    applied: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    __table_args__ = (
        sa.CheckConstraint("version>=1", name="ck_mf_command"),
        sa.Index("ix_mf_command_actor_key", "actor", "key", unique=True),
    )


class Outbox(Base):
    __tablename__ = "mf_outbox"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    seq: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    payload: Mapped[dict] = mapped_column(sa.JSON(), nullable=False)
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    retry_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    lease: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    ack: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    attempts: Mapped[int] = mapped_column(sa.Integer(), nullable=False)
    __table_args__ = (
        sa.CheckConstraint("epoch>=1 AND seq>=1 AND attempts>=0", name="ck_mf_outbox"),
        sa.Index("ix_mf_outbox_link_epoch_seq", "link", "epoch", "seq", unique=True),
        sa.Index(
            "ix_mf_outbox_retry_at_lease",
            "retry_at",
            "lease",
            unique=False,
            postgresql_where=sa.text("ack IS NULL"),
            sqlite_where=sa.text("ack IS NULL"),
        ),
    )


class Inbox(Base):
    __tablename__ = "mf_inbox"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    link: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False
    )
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    seq: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    __table_args__ = (
        sa.CheckConstraint("epoch>=1 AND seq>=1", name="ck_mf_inbox"),
        sa.Index("ix_mf_inbox_link_epoch_seq", "link", "epoch", "seq", unique=True),
    )


class Checkpoint(Base):
    __tablename__ = "mf_checkpoint"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), nullable=False, primary_key=True, default=uuid4
    )
    seq: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False, unique=True)
    incarnation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    witnessed: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    operator: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id"), nullable=False
    )
    at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    result: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    __table_args__ = (sa.CheckConstraint("seq>=1", name="ck_mf_checkpoint"),)
