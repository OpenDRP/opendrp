"""Customer installation records. No replicated customer directory."""

from datetime import datetime
from uuid import UUID, uuid4
import sqlalchemy as sa
from sqlalchemy.orm import Mapped, mapped_column
from app.core.database import Base


class State(Base):
    __tablename__ = "cx_state"
    singleton: Mapped[int] = mapped_column(
        sa.Integer(), primary_key=True, nullable=False
    )
    installation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    incarnation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    revision: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    frozen: Mapped[bool] = mapped_column(sa.Boolean(), nullable=False)
    journal_high: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (
        sa.CheckConstraint(
            "singleton=1 AND epoch>0 AND revision>0 AND journal_high>=0",
            name="ck_cx_state",
        ),
    )


class Period(Base):
    __tablename__ = "cx_period"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    link_id: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("mf_link.id", ondelete="RESTRICT"), nullable=False
    )
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    started: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    ended: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    package_version: Mapped[int | None] = mapped_column(sa.BigInteger(), nullable=True)
    theme_version: Mapped[int | None] = mapped_column(sa.BigInteger(), nullable=True)
    contact_code: Mapped[str | None] = mapped_column(sa.String(32), nullable=True)
    __table_args__ = (
        sa.CheckConstraint(
            "epoch>0 AND version>0 AND (ended IS NULL OR ended>=started)",
            name="ck_cx_period",
        ),
        sa.UniqueConstraint("link_id", "epoch"),
        sa.CheckConstraint(
            "(status='open' AND ended IS NULL) OR (status='closed' AND ended IS NOT NULL)",
            name="ck_cx_period_state",
        ),
        sa.Index(
            "ix_cx_period_status",
            "status",
            unique=True,
            postgresql_where=sa.text("ended IS NULL"),
            sqlite_where=sa.text("ended IS NULL"),
        ),
    )


class Mandate(Base):
    __tablename__ = "cx_mandate"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    category: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    evidence_ref: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    valid_from: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    valid_until: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "valid_until>valid_from AND version>0", name="ck_cx_mandate"
        ),
        sa.Index(
            "ix_cx_mandate_period_category_valid_until",
            "period",
            "category",
            "valid_until",
        ),
    )


class Package(Base):
    __tablename__ = "cx_package"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    code: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    targets: Mapped[dict] = mapped_column(sa.JSON(), nullable=False)
    effective_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    supersedes: Mapped[int | None] = mapped_column(sa.BigInteger(), nullable=True)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "version>0 AND code IN ('monitoring','support')", name="ck_cx_package"
        ),
        sa.UniqueConstraint("period", "version"),
    )


class Theme(Base):
    __tablename__ = "cx_theme"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    mandate: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    client_mandate: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    safe_name: Mapped[str] = mapped_column(sa.String(60), nullable=False)
    palette: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    brand: Mapped[bytes | None] = mapped_column(sa.LargeBinary(), nullable=True)
    client: Mapped[bytes | None] = mapped_column(sa.LargeBinary(), nullable=True)
    brand_hash: Mapped[str | None] = mapped_column(sa.String(64), nullable=True)
    client_hash: Mapped[str | None] = mapped_column(sa.String(64), nullable=True)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("version>0", name="ck_cx_theme"),
        sa.UniqueConstraint("period", "version"),
        sa.ForeignKeyConstraint(
            ["period", "mandate"],
            ["cx_mandate.period", "cx_mandate.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "client_mandate"],
            ["cx_mandate.period", "cx_mandate.id"],
            ondelete="RESTRICT",
        ),
    )


class Member(Base):
    __tablename__ = "cx_member"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    person: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    employment: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    approved_by: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    starts: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    ends: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    revoked: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "starts<ends AND version>0 AND person<>approved_by AND kind IN ('member','coordinator')",
            name="ck_cx_member",
        ),
        sa.Index("ix_cx_member_person_period", "person", "period"),
        sa.Index("ix_cx_member_period_kind_revoked", "period", "kind", "revoked"),
        sa.Index(
            "ix_cx_member_period_person",
            "period",
            "person",
            unique=True,
            postgresql_where=sa.text("revoked IS NULL"),
            sqlite_where=sa.text("revoked IS NULL"),
        ),
    )


class Publication(Base):
    __tablename__ = "cx_publication"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    ref: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    object_ref: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    source_digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    field_set: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    revision: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    expires: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    mandate: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    approved_by: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    approved_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "revision>0 AND kind IN ('asset','finding','case','report')",
            name="ck_cx_publication",
        ),
        sa.UniqueConstraint("period", "ref"),
        sa.ForeignKeyConstraint(
            ["period", "mandate"],
            ["cx_mandate.period", "cx_mandate.id"],
            ondelete="RESTRICT",
        ),
        sa.Index(
            "ix_cx_publication_period_state_kind_id", "period", "state", "kind", "id"
        ),
    )


class Recipient(Base):
    __tablename__ = "cx_recipient"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    publication: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    member: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    employment: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    ended: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("employment>0", name="ck_cx_recipient"),
        sa.ForeignKeyConstraint(
            ["period", "publication"],
            ["cx_publication.period", "cx_publication.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "member"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("publication", "member", "employment"),
        sa.Index(
            "ix_cx_recipient_member_ended_publication", "member", "ended", "publication"
        ),
    )


class Ticket(Base):
    __tablename__ = "cx_ticket"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    ref: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    author: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    publication: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    coordinator: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    package_version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    priority: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    category: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    state: Mapped[str] = mapped_column(sa.String(24), nullable=False)
    previous: Mapped[str | None] = mapped_column(sa.String(24), nullable=True)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    created: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    last_seq: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    predecessor: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("version>0 AND last_seq>=0", name="ck_cx_ticket"),
        sa.ForeignKeyConstraint(
            ["period", "author"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "coordinator"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "publication"],
            ["cx_publication.period", "cx_publication.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "predecessor"],
            ["cx_ticket.period", "cx_ticket.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("period", "ref"),
        sa.ForeignKeyConstraint(
            ["period", "package_version"],
            ["cx_package.period", "cx_package.version"],
            ondelete="RESTRICT",
        ),
        sa.Index(
            "ix_cx_ticket_period_author_state_created_id",
            "period",
            "author",
            "state",
            "created",
            "id",
        ),
        sa.Index(
            "ix_cx_ticket_period_coordinator_state_created_id",
            "period",
            "coordinator",
            "state",
            "created",
            "id",
        ),
    )


class Event(Base):
    __tablename__ = "cx_event"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    ticket: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    seq: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    code: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    reason_code: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    actor: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    authority_version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    attestation_ref: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("seq>0", name="ck_cx_event"),
        sa.ForeignKeyConstraint(
            ["period", "ticket"],
            ["cx_ticket.period", "cx_ticket.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("ticket", "seq"),
    )


class Goal(Base):
    __tablename__ = "cx_goal"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    ticket: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    target_seconds: Mapped[int] = mapped_column(sa.Integer(), nullable=False)
    due: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True), nullable=False)
    achieved: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    breached_at: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "version>0 AND target_seconds>0 AND kind IN ('reaction','result')",
            name="ck_cx_goal",
        ),
        sa.ForeignKeyConstraint(
            ["period", "ticket"],
            ["cx_ticket.period", "cx_ticket.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("ticket", "kind"),
        sa.Index(
            "ix_cx_goal_due_ticket",
            "due",
            "ticket",
            unique=False,
            postgresql_where=sa.text("achieved IS NULL"),
            sqlite_where=sa.text("achieved IS NULL"),
        ),
    )


class Command(Base):
    __tablename__ = "cx_command"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    generation: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    actor: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    family: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    key: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    action: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    version: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    result_ref: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    audit_ref: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    expires: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    applied: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    __table_args__ = (
        sa.CheckConstraint("version>=0", name="ck_cx_command"),
        sa.UniqueConstraint("actor", "generation", "key"),
    )


class Intent(Base):
    __tablename__ = "cx_intent"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    event_id: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    goal_id: Mapped[UUID | None] = mapped_column(sa.Uuid(), nullable=True)
    stage: Mapped[str] = mapped_column(sa.String(20), nullable=False)
    recipient: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    revision: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    available: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    lease: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "(event_id IS NULL) <> (goal_id IS NULL)", name="ck_cx_intent"
        ),
        sa.ForeignKeyConstraint(
            ["period", "event_id"],
            ["cx_event.period", "cx_event.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "goal_id"], ["cx_goal.period", "cx_goal.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["period", "recipient"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("event_id", "stage", "recipient"),
        sa.UniqueConstraint("goal_id", "stage", "recipient"),
        sa.Index("ix_cx_intent_status_available_id", "status", "available", "id"),
    )


class Inbox(Base):
    __tablename__ = "cx_inbox"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    intent: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    seen: Mapped[datetime | None] = mapped_column(
        sa.DateTime(timezone=True), nullable=True
    )
    delivered: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.ForeignKeyConstraint(
            ["period", "intent"],
            ["cx_intent.period", "cx_intent.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("intent"),
    )


class Checkpoint(Base):
    __tablename__ = "cx_checkpoint"
    id: Mapped[UUID] = mapped_column(
        sa.Uuid(), primary_key=True, nullable=False, default=uuid4
    )
    period: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("cx_period.id", ondelete="RESTRICT"), nullable=False
    )
    epoch: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    seq: Mapped[int] = mapped_column(sa.BigInteger(), nullable=False)
    inventory_digest: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    verified_by: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    witness_ref: Mapped[UUID] = mapped_column(sa.Uuid(), nullable=False)
    result: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    checked_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), nullable=False
    )
    __table_args__ = (
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("epoch>0 AND seq>=0", name="ck_cx_checkpoint"),
        sa.UniqueConstraint("period", "epoch", "seq", "result"),
    )
