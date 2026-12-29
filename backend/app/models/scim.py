"""Inbound directory state. The source and installation form the FK boundary."""

from datetime import datetime
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Source(Base):
    __tablename__ = "eam_scim_sources"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "id", name="uq_scim_sources_0"),
        sa.UniqueConstraint("installation_id", "name", name="uq_scim_sources_1"),
        sa.CheckConstraint(
            "state IN ('draft','active','incident','quarantined','retired') AND baseline>=0 AND trust_version>0",
            name="ck_scim_sources_2",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_sources_3"),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    name: Mapped[str] = mapped_column(sa.String(128))
    state: Mapped[str] = mapped_column(sa.String(16))
    provider_key: Mapped[str] = mapped_column(sa.String(64))
    issuer: Mapped[str] = mapped_column(sa.String(512))
    client_id: Mapped[str] = mapped_column(sa.String(255))
    org: Mapped[str] = mapped_column(sa.String(128))
    profile: Mapped[str] = mapped_column(sa.String(32))
    trust_version: Mapped[int] = mapped_column(sa.BigInteger())
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    sequence: Mapped[int] = mapped_column(sa.BigInteger())
    configuration: Mapped[dict] = mapped_column(sa.JSON())
    last_success: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    reconciled_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    baseline: Mapped[int] = mapped_column(sa.BigInteger())
    cutoff: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Credential(Base):
    __tablename__ = "eam_scim_credentials"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_credentials_0"),
        sa.UniqueConstraint("key_id", name="uq_scim_credentials_1"),
        sa.Index("ix_scim_credentials_2", "source_id", "revoked_at"),
        sa.CheckConstraint("ends_at>starts_at AND epoch>0", name="ck_scim_credentials_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_credentials_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_credentials_5"),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    key_id: Mapped[str] = mapped_column(sa.String(64))
    digest: Mapped[str] = mapped_column(sa.String(64))
    scopes: Mapped[str] = mapped_column(sa.String(32))
    epoch: Mapped[int] = mapped_column(sa.BigInteger())
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    trust_version: Mapped[int] = mapped_column(sa.BigInteger())
    starts_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    ends_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    last_used: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Person(Base):
    __tablename__ = "eam_scim_users"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_users_0"),
        sa.Index(
            "uq_scim_users_1",
            "installation_id",
            "source_id",
            "comparison_key",
            unique=True,
            postgresql_where=sa.text("deleted_at IS NULL"),
            sqlite_where=sa.text("deleted_at IS NULL"),
        ),
        sa.Index("ix_scim_users_2", "installation_id", "source_id", "external_id"),
        sa.CheckConstraint("length(user_name)>0", name="ck_scim_users_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_users_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_users_5"),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    user_name: Mapped[str] = mapped_column(sa.String(255))
    comparison_key: Mapped[str] = mapped_column(sa.String(255))
    external_id: Mapped[str | None] = mapped_column(sa.String(255))
    active: Mapped[bool] = mapped_column(sa.Boolean())
    profile: Mapped[dict] = mapped_column(sa.JSON())
    work_mail: Mapped[str | None] = mapped_column(sa.String(254))
    deleted_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Group(Base):
    __tablename__ = "eam_scim_groups"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_groups_0"),
        sa.Index(
            "uq_scim_groups_1",
            "installation_id",
            "source_id",
            "comparison_key",
            unique=True,
            postgresql_where=sa.text("deleted_at IS NULL"),
            sqlite_where=sa.text("deleted_at IS NULL"),
        ),
        sa.Index("ix_scim_groups_2", "installation_id", "source_id", "external_id"),
        sa.CheckConstraint("length(display_name)>0", name="ck_scim_groups_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_groups_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_groups_5"),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    display_name: Mapped[str] = mapped_column(sa.String(255))
    comparison_key: Mapped[str] = mapped_column(sa.String(768))
    external_id: Mapped[str | None] = mapped_column(sa.String(255))
    deleted_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Member(Base):
    __tablename__ = "eam_scim_members"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_members_0"),
        sa.UniqueConstraint("group_id", "person_id", name="uq_scim_members_1"),
        sa.Index("ix_scim_members_2", "person_id", "group_id"),
        sa.CheckConstraint(
            "state IN ('eligible','withdrawn','requested','retired')", name="ck_scim_members_3"
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_members_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_members_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "group_id"],
            ["eam_scim_groups.installation_id", "eam_scim_groups.source_id", "eam_scim_groups.id"],
            ondelete="RESTRICT",
            name="fk_scim_members_6",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "person_id"],
            ["eam_scim_users.installation_id", "eam_scim_users.source_id", "eam_scim_users.id"],
            ondelete="RESTRICT",
            name="fk_scim_members_7",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    group_id: Mapped[UUID] = mapped_column(sa.Uuid())
    person_id: Mapped[UUID] = mapped_column(sa.Uuid())
    requested: Mapped[bool] = mapped_column(sa.Boolean())
    state: Mapped[str] = mapped_column(sa.String(16))
    positive_after: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    last_removed_version: Mapped[int | None] = mapped_column(sa.BigInteger())


class Period(Base):
    __tablename__ = "eam_scim_periods"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_periods_0"),
        sa.UniqueConstraint("person_id", "sequence", name="uq_scim_periods_1"),
        sa.Index(
            "uq_scim_periods_2",
            "person_id",
            unique=True,
            postgresql_where=sa.text("ended_at IS NULL"),
            sqlite_where=sa.text("ended_at IS NULL"),
        ),
        sa.CheckConstraint(
            "state IN ('prepared','verified','enabled','suspended','return_pending','ended','quarantined') AND sequence>0",
            name="ck_scim_periods_3",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_periods_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_periods_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "person_id"],
            ["eam_scim_users.installation_id", "eam_scim_users.source_id", "eam_scim_users.id"],
            ondelete="RESTRICT",
            name="fk_scim_periods_6",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    person_id: Mapped[UUID] = mapped_column(sa.Uuid())
    sequence: Mapped[int] = mapped_column(sa.BigInteger())
    state: Mapped[str] = mapped_column(sa.String(24))
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    reason: Mapped[str] = mapped_column(sa.String(64))
    local_deny: Mapped[bool] = mapped_column(sa.Boolean())
    started_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    paused_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Anchor(Base):
    __tablename__ = "eam_scim_anchors"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_anchors_0"),
        sa.Index("ix_scim_anchors_1", "installation_id", "provider_key", "digest"),
        sa.Index(
            "uq_scim_anchors_2",
            "installation_id",
            "provider_key",
            "digest",
            unique=True,
            postgresql_where=sa.text("state = 'verified'"),
            sqlite_where=sa.text("state = 'verified'"),
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_anchors_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_anchors_4"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "person_id"],
            ["eam_scim_users.installation_id", "eam_scim_users.source_id", "eam_scim_users.id"],
            ondelete="RESTRICT",
            name="fk_scim_anchors_5",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    org: Mapped[str] = mapped_column(sa.String(128))
    provider_key: Mapped[str] = mapped_column(sa.String(64))
    digest: Mapped[str] = mapped_column(sa.String(64))
    person_id: Mapped[UUID] = mapped_column(sa.Uuid())
    state: Mapped[str] = mapped_column(sa.String(16))
    retired_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Binding(Base):
    __tablename__ = "eam_scim_bindings"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_bindings_0"),
        sa.UniqueConstraint("period_id", name="uq_scim_bindings_1"),
        sa.Index(
            "uq_scim_bindings_2",
            "installation_id",
            "user_id",
            unique=True,
            postgresql_where=sa.text("mode = 'owner' AND admission <> 'ended'"),
            sqlite_where=sa.text("mode = 'owner' AND admission <> 'ended'"),
        ),
        sa.Index("ix_scim_bindings_3", "link_id"),
        sa.CheckConstraint(
            "mode IN ('owner','link','membership') AND admission IN ('pending','approved','blocked','ended')",
            name="ck_scim_bindings_4",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_bindings_5",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_bindings_6"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "period_id"],
            ["eam_scim_periods.installation_id", "eam_scim_periods.source_id", "eam_scim_periods.id"],
            ondelete="RESTRICT",
            name="fk_scim_bindings_7",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "anchor_id"],
            ["eam_scim_anchors.installation_id", "eam_scim_anchors.source_id", "eam_scim_anchors.id"],
            ondelete="RESTRICT",
            name="fk_scim_bindings_8",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    period_id: Mapped[UUID] = mapped_column(sa.Uuid())
    user_id: Mapped[UUID | None] = mapped_column(sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"))
    link_id: Mapped[UUID | None] = mapped_column(
        sa.Uuid(), sa.ForeignKey("eam_identity_links.id", ondelete="RESTRICT")
    )
    link_version: Mapped[int | None] = mapped_column(sa.BigInteger())
    user_version: Mapped[int | None] = mapped_column(sa.BigInteger())
    mode: Mapped[str] = mapped_column(sa.String(16))
    admission: Mapped[str] = mapped_column(sa.String(16))
    approved_by: Mapped[UUID | None] = mapped_column(sa.Uuid())
    approval_version: Mapped[int | None] = mapped_column(sa.BigInteger())
    rule_version: Mapped[int] = mapped_column(sa.BigInteger())
    anchor_id: Mapped[UUID | None] = mapped_column(sa.Uuid())
    subject_digest: Mapped[str | None] = mapped_column(sa.String(64))
    barrier: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))


class Mapping(Base):
    __tablename__ = "eam_scim_mappings"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_mappings_0"),
        sa.Index(
            "uq_scim_mappings_1",
            "installation_id",
            "identity_mapping_id",
            unique=True,
            postgresql_where=sa.text("state = 'active'"),
            sqlite_where=sa.text("state = 'active'"),
        ),
        sa.Index("ix_scim_mappings_2", "group_id"),
        sa.Index("ix_scim_mappings_3", "identity_mapping_id"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_mappings_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_mappings_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "group_id"],
            ["eam_scim_groups.installation_id", "eam_scim_groups.source_id", "eam_scim_groups.id"],
            ondelete="RESTRICT",
            name="fk_scim_mappings_6",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    group_id: Mapped[UUID] = mapped_column(sa.Uuid())
    identity_mapping_id: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("eam_identity_mappings.id", ondelete="RESTRICT")
    )
    mapping_version: Mapped[int] = mapped_column(sa.BigInteger())
    target_id: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("eam_user_groups.id", ondelete="RESTRICT")
    )
    provider_key: Mapped[str] = mapped_column(sa.String(64))
    state: Mapped[str] = mapped_column(sa.String(16))
    barrier: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    actor_id: Mapped[UUID] = mapped_column(sa.Uuid())
    generation: Mapped[UUID] = mapped_column(sa.Uuid())


class Evidence(Base):
    __tablename__ = "eam_scim_evidence"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_evidence_0"),
        sa.UniqueConstraint("membership_id", "membership_version", name="uq_scim_evidence_1"),
        sa.Index("ix_scim_evidence_2", "binding_id", "valid_until"),
        sa.CheckConstraint("valid_until>verified_at", name="ck_scim_evidence_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_evidence_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "binding_id"],
            ["eam_scim_bindings.installation_id", "eam_scim_bindings.source_id", "eam_scim_bindings.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_6",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "mapping_id"],
            ["eam_scim_mappings.installation_id", "eam_scim_mappings.source_id", "eam_scim_mappings.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_7",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "member_id"],
            ["eam_scim_members.installation_id", "eam_scim_members.source_id", "eam_scim_members.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_8",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    binding_id: Mapped[UUID] = mapped_column(sa.Uuid())
    mapping_id: Mapped[UUID] = mapped_column(sa.Uuid())
    member_id: Mapped[UUID] = mapped_column(sa.Uuid())
    membership_id: Mapped[UUID] = mapped_column(
        sa.Uuid(), sa.ForeignKey("eam_identity_memberships.id", ondelete="RESTRICT")
    )
    membership_version: Mapped[int] = mapped_column(sa.BigInteger())
    binding_version: Mapped[int] = mapped_column(sa.BigInteger())
    mapping_version: Mapped[int] = mapped_column(sa.BigInteger())
    member_version: Mapped[int] = mapped_column(sa.BigInteger())
    period_version: Mapped[int] = mapped_column(sa.BigInteger())
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    trust_version: Mapped[int] = mapped_column(sa.BigInteger())
    license_version: Mapped[int] = mapped_column(sa.BigInteger())
    challenge_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    issued_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    verified_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    valid_until: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))


class Change(Base):
    __tablename__ = "eam_scim_changes"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_changes_0"),
        sa.UniqueConstraint("source_id", "sequence", name="uq_scim_changes_1"),
        sa.UniqueConstraint("source_id", "generation", "operation_id", name="uq_scim_changes_2"),
        sa.Index("ix_scim_changes_3", "target_id", "created_at"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_changes_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_changes_5"),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    sequence: Mapped[int] = mapped_column(sa.BigInteger())
    actor_kind: Mapped[str] = mapped_column(sa.String(16))
    actor_id: Mapped[UUID | None] = mapped_column(sa.Uuid())
    key_id: Mapped[str | None] = mapped_column(sa.String(64))
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    operation: Mapped[str] = mapped_column(sa.String(64))
    target_id: Mapped[UUID | None] = mapped_column(sa.Uuid())
    digest: Mapped[str] = mapped_column(sa.String(64))
    operation_id: Mapped[str | None] = mapped_column(sa.String(128))
    revision: Mapped[int] = mapped_column(sa.BigInteger())
    outcome: Mapped[str] = mapped_column(sa.String(32))
    correlation: Mapped[str] = mapped_column(sa.String(64))
    effect: Mapped[dict] = mapped_column(sa.JSON())


class Impact(Base):
    __tablename__ = "eam_scim_impacts"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_impacts_0"),
        sa.Index("ix_scim_impacts_1", "installation_id", "created_at", "target_id"),
        sa.Index("ix_scim_impacts_2", "source_id", "created_at", "target_id"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_impacts_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_impacts_4"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "change_id"],
            ["eam_scim_changes.installation_id", "eam_scim_changes.source_id", "eam_scim_changes.id"],
            ondelete="RESTRICT",
            name="fk_scim_impacts_5",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    change_id: Mapped[UUID] = mapped_column(sa.Uuid())
    target_id: Mapped[UUID] = mapped_column(sa.Uuid())
    kind: Mapped[str] = mapped_column(sa.String(32))
    prior: Mapped[int] = mapped_column(sa.BigInteger())
    current: Mapped[int] = mapped_column(sa.BigInteger())


class Incident(Base):
    __tablename__ = "eam_scim_incidents"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_incidents_0"),
        sa.Index("ix_scim_incidents_1", "source_id", "state"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_incidents_2",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_incidents_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "change_id"],
            ["eam_scim_changes.installation_id", "eam_scim_changes.source_id", "eam_scim_changes.id"],
            ondelete="RESTRICT",
            name="fk_scim_incidents_4",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    change_id: Mapped[UUID] = mapped_column(sa.Uuid())
    reason: Mapped[str] = mapped_column(sa.String(64))
    state: Mapped[str] = mapped_column(sa.String(16))
    baseline: Mapped[int] = mapped_column(sa.BigInteger())
    threshold: Mapped[int] = mapped_column(sa.BigInteger())
    targets: Mapped[list] = mapped_column(sa.JSON())
    resolved_by: Mapped[UUID | None] = mapped_column(sa.Uuid())
    resolved_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class Checkpoint(Base):
    __tablename__ = "eam_scim_reconciliations"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_reconciliations_0"),
        sa.UniqueConstraint(
            "source_id", "generation", "reference", "ordinal", name="uq_scim_reconciliations_1"
        ),
        sa.CheckConstraint("total>0 AND ordinal>=0 AND ordinal<total", name="ck_scim_reconciliations_2"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_reconciliations_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_reconciliations_4"),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    sequence: Mapped[int] = mapped_column(sa.BigInteger())
    reference: Mapped[str] = mapped_column(sa.String(128))
    digest: Mapped[str] = mapped_column(sa.String(64))
    total: Mapped[int] = mapped_column(sa.BigInteger())
    ordinal: Mapped[int] = mapped_column(sa.BigInteger())
    entries: Mapped[int] = mapped_column(sa.BigInteger())
    phase: Mapped[str] = mapped_column(sa.String(16))
    verified_by: Mapped[UUID] = mapped_column(sa.Uuid())
    approved_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    baseline: Mapped[int] = mapped_column(sa.BigInteger())


class Outbox(Base):
    __tablename__ = "eam_scim_outbox"
    __table_args__ = (
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_outbox_0"),
        sa.UniqueConstraint("change_id", "action", "subject_id", name="uq_scim_outbox_1"),
        sa.Index("ix_scim_outbox_2", "state", "next_at"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_outbox_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_outbox_4"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "change_id"],
            ["eam_scim_changes.installation_id", "eam_scim_changes.source_id", "eam_scim_changes.id"],
            ondelete="RESTRICT",
            name="fk_scim_outbox_5",
        ),
    )

    id: Mapped[UUID] = mapped_column(sa.Uuid(), primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(sa.Uuid())
    source_id: Mapped[UUID] = mapped_column(sa.Uuid())
    version: Mapped[int] = mapped_column(sa.BigInteger(), default=1)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    change_id: Mapped[UUID] = mapped_column(sa.Uuid())
    subject_id: Mapped[UUID] = mapped_column(sa.Uuid())
    generation: Mapped[UUID] = mapped_column(sa.Uuid())
    action: Mapped[str] = mapped_column(sa.String(32))
    effect_version: Mapped[int] = mapped_column(sa.BigInteger())
    state: Mapped[str] = mapped_column(sa.String(16))
    attempts: Mapped[int] = mapped_column(sa.BigInteger())
    next_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
