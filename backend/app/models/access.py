"""Persistent access policy. No commercial route is activated by these tables.

Each database represents one installation. A report proof preserves historical
asset and group IDs even after removal; each recipient check must verify
them against current policy rather than recreate membership by name.
"""
from datetime import datetime
import uuid

from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Index,
    Integer, JSON, LargeBinary, String, Text, UniqueConstraint, Uuid, func, text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class AccessPolicy(Base):
    __tablename__ = "eam_policy"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_eam_policy_singleton"),
        CheckConstraint("revision >= 1", name="ck_eam_policy_revision"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    revision: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1", default=1)
    protected_enrollment: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"), default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccessRole(Base):
    __tablename__ = "eam_roles"
    __table_args__ = (
        CheckConstraint("length(trim(name)) >= 1 AND name_key = lower(trim(name))", name="ck_eam_roles_name"),
        CheckConstraint("version >= 1", name="ck_eam_roles_version"),
        UniqueConstraint("name_key", name="uq_eam_roles_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    name_key: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1", default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"), default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccessUserGroup(Base):
    __tablename__ = "eam_user_groups"
    __table_args__ = (
        CheckConstraint("length(trim(name)) >= 1 AND name_key = lower(trim(name))", name="ck_eam_user_groups_name"),
        CheckConstraint("version >= 1", name="ck_eam_user_groups_version"),
        UniqueConstraint("name_key", name="uq_eam_user_groups_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    name_key: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1", default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"), default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccessAssetGroup(Base):
    __tablename__ = "eam_asset_groups"
    __table_args__ = (
        CheckConstraint("length(trim(name)) >= 1 AND name_key = lower(trim(name))", name="ck_eam_asset_groups_name"),
        CheckConstraint("version >= 1", name="ck_eam_asset_groups_version"),
        UniqueConstraint("name_key", name="uq_eam_asset_groups_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    name_key: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1", default=1)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"), default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccessRoleAction(Base):
    __tablename__ = "eam_role_actions"
    __table_args__ = (
        CheckConstraint("action IN ('assets.read', 'findings.read', 'findings.triage', 'dashboard.read', 'reports.read', 'reports.generate', 'exports.create', 'sensitive.read')", name="ck_eam_role_actions_action"),
    )

    role_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_roles.id", name="fk_eam_role_actions_role_id", ondelete="CASCADE"), primary_key=True)
    action: Mapped[str] = mapped_column(String(32), primary_key=True)


class AccessUserGroupMember(Base):
    __tablename__ = "eam_user_group_members"
    __table_args__ = (
        Index("ix_eam_user_group_members_user", "user_id"),
    )

    group_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_user_groups.id", name="fk_eam_user_group_members_group_id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id", name="fk_eam_user_group_members_user_id", ondelete="RESTRICT"), primary_key=True)


class AccessAssetGroupMember(Base):
    __tablename__ = "eam_asset_group_members"
    __table_args__ = (
        Index("ix_eam_asset_group_members_asset", "asset_id"),
    )

    group_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_asset_groups.id", name="fk_eam_asset_group_members_group_id", ondelete="CASCADE"), primary_key=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("assets.id", name="fk_eam_asset_group_members_asset_id", ondelete="RESTRICT"), primary_key=True)


class AccessAssignment(Base):
    __tablename__ = "eam_assignments"
    __table_args__ = (
        CheckConstraint("(user_id IS NULL AND user_group_id IS NOT NULL) OR (user_id IS NOT NULL AND user_group_id IS NULL)", name="ck_eam_assignments_one_subject"),
        UniqueConstraint("user_id", "role_id", "asset_group_id", name="uq_eam_assignments_user"),
        UniqueConstraint("user_group_id", "role_id", "asset_group_id", name="uq_eam_assignments_group"),
        Index("ix_eam_assignments_role", "role_id"),
        Index("ix_eam_assignments_asset_group", "asset_group_id"),
        Index("ix_eam_assignments_creator", "created_by"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id", name="fk_eam_assignments_user_id", ondelete="RESTRICT"), nullable=True)
    user_group_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_user_groups.id", name="fk_eam_assignments_user_group_id", ondelete="RESTRICT"), nullable=True)
    role_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_roles.id", name="fk_eam_assignments_role_id", ondelete="RESTRICT"), nullable=False)
    asset_group_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_asset_groups.id", name="fk_eam_assignments_asset_group_id", ondelete="RESTRICT"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"), default=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id", name="fk_eam_assignments_created_by", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccessReportProof(Base):
    __tablename__ = "eam_report_proofs"
    __table_args__ = (
        CheckConstraint("policy_revision >= 1 AND format_version >= 1", name="ck_eam_report_proofs_versions"),
        CheckConstraint("action = 'reports.generate'", name="ck_eam_report_proofs_action"),
        CheckConstraint("length(artifact_sha256) = 64", name="ck_eam_report_proofs_digest"),
        Index("ix_eam_report_proofs_actor", "actor_id"),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("reports.id", name="fk_eam_report_proofs_report_id", ondelete="CASCADE"), primary_key=True)
    installation_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id", name="fk_eam_report_proofs_actor_id", ondelete="SET NULL"), nullable=True)
    asset_group_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    policy_revision: Mapped[int] = mapped_column(BigInteger, nullable=False)
    format_version: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    source_manifest: Mapped[dict] = mapped_column(JSON(none_as_null=True), nullable=False)
    sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AccessReportFile(Base):
    """Restricted results have no file-system path or global job."""
    __tablename__ = "eam_report_files"
    __table_args__ = (
        CheckConstraint("length(seal) = 64", name="ck_eam_report_files_seal"),
        CheckConstraint(
            "(phase IN ('queued','cancelled') AND payload IS NULL) OR "
            "(phase = 'ready' AND payload IS NOT NULL AND length(payload) BETWEEN 1 AND 67108864)",
            name="ck_eam_report_files_phase",
        ),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("eam_report_proofs.report_id",
                                      name="fk_eam_report_files_proof", ondelete="CASCADE"),
        primary_key=True,
    )
    phase: Mapped[str] = mapped_column(String(16), nullable=False)
    seal: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)


class AccessReportAsset(Base):
    __tablename__ = "eam_report_assets"
    __table_args__ = (
        Index("ix_eam_report_assets_asset", "asset_id"),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_report_proofs.report_id", name="fk_eam_report_assets_report_id", ondelete="CASCADE"), primary_key=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)


class AccessReportRecipient(Base):
    __tablename__ = "eam_report_recipients"
    __table_args__ = (
        Index("ix_eam_report_recipients_user", "user_id"),
    )

    report_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_report_proofs.report_id", name="fk_eam_report_recipients_report_id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id", name="fk_eam_report_recipients_user_id", ondelete="CASCADE"), primary_key=True)
