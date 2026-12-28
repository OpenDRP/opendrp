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
        Index("ix_eam_assignments_end", "ends_at"),
        CheckConstraint("version >= 1 AND ((starts_at IS NULL AND ends_at IS NULL) OR "
                        "(starts_at IS NOT NULL AND ends_at IS NOT NULL AND ends_at > starts_at "
                        "AND basis IS NOT NULL))", name="ck_eam_assignment_period"),
        CheckConstraint("revoked_at IS NULL OR NOT is_active", name="ck_eam_assignment_revoked"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("users.id", name="fk_eam_assignments_user_id", ondelete="RESTRICT"), nullable=True)
    user_group_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_user_groups.id", name="fk_eam_assignments_user_group_id", ondelete="RESTRICT"), nullable=True)
    role_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_roles.id", name="fk_eam_assignments_role_id", ondelete="RESTRICT"), nullable=False)
    asset_group_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), ForeignKey("eam_asset_groups.id", name="fk_eam_assignments_asset_group_id", ondelete="RESTRICT"), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"), default=True)
    version: Mapped[int] = mapped_column(BigInteger, default=1, server_default="1")
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    basis: Mapped[str | None] = mapped_column(String(240))
    author_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(Uuid)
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


class DelegationLimit(Base):
    """One approved tuple per independent limit. Keep closed decisions for audit."""
    __tablename__ = "eam_limits"
    __table_args__ = (
        CheckConstraint("ends_at > starts_at AND max_seconds > 0 AND version > 0", name="ck_eam_limit_period"),
        Index("ix_eam_limit_actor", "delegate_id", "ends_at"),
        Index("ix_eam_limit_role", "role_id"),
        Index("ix_eam_limit_people", "people_id"),
        Index("ix_eam_limit_scope", "scope_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    installation_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    delegate_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    author_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    role_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    people_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    scope_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    version: Mapped[int] = mapped_column(BigInteger)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    max_seconds: Mapped[int] = mapped_column(BigInteger)
    basis: Mapped[str] = mapped_column(String(240))
    snapshot: Mapped[dict] = mapped_column(JSON)
    excluded: Mapped[list] = mapped_column(JSON, default=list)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    reason: Mapped[str | None] = mapped_column(String(48))


class DelegationCandidate(Base):
    """Active references only. Removing a row never alters the approved snapshot."""
    __tablename__ = "eam_candidates"
    __table_args__ = (
        Index("ix_eam_candidate_user", "user_id"),
        Index("ix_eam_candidate_delegate", "delegate_id"),
        Index("ix_eam_candidate_role", "role_id"),
        Index("ix_eam_candidate_people", "people_id"),
        Index("ix_eam_candidate_scope", "scope_id"),
        CheckConstraint("user_id <> delegate_id", name="ck_eam_candidate_other"),
    )

    limit_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_limits.id", ondelete="RESTRICT"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True)
    delegate_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="RESTRICT"))
    role_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_roles.id", ondelete="RESTRICT"))
    people_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_user_groups.id", ondelete="RESTRICT"))
    scope_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_asset_groups.id", ondelete="RESTRICT"))


class DelegationPath(Base):
    """Only an independent assignment may back a path. Detach before deletion."""
    __tablename__ = "eam_paths"
    __table_args__ = (
        UniqueConstraint("limit_id", "source_id", "asset_id", "action", name="uq_eam_path"),
        CheckConstraint("action IN ('assets.read','findings.read','findings.triage','dashboard.read')",
                        name="ck_eam_path_action"),
        CheckConstraint("(lost_at IS NOT NULL AND live_id IS NULL AND live_asset IS NULL) OR "
                        "(lost_at IS NULL AND live_id IS NOT NULL AND live_asset IS NOT NULL "
                        "AND live_id = source_id AND live_asset = asset_id)", name="ck_eam_path_live"),
        Index("ix_eam_path_assignment", "live_id"),
        Index("ix_eam_path_asset", "live_asset"),
        Index("ix_eam_path_group", "member_group"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    limit_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_limits.id", ondelete="RESTRICT"))
    source_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    source_version: Mapped[int] = mapped_column(BigInteger)
    member_group: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    action: Mapped[str] = mapped_column(String(32))
    live_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("eam_assignments.id", ondelete="RESTRICT"))
    live_asset: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="RESTRICT"))
    lost_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DelegatedGrant(Base):
    __tablename__ = "eam_delegated"
    __table_args__ = (
        CheckConstraint("starts_at < ends_at AND recipient_id <> delegate_id AND version >= 1",
                        name="ck_eam_delegated_period"),
        Index("ix_eam_delegated_recipient", "recipient_id", "ends_at"),
        Index("ix_eam_delegated_actor", "delegate_id", "ends_at"),
        UniqueConstraint("limit_id", "recipient_id", "starts_at", "version", name="uq_eam_delegated"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    limit_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_limits.id", ondelete="RESTRICT"))
    limit_version: Mapped[int] = mapped_column(BigInteger)
    version: Mapped[int] = mapped_column(BigInteger)
    delegate_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    recipient_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    path_ids: Mapped[list] = mapped_column(JSON)
    basis: Mapped[str] = mapped_column(String(240))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    reason: Mapped[str | None] = mapped_column(String(48))


class DelegationReceipt(Base):
    __tablename__ = "eam_receipts"
    installation_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    operation: Mapped[str] = mapped_column(String(32), primary_key=True)
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    revision: Mapped[int] = mapped_column(BigInteger)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence: Mapped[dict] = mapped_column(JSON)


class AccessReview(Base):
    """An immutable assignment snapshot. Historical identities survive removal."""
    __tablename__ = "eam_reviews"
    __table_args__ = (
        CheckConstraint("kind IN ('assignment','limit','grant')", name="ck_eam_review_kind"),
        CheckConstraint("revision > 0 AND version > 0 AND due_at > created_at", name="ck_eam_review_period"),
        Index("ix_eam_review_queue", "installation_id", "reviewer_id", "due_at"),
        Index("ix_eam_review_subject", "installation_id", "kind", "target_id", "version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    installation_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    reviewer_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    requested_by: Mapped[uuid.UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    version: Mapped[int] = mapped_column(BigInteger)
    revision: Mapped[int] = mapped_column(BigInteger)
    snapshot: Mapped[dict] = mapped_column(JSON)
    checksum: Mapped[str] = mapped_column(String(64))


class AccessDecision(Base):
    """Exactly one outcome per review. A batch shares a decision receipt."""
    __tablename__ = "eam_review_decisions"
    __table_args__ = (
        CheckConstraint("decision IN ('keep','revoke') AND revision > 0", name="ck_eam_review_decision"),
        Index("ix_eam_review_request", "request_id"),
    )

    review_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("eam_reviews.id", ondelete="RESTRICT"), primary_key=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    request_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    decision: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(BigInteger)
    evidence: Mapped[dict] = mapped_column(JSON)
