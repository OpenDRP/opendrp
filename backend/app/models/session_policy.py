"""Persistent foundations for the closed Enterprise Identity session policy."""
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, Integer, JSON, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class SessionPolicy(Base):
    __tablename__ = "eam_session_policies"
    __table_args__ = (
        CheckConstraint("version >= 1", name="ck_eam_session_policy_version"),
        CheckConstraint("selector IN ('installation','managed','legacy_role','manual_group','user')",
                        name="ck_eam_session_policy_selector"),
        CheckConstraint("(selector IN ('installation','managed') AND selector_id IS NULL AND legacy_role IS NULL) OR "
                        "(selector IN ('manual_group','user') AND selector_id IS NOT NULL AND legacy_role IS NULL) OR "
                        "(selector = 'legacy_role' AND selector_id IS NULL AND legacy_role IS NOT NULL AND legacy_role IN ('admin','analyst','viewer'))",
                        name="ck_eam_session_policy_target"),
        CheckConstraint("phase IN ('draft','scheduled','enforced','retired')",
                        name="ck_eam_session_policy_phase"),
        CheckConstraint("idle_minutes BETWEEN 5 AND 60 AND absolute_hours BETWEEN 1 AND 24 "
                        "AND idle_minutes < absolute_hours * 60 AND proof_minutes BETWEEN 1 AND 15",
                        name="ck_eam_session_policy_limits"),
        CheckConstraint("transition_end >= effective_at", name="ck_eam_session_policy_transition"),
        CheckConstraint("(approval_license_version IS NULL AND approval_grace_end IS NULL AND approved_by IS NULL AND approved_at IS NULL) OR "
                        "(approval_license_version IS NOT NULL AND approval_license_version >= 1 AND approval_grace_end IS NOT NULL AND approval_grace_end > transition_end AND approved_by IS NOT NULL AND approved_at IS NOT NULL)",
                        name="ck_eam_session_policy_approval"),
        CheckConstraint("phase <> 'scheduled' OR approval_license_version IS NOT NULL",
                        name="ck_eam_session_policy_scheduled"),
        CheckConstraint("(phase = 'retired' AND retired_at IS NOT NULL AND retired_by IS NOT NULL) OR "
                        "(phase <> 'retired' AND retired_at IS NULL AND retired_by IS NULL)",
                        name="ck_eam_session_policy_retirement"),
        Index("ix_eam_session_policy_installation", "installation_id", "phase"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(Uuid)
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    selector: Mapped[str] = mapped_column(String(16))
    selector_id: Mapped[UUID | None] = mapped_column(Uuid)
    legacy_role: Mapped[str | None] = mapped_column(String(16))
    phase: Mapped[str] = mapped_column(String(16))
    idle_minutes: Mapped[int] = mapped_column(Integer)
    absolute_hours: Mapped[int] = mapped_column(Integer)
    proof_minutes: Mapped[int] = mapped_column(Integer)
    factors: Mapped[list[str]] = mapped_column(JSON)
    operations: Mapped[list[str]] = mapped_column(JSON)
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    transition_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    approval_license_version: Mapped[int | None] = mapped_column(BigInteger)
    approval_grace_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approved_by: Mapped[UUID | None] = mapped_column(Uuid)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retired_by: Mapped[UUID | None] = mapped_column(Uuid)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FamilyAssurance(Base):
    __tablename__ = "eam_family_assurance"
    __table_args__ = (
        CheckConstraint("version >= 1 AND access_version >= 1", name="ck_eam_family_assurance_version"),
        CheckConstraint("(provider_key IS NULL AND provider_version IS NULL) OR (provider_key IS NOT NULL AND provider_version >= 1)",
                        name="ck_eam_family_assurance_provider"),
        CheckConstraint("method IN ('password','oidc')", name="ck_eam_family_assurance_method"),
        CheckConstraint("factor IS NULL OR factor IN ('local_totp','verified_idp')",
                        name="ck_eam_family_assurance_factor"),
        CheckConstraint("(factor IS NULL AND verified_at IS NULL AND valid_until IS NULL) OR "
                        "(factor IS NOT NULL AND verified_at IS NOT NULL AND "
                        "(valid_until IS NULL OR valid_until > verified_at))",
                        name="ck_eam_family_assurance_evidence"),
        CheckConstraint("last_activity >= authenticated_at AND "
                        "(absolute_until IS NULL OR absolute_until > authenticated_at)",
                        name="ck_eam_family_assurance_time"),
    )

    family_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("drp_refresh_families.family_id", ondelete="CASCADE"), primary_key=True,
    )
    installation_id: Mapped[UUID] = mapped_column(Uuid)
    method: Mapped[str] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    factor: Mapped[str | None] = mapped_column(String(16))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    authenticated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_activity: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    absolute_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    floor: Mapped[dict | None] = mapped_column(JSON)
    access_version: Mapped[int] = mapped_column(BigInteger)
    provider_key: Mapped[str | None] = mapped_column(String(64))
    provider_version: Mapped[int | None] = mapped_column(BigInteger)


class ProviderAssuranceProfile(Base):
    __tablename__ = "eam_provider_assurance_profiles"
    __table_args__ = (
        CheckConstraint("version >= 1 AND max_age_seconds BETWEEN 1 AND 900",
                        name="ck_eam_provider_assurance_version_age"),
    )

    installation_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    provider_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    issuer: Mapped[str] = mapped_column(String(512))
    client_id: Mapped[str] = mapped_column(String(255))
    accepted_acr: Mapped[list[str]] = mapped_column(JSON)
    required_amr: Mapped[list[str]] = mapped_column(JSON)
    max_age_seconds: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool]
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    approved_by: Mapped[UUID] = mapped_column(Uuid)



class SessionProofReceipt(Base):
    __tablename__ = "eam_session_proof_receipts"
    __table_args__ = (
        CheckConstraint("policy_revision >= 1 AND access_version >= 1 AND assurance_version >= 1",
                        name="ck_eam_session_receipt_versions"),
        CheckConstraint("expires_at > created_at AND (consumed_at IS NULL OR consumed_at >= created_at)",
                        name="ck_eam_session_receipt_time"),
        Index("ix_eam_session_receipt_family", "family_id"),
    )

    receipt_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    family_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("drp_refresh_families.family_id", ondelete="CASCADE"),
    )
    installation_id: Mapped[UUID] = mapped_column(Uuid)
    user_id: Mapped[UUID] = mapped_column(Uuid)
    purpose: Mapped[str] = mapped_column(String(32))
    request_hash: Mapped[str] = mapped_column(String(64))
    policy_revision: Mapped[int] = mapped_column(BigInteger)
    access_version: Mapped[int] = mapped_column(BigInteger)
    assurance_version: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
