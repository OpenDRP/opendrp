"""Verified external identities and independently leased group membership."""
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, ForeignKey, Index, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class IdentityLink(Base):
    __tablename__ = "eam_identity_links"
    __table_args__ = (
        UniqueConstraint("installation_id", "issuer", "subject", name="uq_eam_identity_pair"),
        Index("ix_eam_identity_user", "user_id"),
        CheckConstraint("state IN ('pending','approved','suspended','revoked') AND version >= 1", name="ck_eam_identity_state"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(Uuid)
    issuer: Mapped[str] = mapped_column(String(512))
    subject: Mapped[str] = mapped_column(String(255))
    provider_key: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"))
    state: Mapped[str] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    approved_by: Mapped[UUID | None] = mapped_column(Uuid)
    proof_issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IdentityMapping(Base):
    __tablename__ = "eam_identity_mappings"
    __table_args__ = (
        UniqueConstraint("installation_id", "provider_key", "external_group", "group_id", name="uq_eam_identity_mapping"),
        Index("ix_eam_identity_mapping_group", "group_id"),
        CheckConstraint("version >= 1", name="ck_eam_identity_mapping_version"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    installation_id: Mapped[UUID] = mapped_column(Uuid)
    provider_key: Mapped[str] = mapped_column(String(64))
    external_group: Mapped[str] = mapped_column(String(255))
    group_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("eam_user_groups.id", ondelete="RESTRICT"))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    created_by: Mapped[UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IdentityMembership(Base):
    __tablename__ = "eam_identity_memberships"
    __table_args__ = (
        UniqueConstraint("link_id", "mapping_id", name="uq_eam_identity_membership"),
        Index("ix_eam_identity_membership_mapping", "mapping_id"),
        CheckConstraint("state IN ('active','withdrawn','retired') AND version >= 1 AND mapping_version >= 1 AND valid_until > verified_at", name="ck_eam_identity_membership_state"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    link_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("eam_identity_links.id", ondelete="RESTRICT"))
    mapping_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("eam_identity_mappings.id", ondelete="RESTRICT"))
    mapping_version: Mapped[int] = mapped_column(BigInteger)
    license_version: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence_digest: Mapped[str] = mapped_column(String(64))


class IdentitySession(Base):
    __tablename__ = "eam_identity_sessions"
    __table_args__ = (
        Index("ix_eam_identity_session_link", "link_id"),
        CheckConstraint("link_version >= 1", name="ck_eam_identity_session_version"),
    )

    family_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("drp_refresh_families.family_id", ondelete="CASCADE"), primary_key=True)
    link_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("eam_identity_links.id", ondelete="RESTRICT"))
    link_version: Mapped[int] = mapped_column(BigInteger)

class IdentityProviderControl(Base):
    __tablename__ = "eam_identity_providers"
    __table_args__ = (
        CheckConstraint("version >= 1", name="ck_eam_identity_provider_version"),
    )

    installation_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    provider_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    suspended: Mapped[bool] = mapped_column(Boolean, default=False)
    version: Mapped[int] = mapped_column(BigInteger, default=1)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor_id: Mapped[UUID] = mapped_column(Uuid)
