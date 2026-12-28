"""Persist verified external identity and group evidence independently."""
from alembic import op
import sqlalchemy as sa

revision = "0009_external_identity"
down_revision = "0008_access_reviews"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "eam_identity_providers",
        sa.Column("installation_id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("provider_key", sa.String(64), primary_key=True, nullable=False),
        sa.Column("suspended", sa.Boolean(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.CheckConstraint("version >= 1", name="ck_eam_identity_provider_version"),
    )
    op.create_table(
        "eam_identity_links",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("provider_key", sa.String(64), nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("proof_issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "issuer", "subject", name="uq_eam_identity_pair"),
        sa.CheckConstraint("state IN ('pending','approved','suspended','revoked') AND version >= 1", name="ck_eam_identity_state"),
    )
    op.create_index("ix_eam_identity_user", "eam_identity_links", ["user_id"])
    op.create_table(
        "eam_identity_mappings",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("provider_key", sa.String(64), nullable=False),
        sa.Column("external_group", sa.String(255), nullable=False),
        sa.Column("group_id", sa.Uuid(), sa.ForeignKey("eam_user_groups.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "provider_key", "external_group", "group_id", name="uq_eam_identity_mapping"),
        sa.CheckConstraint("version >= 1", name="ck_eam_identity_mapping_version"),
    )
    op.create_index("ix_eam_identity_mapping_group", "eam_identity_mappings", ["group_id"])
    op.create_table(
        "eam_identity_memberships",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("link_id", sa.Uuid(), sa.ForeignKey("eam_identity_links.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("mapping_id", sa.Uuid(), sa.ForeignKey("eam_identity_mappings.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("mapping_version", sa.BigInteger(), nullable=False),
        sa.Column("license_version", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_digest", sa.String(64), nullable=False),
        sa.UniqueConstraint("link_id", "mapping_id", name="uq_eam_identity_membership"),
        sa.CheckConstraint("state IN ('active','withdrawn','retired') AND version >= 1 AND mapping_version >= 1 AND valid_until > verified_at", name="ck_eam_identity_membership_state"),
    )
    op.create_index("ix_eam_identity_membership_mapping", "eam_identity_memberships", ["mapping_id"])
    op.create_table(
        "eam_identity_sessions",
        sa.Column("family_id", sa.Uuid(), sa.ForeignKey("drp_refresh_families.family_id", ondelete="CASCADE"), primary_key=True, nullable=False),
        sa.Column("link_id", sa.Uuid(), sa.ForeignKey("eam_identity_links.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("link_version", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("link_version >= 1", name="ck_eam_identity_session_version"),
    )
    op.create_index("ix_eam_identity_session_link", "eam_identity_sessions", ["link_id"])


def downgrade():
    for table in ("eam_identity_providers", "eam_identity_links", "eam_identity_mappings", "eam_identity_memberships", "eam_identity_sessions"):
        if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM " + table + ")")):
            raise RuntimeError("External identity history requires the current schema")
    op.drop_table("eam_identity_sessions")
    op.drop_table("eam_identity_memberships")
    op.drop_table("eam_identity_mappings")
    op.drop_table("eam_identity_links")
    op.drop_table("eam_identity_providers")
