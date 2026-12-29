"""Session policy and authentication evidence foundations."""
from alembic import op
import sqlalchemy as sa

revision = "0010_session_policies"
down_revision = "0009_external_identity"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("jobs", sa.Column("session_authority", sa.JSON(), nullable=True))
    op.create_table(
        "eam_session_policies",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("selector", sa.String(16), nullable=False),
        sa.Column("selector_id", sa.Uuid(), nullable=True),
        sa.Column("legacy_role", sa.String(16), nullable=True),
        sa.Column("phase", sa.String(16), nullable=False),
        sa.Column("idle_minutes", sa.Integer(), nullable=False),
        sa.Column("absolute_hours", sa.Integer(), nullable=False),
        sa.Column("proof_minutes", sa.Integer(), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("operations", sa.JSON(), nullable=False),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("transition_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approval_license_version", sa.BigInteger(), nullable=True),
        sa.Column("approval_grace_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("retired_by", sa.Uuid(), nullable=True),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("version >= 1", name="ck_eam_session_policy_version"),
        sa.CheckConstraint("selector IN ('installation','managed','legacy_role','manual_group','user')",
                           name="ck_eam_session_policy_selector"),
        sa.CheckConstraint("(selector IN ('installation','managed') AND selector_id IS NULL AND legacy_role IS NULL) OR "
                           "(selector IN ('manual_group','user') AND selector_id IS NOT NULL AND legacy_role IS NULL) OR "
                           "(selector = 'legacy_role' AND selector_id IS NULL AND legacy_role IS NOT NULL AND legacy_role IN ('admin','analyst','viewer'))",
                           name="ck_eam_session_policy_target"),
        sa.CheckConstraint("phase IN ('draft','scheduled','enforced','retired')",
                           name="ck_eam_session_policy_phase"),
        sa.CheckConstraint("idle_minutes BETWEEN 5 AND 60 AND absolute_hours BETWEEN 1 AND 24 "
                           "AND idle_minutes < absolute_hours * 60 AND proof_minutes BETWEEN 1 AND 15",
                           name="ck_eam_session_policy_limits"),
        sa.CheckConstraint("transition_end >= effective_at", name="ck_eam_session_policy_transition"),
        sa.CheckConstraint("(approval_license_version IS NULL AND approval_grace_end IS NULL AND approved_by IS NULL AND approved_at IS NULL) OR "
                           "(approval_license_version IS NOT NULL AND approval_license_version >= 1 AND approval_grace_end IS NOT NULL AND approval_grace_end > transition_end AND approved_by IS NOT NULL AND approved_at IS NOT NULL)",
                           name="ck_eam_session_policy_approval"),
        sa.CheckConstraint("phase <> 'scheduled' OR approval_license_version IS NOT NULL",
                           name="ck_eam_session_policy_scheduled"),
        sa.CheckConstraint("(phase = 'retired' AND retired_at IS NOT NULL AND retired_by IS NOT NULL) OR "
                           "(phase <> 'retired' AND retired_at IS NULL AND retired_by IS NULL)",
                           name="ck_eam_session_policy_retirement"),
    )
    op.create_index("ix_eam_session_policy_installation", "eam_session_policies", ["installation_id", "phase"])
    op.create_table(
        "eam_family_assurance",
        sa.Column("family_id", sa.Uuid(), sa.ForeignKey("drp_refresh_families.family_id", ondelete="CASCADE"),
                  primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("factor", sa.String(16), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("authenticated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_activity", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("floor", sa.JSON(), nullable=True),
        sa.Column("access_version", sa.BigInteger(), nullable=False),
        sa.Column("provider_key", sa.String(64), nullable=True),
        sa.Column("provider_version", sa.BigInteger(), nullable=True),
        sa.CheckConstraint("version >= 1 AND access_version >= 1", name="ck_eam_family_assurance_version"),
        sa.CheckConstraint("(provider_key IS NULL AND provider_version IS NULL) OR (provider_key IS NOT NULL AND provider_version >= 1)",
                           name="ck_eam_family_assurance_provider"),
        sa.CheckConstraint("method IN ('password','oidc')", name="ck_eam_family_assurance_method"),
        sa.CheckConstraint("factor IS NULL OR factor IN ('local_totp','verified_idp')",
                           name="ck_eam_family_assurance_factor"),
        sa.CheckConstraint("(factor IS NULL AND verified_at IS NULL AND valid_until IS NULL) OR "
                           "(factor IS NOT NULL AND verified_at IS NOT NULL AND "
                           "(valid_until IS NULL OR valid_until > verified_at))",
                           name="ck_eam_family_assurance_evidence"),
        sa.CheckConstraint("last_activity >= authenticated_at AND "
                           "(absolute_until IS NULL OR absolute_until > authenticated_at)",
                           name="ck_eam_family_assurance_time"),
    )
    op.create_table(
        "eam_provider_assurance_profiles",
        sa.Column("installation_id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("provider_key", sa.String(64), primary_key=True, nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("client_id", sa.String(255), nullable=False),
        sa.Column("accepted_acr", sa.JSON(), nullable=False),
        sa.Column("required_amr", sa.JSON(), nullable=False),
        sa.Column("max_age_seconds", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by", sa.Uuid(), nullable=False),
        sa.CheckConstraint("version >= 1 AND max_age_seconds BETWEEN 1 AND 900",
                           name="ck_eam_provider_assurance_version_age"),
    )

    op.create_table(
        "eam_session_proof_receipts",
        sa.Column("receipt_hash", sa.String(64), primary_key=True, nullable=False),
        sa.Column("family_id", sa.Uuid(), sa.ForeignKey("drp_refresh_families.family_id", ondelete="CASCADE"), nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("purpose", sa.String(32), nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("policy_revision", sa.BigInteger(), nullable=False),
        sa.Column("access_version", sa.BigInteger(), nullable=False),
        sa.Column("assurance_version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("policy_revision >= 1 AND access_version >= 1 AND assurance_version >= 1",
                           name="ck_eam_session_receipt_versions"),
        sa.CheckConstraint("expires_at > created_at AND (consumed_at IS NULL OR consumed_at >= created_at)",
                           name="ck_eam_session_receipt_time"),
    )
    op.create_index("ix_eam_session_receipt_family", "eam_session_proof_receipts", ["family_id"])


def downgrade():
    for table in ("eam_session_policies", "eam_family_assurance", "eam_provider_assurance_profiles",
                  "eam_session_proof_receipts"):
        if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM " + table + ")")):
            raise RuntimeError("Session policy history requires the current schema")
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM jobs WHERE session_authority IS NOT NULL)")):
        raise RuntimeError("Session-bound work requires the current schema")
    op.drop_column("jobs", "session_authority")
    op.drop_table("eam_session_proof_receipts")
    op.drop_table("eam_provider_assurance_profiles")
    op.drop_table("eam_family_assurance")
    op.drop_table("eam_session_policies")
