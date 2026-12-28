"""Time-bound independent assignments and single-recipient delegation."""
from alembic import op
import sqlalchemy as sa

revision = "0007_delegation"
down_revision = "0006_report_archive"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("eam_assignments", sa.Column("version", sa.BigInteger(), nullable=False, server_default='1'))
    op.add_column("eam_assignments", sa.Column("starts_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("eam_assignments", sa.Column("ends_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("eam_assignments", sa.Column("basis", sa.String(240), nullable=True))
    op.add_column("eam_assignments", sa.Column("author_id", sa.Uuid(), nullable=True))
    op.add_column("eam_assignments", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("eam_assignments", sa.Column("revoked_by", sa.Uuid(), nullable=True))
    op.create_check_constraint("ck_eam_assignment_period", "eam_assignments", 'version >= 1 AND ((starts_at IS NULL AND ends_at IS NULL) OR (starts_at IS NOT NULL AND ends_at IS NOT NULL AND ends_at > starts_at AND basis IS NOT NULL))')
    op.create_check_constraint("ck_eam_assignment_revoked", "eam_assignments", 'revoked_at IS NULL OR NOT is_active')
    op.create_index("ix_eam_assignments_end", "eam_assignments", ['ends_at'])
    op.create_table(
        "eam_limits",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("delegate_id", sa.Uuid(), nullable=False),
        sa.Column("author_id", sa.Uuid(), nullable=False),
        sa.Column("role_id", sa.Uuid(), nullable=False),
        sa.Column("people_id", sa.Uuid(), nullable=False),
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("max_seconds", sa.BigInteger(), nullable=False),
        sa.Column("basis", sa.String(240), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=False),
        sa.Column("excluded", sa.JSON(), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by", sa.Uuid(), nullable=True),
        sa.Column("reason", sa.String(48), nullable=True),
        sa.CheckConstraint('ends_at > starts_at AND max_seconds > 0 AND version > 0', name='ck_eam_limit_period'),
    )
    op.create_index("ix_eam_limit_actor", "eam_limits", ['delegate_id', 'ends_at'])
    op.create_index("ix_eam_limit_role", "eam_limits", ['role_id'])
    op.create_index("ix_eam_limit_people", "eam_limits", ['people_id'])
    op.create_index("ix_eam_limit_scope", "eam_limits", ['scope_id'])
    op.create_table(
        "eam_candidates",
        sa.Column("limit_id", sa.Uuid(), sa.ForeignKey("eam_limits.id", ondelete="RESTRICT"), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True),
        sa.Column("delegate_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("role_id", sa.Uuid(), sa.ForeignKey("eam_roles.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("people_id", sa.Uuid(), sa.ForeignKey("eam_user_groups.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("scope_id", sa.Uuid(), sa.ForeignKey("eam_asset_groups.id", ondelete="RESTRICT"), nullable=False),
        sa.CheckConstraint("user_id <> delegate_id", name="ck_eam_candidate_other"),
    )
    op.create_index("ix_eam_candidate_user", "eam_candidates", ["user_id"])
    op.create_index("ix_eam_candidate_delegate", "eam_candidates", ["delegate_id"])
    op.create_index("ix_eam_candidate_role", "eam_candidates", ["role_id"])
    op.create_index("ix_eam_candidate_people", "eam_candidates", ["people_id"])
    op.create_index("ix_eam_candidate_scope", "eam_candidates", ["scope_id"])
    op.create_table(
        "eam_paths",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("limit_id", sa.Uuid(), sa.ForeignKey('eam_limits.id', ondelete='RESTRICT'), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("source_version", sa.BigInteger(), nullable=False),
        sa.Column("member_group", sa.Uuid(), nullable=True),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("live_id", sa.Uuid(), sa.ForeignKey('eam_assignments.id', ondelete='RESTRICT'), nullable=True),
        sa.Column("live_asset", sa.Uuid(), sa.ForeignKey('assets.id', ondelete='RESTRICT'), nullable=True),
        sa.Column("lost_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint('limit_id', 'source_id', 'asset_id', 'action', name='uq_eam_path'),
        sa.CheckConstraint("action IN ('assets.read','findings.read','findings.triage','dashboard.read')", name='ck_eam_path_action'),
        sa.CheckConstraint('(lost_at IS NOT NULL AND live_id IS NULL AND live_asset IS NULL) OR (lost_at IS NULL AND live_id IS NOT NULL AND live_asset IS NOT NULL AND live_id = source_id AND live_asset = asset_id)', name='ck_eam_path_live'),
    )
    op.create_index("ix_eam_path_assignment", "eam_paths", ['live_id'])
    op.create_index("ix_eam_path_asset", "eam_paths", ['live_asset'])
    op.create_index("ix_eam_path_group", "eam_paths", ['member_group'])
    op.create_table(
        "eam_delegated",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("limit_id", sa.Uuid(), sa.ForeignKey('eam_limits.id', ondelete='RESTRICT'), nullable=False),
        sa.Column("limit_version", sa.BigInteger(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("delegate_id", sa.Uuid(), nullable=False),
        sa.Column("recipient_id", sa.Uuid(), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("path_ids", sa.JSON(), nullable=False),
        sa.Column("basis", sa.String(240), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by", sa.Uuid(), nullable=True),
        sa.Column("reason", sa.String(48), nullable=True),
        sa.CheckConstraint('starts_at < ends_at AND recipient_id <> delegate_id AND version >= 1', name='ck_eam_delegated_period'),
        sa.UniqueConstraint('limit_id', 'recipient_id', 'starts_at', 'version', name='uq_eam_delegated'),
    )
    op.create_index("ix_eam_delegated_recipient", "eam_delegated", ['recipient_id', 'ends_at'])
    op.create_index("ix_eam_delegated_actor", "eam_delegated", ['delegate_id', 'ends_at'])
    op.create_table(
        "eam_receipts",
        sa.Column("installation_id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("actor_id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("operation", sa.String(32), nullable=False, primary_key=True),
        sa.Column("request_id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
    )


def downgrade():
    for table in ("eam_limits", "eam_candidates", "eam_paths", "eam_delegated", "eam_receipts"):
        if op.get_bind().scalar(sa.text(f"SELECT EXISTS (SELECT 1 FROM {table})")):
            raise RuntimeError("Reconcile delegation history and restore a verified backup")
    if op.get_bind().scalar(sa.text(
        "SELECT EXISTS (SELECT 1 FROM eam_assignments WHERE starts_at IS NOT NULL OR "
        "version <> 1 OR revoked_at IS NOT NULL OR basis IS NOT NULL OR author_id IS NOT NULL)"
    )):
        raise RuntimeError("Cannot remove assignment history or temporary boundaries")
    op.drop_index("ix_eam_assignments_end", table_name="eam_assignments")
    op.drop_table("eam_receipts")
    op.drop_table("eam_delegated")
    op.drop_table("eam_paths")
    op.drop_table("eam_candidates")
    op.drop_table("eam_limits")
    op.drop_constraint("ck_eam_assignment_revoked", "eam_assignments", type_="check")
    op.drop_constraint("ck_eam_assignment_period", "eam_assignments", type_="check")
    op.drop_column("eam_assignments", "revoked_by")
    op.drop_column("eam_assignments", "revoked_at")
    op.drop_column("eam_assignments", "author_id")
    op.drop_column("eam_assignments", "basis")
    op.drop_column("eam_assignments", "ends_at")
    op.drop_column("eam_assignments", "starts_at")
    op.drop_column("eam_assignments", "version")
