"""Add disabled Enterprise Access Management storage.

Existing users retain their original role and legacy access mode. The
migration does not infer local credential provenance or create assignments.
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_access_management"
down_revision = "0004_report_branding"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("access_mode", sa.String(16), server_default="legacy", nullable=False))
    op.add_column("users", sa.Column("access_version", sa.BigInteger(), server_default="1", nullable=False))
    op.add_column("users", sa.Column("local_recovery_ready", sa.Boolean(), server_default=sa.text("false"), nullable=False))
    op.create_check_constraint("ck_users_access_mode", "users", "access_mode IN ('legacy', 'managed')")
    op.create_check_constraint("ck_users_access_version", "users", "access_version >= 1")
    op.create_table(
        "eam_policy",
        sa.Column("id", sa.Integer, primary_key=True, autoincrement=False),
        sa.Column("revision", sa.BigInteger, nullable=False, server_default="1"),
        sa.Column("protected_enrollment", sa.Boolean, nullable=False, server_default=sa.text("false")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("id = 1", name="ck_eam_policy_singleton"),
        sa.CheckConstraint("revision >= 1", name="ck_eam_policy_revision"),
    )
    op.create_table(
        "eam_roles",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("name_key", sa.String(120), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("version", sa.BigInteger, nullable=False, server_default="1"),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("length(trim(name)) >= 1 AND name_key = lower(trim(name))", name="ck_eam_roles_name"),
        sa.CheckConstraint("version >= 1", name="ck_eam_roles_version"),
        sa.UniqueConstraint("name_key", name="uq_eam_roles_name"),
    )
    op.create_table(
        "eam_user_groups",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("name_key", sa.String(120), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("version", sa.BigInteger, nullable=False, server_default="1"),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("length(trim(name)) >= 1 AND name_key = lower(trim(name))", name="ck_eam_user_groups_name"),
        sa.CheckConstraint("version >= 1", name="ck_eam_user_groups_version"),
        sa.UniqueConstraint("name_key", name="uq_eam_user_groups_name"),
    )
    op.create_table(
        "eam_asset_groups",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("name_key", sa.String(120), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("version", sa.BigInteger, nullable=False, server_default="1"),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("length(trim(name)) >= 1 AND name_key = lower(trim(name))", name="ck_eam_asset_groups_name"),
        sa.CheckConstraint("version >= 1", name="ck_eam_asset_groups_version"),
        sa.UniqueConstraint("name_key", name="uq_eam_asset_groups_name"),
    )
    op.create_table(
        "eam_role_actions",
        sa.Column("role_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_roles.id", name="fk_eam_role_actions_role_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("action", sa.String(32), primary_key=True),
        sa.CheckConstraint("action IN ('assets.read', 'findings.read', 'findings.triage', 'dashboard.read', 'reports.read', 'reports.generate', 'exports.create', 'sensitive.read')", name="ck_eam_role_actions_action"),
    )
    op.create_table(
        "eam_user_group_members",
        sa.Column("group_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_user_groups.id", name="fk_eam_user_group_members_group_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", name="fk_eam_user_group_members_user_id", ondelete="RESTRICT"), primary_key=True),
    )
    op.create_index("ix_eam_user_group_members_user", "eam_user_group_members", ["user_id"])
    op.create_table(
        "eam_asset_group_members",
        sa.Column("group_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_asset_groups.id", name="fk_eam_asset_group_members_group_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_id", sa.Uuid(as_uuid=True), sa.ForeignKey("assets.id", name="fk_eam_asset_group_members_asset_id", ondelete="RESTRICT"), primary_key=True),
    )
    op.create_index("ix_eam_asset_group_members_asset", "eam_asset_group_members", ["asset_id"])
    op.create_table(
        "eam_assignments",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", name="fk_eam_assignments_user_id", ondelete="RESTRICT"), nullable=True),
        sa.Column("user_group_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_user_groups.id", name="fk_eam_assignments_user_group_id", ondelete="RESTRICT"), nullable=True),
        sa.Column("role_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_roles.id", name="fk_eam_assignments_role_id", ondelete="RESTRICT"), nullable=False),
        sa.Column("asset_group_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_asset_groups.id", name="fk_eam_assignments_asset_group_id", ondelete="RESTRICT"), nullable=False),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.text("true")),
        sa.Column("created_by", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", name="fk_eam_assignments_created_by", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("(user_id IS NULL AND user_group_id IS NOT NULL) OR (user_id IS NOT NULL AND user_group_id IS NULL)", name="ck_eam_assignments_one_subject"),
        sa.UniqueConstraint("user_id", "role_id", "asset_group_id", name="uq_eam_assignments_user"),
        sa.UniqueConstraint("user_group_id", "role_id", "asset_group_id", name="uq_eam_assignments_group"),
    )
    op.create_index("ix_eam_assignments_role", "eam_assignments", ["role_id"])
    op.create_index("ix_eam_assignments_asset_group", "eam_assignments", ["asset_group_id"])
    op.create_index("ix_eam_assignments_creator", "eam_assignments", ["created_by"])
    op.create_table(
        "eam_report_proofs",
        sa.Column("report_id", sa.Uuid(as_uuid=True), sa.ForeignKey("reports.id", name="fk_eam_report_proofs_report_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("installation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("actor_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", name="fk_eam_report_proofs_actor_id", ondelete="SET NULL"), nullable=True),
        sa.Column("asset_group_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("policy_revision", sa.BigInteger, nullable=False),
        sa.Column("format_version", sa.Integer, nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("artifact_sha256", sa.String(64), nullable=False),
        sa.Column("source_manifest", sa.JSON(none_as_null=True), nullable=False),
        sa.Column("sensitive", sa.Boolean, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("policy_revision >= 1 AND format_version >= 1", name="ck_eam_report_proofs_versions"),
        sa.CheckConstraint("action = 'reports.generate'", name="ck_eam_report_proofs_action"),
        sa.CheckConstraint("length(artifact_sha256) = 64", name="ck_eam_report_proofs_digest"),
    )
    op.create_index("ix_eam_report_proofs_actor", "eam_report_proofs", ["actor_id"])
    op.create_table(
        "eam_report_assets",
        sa.Column("report_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_report_proofs.report_id", name="fk_eam_report_assets_report_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_id", sa.Uuid(as_uuid=True), primary_key=True),
    )
    op.create_index("ix_eam_report_assets_asset", "eam_report_assets", ["asset_id"])
    op.create_table(
        "eam_report_recipients",
        sa.Column("report_id", sa.Uuid(as_uuid=True), sa.ForeignKey("eam_report_proofs.report_id", name="fk_eam_report_recipients_report_id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", name="fk_eam_report_recipients_user_id", ondelete="CASCADE"), primary_key=True),
    )
    op.create_index("ix_eam_report_recipients_user", "eam_report_recipients", ["user_id"])
    op.execute("INSERT INTO eam_policy(id, revision, protected_enrollment) VALUES (1, 1, false)")


def downgrade():
    # Refuse to discard EAM state or reopen access to a restricted account.
    # Offline SQL downgrade cannot establish these invariants.
    conn = op.get_bind()
    if conn.execute(sa.text(
        "SELECT count(*) FROM users WHERE access_mode <> 'legacy' OR access_version <> 1"
    )).scalar_one():
        raise RuntimeError("Access management downgrade refused: user access state")
    if conn.execute(sa.text(
        "SELECT count(*) FROM eam_policy WHERE id=1 AND revision=1 AND NOT protected_enrollment"
    )).scalar_one() != 1:
        raise RuntimeError("Access management downgrade refused: policy state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_roles")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_roles state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_user_groups")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_user_groups state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_asset_groups")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_asset_groups state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_role_actions")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_role_actions state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_user_group_members")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_user_group_members state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_asset_group_members")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_asset_group_members state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_assignments")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_assignments state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_report_proofs")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_report_proofs state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_report_assets")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_report_assets state")
    if conn.execute(sa.text("SELECT count(*) FROM eam_report_recipients")).scalar_one():
        raise RuntimeError("Access management downgrade refused: retained eam_report_recipients state")
    op.drop_table("eam_report_recipients")
    op.drop_table("eam_report_assets")
    op.drop_table("eam_report_proofs")
    op.drop_table("eam_assignments")
    op.drop_table("eam_asset_group_members")
    op.drop_table("eam_user_group_members")
    op.drop_table("eam_role_actions")
    op.drop_table("eam_asset_groups")
    op.drop_table("eam_user_groups")
    op.drop_table("eam_roles")
    op.drop_table("eam_policy")
    op.drop_constraint("ck_users_access_version", "users", type_="check")
    op.drop_constraint("ck_users_access_mode", "users", type_="check")
    op.drop_column("users", "local_recovery_ready")
    op.drop_column("users", "access_version")
    op.drop_column("users", "access_mode")
