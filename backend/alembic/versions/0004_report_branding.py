"""Store immutable report presentation versions separately from report data."""

from alembic import op
import sqlalchemy as sa

revision = "0004_report_branding"
down_revision = "0003_installation_license"
branch_labels = None
depends_on = None


def upgrade():
    versions = op.create_table(
        "report_branding_versions",
        sa.Column("version", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("accent_color", sa.String(7), nullable=False),
        sa.Column("logo_png", sa.LargeBinary(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("version >= 1", name="ck_report_branding_version_positive"),
        sa.CheckConstraint("length(display_name) BETWEEN 1 AND 120", name="ck_report_branding_name_length"),
        sa.CheckConstraint("length(accent_color) = 7", name="ck_report_branding_color_length"),
        sa.CheckConstraint(
            "logo_png IS NULL OR length(logo_png) BETWEEN 1 AND 524288",
            name="ck_report_branding_logo_size",
        ),
    )
    profile = op.create_table(
        "report_branding_profile",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column(
            "current_version", sa.BigInteger(),
            sa.ForeignKey("report_branding_versions.version", name="fk_branding_profile_version", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.CheckConstraint("id = 1", name="ck_report_branding_profile_singleton"),
    )
    op.bulk_insert(versions, [{"version": 1, "display_name": "OpenDRP", "accent_color": "#16A34A"}])
    op.bulk_insert(profile, [{"id": 1, "current_version": 1}])
    op.add_column("reports", sa.Column("template", sa.String(32), server_default="standard", nullable=False))
    op.add_column("reports", sa.Column("sections", sa.JSON(none_as_null=True), nullable=True))
    op.add_column("reports", sa.Column("branding_version", sa.BigInteger(), nullable=True))
    # PostgreSQL is the migrated deployment database. SQLite tests also build
    # these constraints from the ORM metadata.
    op.create_foreign_key(
        "fk_reports_branding_version", "reports", "report_branding_versions",
        ["branding_version"], ["version"], ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "ck_reports_template_snapshot", "reports",
        "(template = 'standard' AND sections IS NULL AND branding_version IS NULL) OR "
        "(template = 'executive_v1' AND sections IS NOT NULL AND branding_version IS NOT NULL)",
    )
    op.create_index("ix_reports_branding_version", "reports", ["branding_version"])


def downgrade():
    op.drop_index("ix_reports_branding_version", table_name="reports")
    op.drop_constraint("ck_reports_template_snapshot", "reports", type_="check")
    op.drop_constraint("fk_reports_branding_version", "reports", type_="foreignkey")
    op.drop_column("reports", "branding_version")
    op.drop_column("reports", "sections")
    op.drop_column("reports", "template")
    op.drop_table("report_branding_profile")
    op.drop_table("report_branding_versions")
