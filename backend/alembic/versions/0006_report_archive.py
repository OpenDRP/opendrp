"""Keep restricted report bytes and publication state in the audit transaction."""
from alembic import op
import sqlalchemy as sa

revision = "0006_report_archive"
down_revision = "0005_access_management"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "eam_report_files",
        sa.Column("report_id", sa.Uuid(), nullable=False),
        sa.Column("phase", sa.String(16), nullable=False),
        sa.Column("seal", sa.String(64), nullable=False),
        sa.Column("payload", sa.LargeBinary(), nullable=True),
        sa.PrimaryKeyConstraint("report_id"),
        sa.ForeignKeyConstraint(["report_id"], ["eam_report_proofs.report_id"],
                                name="fk_eam_report_files_proof", ondelete="CASCADE"),
        sa.CheckConstraint("length(seal) = 64", name="ck_eam_report_files_seal"),
        sa.CheckConstraint(
            "(phase IN ('queued','cancelled') AND payload IS NULL) OR "
            "(phase = 'ready' AND payload IS NOT NULL AND length(payload) BETWEEN 1 AND 67108864)",
            name="ck_eam_report_files_phase",
        ),
    )


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT count(*) FROM eam_report_files")) or op.get_bind().scalar(
        sa.text("SELECT count(*) FROM reports WHERE status = 'restricted'")
    ):
        raise RuntimeError("Restore a verified backup before removing the restricted archive")
    op.drop_table("eam_report_files")
