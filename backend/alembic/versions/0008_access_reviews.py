"""Preserve review snapshots and decisions separately."""
from alembic import op
import sqlalchemy as sa

revision = "0008_access_reviews"
down_revision = "0007_delegation"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "eam_reviews",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("reviewer_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=False),
        sa.Column("checksum", sa.String(64), nullable=False),
        sa.CheckConstraint("kind IN ('assignment','limit','grant')", name="ck_eam_review_kind"),
        sa.CheckConstraint("revision > 0 AND version > 0 AND due_at > created_at", name="ck_eam_review_period"),
    )
    op.create_index("ix_eam_review_queue", "eam_reviews", ["installation_id", "reviewer_id", "due_at"])
    op.create_index("ix_eam_review_subject", "eam_reviews", ["installation_id", "kind", "target_id", "version"])
    op.create_table(
        "eam_review_decisions",
        sa.Column("review_id", sa.Uuid(), sa.ForeignKey("eam_reviews.id", ondelete="RESTRICT"), nullable=False, primary_key=True),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.CheckConstraint("decision IN ('keep','revoke') AND revision > 0", name="ck_eam_review_decision"),
    )
    op.create_index("ix_eam_review_request", "eam_review_decisions", ["request_id"])


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS (SELECT 1 FROM eam_reviews)")):
        raise RuntimeError("Access review history requires the current schema")
    op.drop_table("eam_review_decisions")
    op.drop_table("eam_reviews")
