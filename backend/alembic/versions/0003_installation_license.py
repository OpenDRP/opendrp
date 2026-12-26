"""Add independent installation identity and license storage."""

from datetime import datetime, timezone
from uuid import uuid4

from alembic import op
import sqlalchemy as sa

revision = "0003_installation_license"
down_revision = "0002_connector_addon"
branch_labels = None
depends_on = None


def upgrade():
    table = op.create_table(
        "installation_license",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("deployment_id", sa.String(36), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("document", sa.Text(), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_installation_license_singleton"),
        sa.CheckConstraint("version >= 1 AND sequence >= 0", name="ck_installation_license_version"),
        sa.CheckConstraint(
            "(document IS NULL AND fingerprint IS NULL AND sequence = 0) OR "
            "(document IS NOT NULL AND fingerprint IS NOT NULL AND sequence > 0)",
            name="ck_installation_license_document",
        ),
    )
    op.bulk_insert(table, [{
        "id": 1, "deployment_id": str(uuid4()), "version": 1, "sequence": 0,
        "updated_at": datetime.now(timezone.utc),
    }])


def downgrade():
    op.drop_table("installation_license")
