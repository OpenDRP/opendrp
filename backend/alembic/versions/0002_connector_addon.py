"""Keep package selection and operator grants separate from worker data."""

from alembic import op
import sqlalchemy as sa

revision = "0002_connector_addon"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("drp_connectors", sa.Column("addon", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("drp_connectors", "addon")
