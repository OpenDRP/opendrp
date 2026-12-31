"""Install empty service administration tables. No automatic enrollment."""

from alembic import op
import sqlalchemy as sa

revision = "0014_mssp_foundation"
down_revision = "0013_operations"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "users",
        sa.Column("mf_only", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    with op.batch_alter_table("users") as batch:
        batch.create_check_constraint(
            "ck_mf_managed",
            "NOT mf_only OR (access_mode='managed' AND role='viewer' AND NOT local_recovery_ready)",
        )
    op.create_table(
        "mf_runtime",
        sa.Column("singleton", sa.Integer(), nullable=False, primary_key=True),
        sa.Column("mode", sa.String(10), nullable=False),
        sa.Column("deployment", sa.Uuid(), nullable=False),
        sa.Column("incarnation", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("quarantine", sa.Boolean(), nullable=False),
        sa.Column("checkpoint", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "singleton=1 AND mode IN ('provider','customer') AND epoch>=1 AND revision>=1",
            name="ck_mf_runtime",
        ),
    )
    op.create_table(
        "mf_customer",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("code", sa.String(24), nullable=False, unique=True),
        sa.Column("owner", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("mandate", sa.Uuid(), nullable=False, unique=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("version>=1", name="ck_mf_customer"),
    )
    op.create_table(
        "mf_link",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("customer", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.Uuid(), nullable=False),
        sa.Column("installation", sa.Uuid(), nullable=False),
        sa.Column("incarnation", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("profile", sa.BigInteger(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("confirmed", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("epoch>=1 AND version>=1 AND profile>=1", name="ck_mf_link"),
    )
    op.create_index(
        "ix_mf_link_installation",
        "mf_link",
        ["installation"],
        unique=True,
        postgresql_where=sa.text("closed IS NULL"),
        sqlite_where=sa.text("closed IS NULL"),
    )
    op.create_index(
        "ix_mf_link_customer",
        "mf_link",
        ["customer"],
        unique=True,
        postgresql_where=sa.text("closed IS NULL"),
        sqlite_where=sa.text("closed IS NULL"),
    )
    op.create_table(
        "mf_peer",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pin", sa.String(64), nullable=False, unique=True),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(14), nullable=False),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("epoch>=1", name="ck_mf_peer"),
    )
    op.create_table(
        "mf_offer",
        sa.Column(
            "link",
            sa.Uuid(),
            sa.ForeignKey("mf_link.id"),
            nullable=False,
            primary_key=True,
        ),
        sa.Column("digest", sa.String(64), nullable=False, unique=True),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("version>=1", name="ck_mf_offer"),
    )
    op.create_table(
        "mf_slot",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column(
            "customer", sa.Uuid(), sa.ForeignKey("mf_customer.id"), nullable=False
        ),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("installation", sa.Uuid(), nullable=False),
        sa.Column("reserved", sa.DateTime(timezone=True), nullable=False),
        sa.Column("released", sa.DateTime(timezone=True), nullable=True),
        sa.Column("evidence", sa.Uuid(), nullable=True),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "version>=1 AND ((released IS NULL) = (evidence IS NULL))",
            name="ck_mf_slot",
        ),
    )
    op.create_index(
        "ix_mf_slot_installation",
        "mf_slot",
        ["installation"],
        unique=True,
        postgresql_where=sa.text("released IS NULL"),
        sqlite_where=sa.text("released IS NULL"),
    )
    op.create_index(
        "ix_mf_slot_customer",
        "mf_slot",
        ["customer"],
        unique=True,
        postgresql_where=sa.text("released IS NULL"),
        sqlite_where=sa.text("released IS NULL"),
    )
    op.create_index(
        "ix_mf_slot_link",
        "mf_slot",
        ["link"],
        unique=True,
        postgresql_where=sa.text("released IS NULL"),
        sqlite_where=sa.text("released IS NULL"),
    )
    op.create_table(
        "mf_assignment",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("person", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("employment", sa.BigInteger(), nullable=False),
        sa.Column("team", sa.Uuid(), nullable=False),
        sa.Column("operator", sa.Uuid(), nullable=False, unique=True),
        sa.Column("permission", sa.String(18), nullable=False),
        sa.Column("starts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("revoked", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "ends>starts AND permission IN ('supervisor','operator')",
            name="ck_mf_assignment",
        ),
    )
    op.create_index(
        "ix_mf_assignment_link_person",
        "mf_assignment",
        ["link", "person"],
        unique=True,
        postgresql_where=sa.text("revoked IS NULL"),
        sqlite_where=sa.text("revoked IS NULL"),
    )
    op.create_table(
        "mf_actor",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("operator", sa.Uuid(), nullable=False),
        sa.Column(
            "person", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False, unique=True
        ),
        sa.Column("employment", sa.BigInteger(), nullable=False),
        sa.Column("approval", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(12), nullable=False),
        sa.Column("revoked", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("kind='restricted'", name="ck_mf_actor"),
    )
    op.create_index(
        "ix_mf_actor_link_operator", "mf_actor", ["link", "operator"], unique=True
    )
    op.create_table(
        "mf_request",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("operator", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("opened", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("minutes", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "version>=1 AND purpose IN ('review','urgent') AND minutes BETWEEN 1 AND 60 AND (purpose <> 'urgent' OR minutes<=15)",
            name="ck_mf_request",
        ),
    )
    op.create_table(
        "mf_decision",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("request", sa.Uuid(), sa.ForeignKey("mf_request.id"), nullable=False),
        sa.Column("actor", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("stage", sa.String(20), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.Uuid(), nullable=False),
        sa.CheckConstraint("version>=1", name="ck_mf_decision"),
    )
    op.create_index(
        "ix_mf_decision_request_stage_version",
        "mf_decision",
        ["request", "stage", "version"],
        unique=True,
    )
    op.create_table(
        "mf_grant",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column(
            "request",
            sa.Uuid(),
            sa.ForeignKey("mf_request.id"),
            nullable=False,
            unique=True,
        ),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("operator", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("person", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("family", sa.Uuid(), nullable=True),
        sa.Column("peer_session", sa.Uuid(), nullable=True),
        sa.Column("starts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends", sa.DateTime(timezone=True), nullable=False),
        sa.Column("policy", sa.BigInteger(), nullable=False),
        sa.Column("credential", sa.BigInteger(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("reason", sa.String(24), nullable=False),
        sa.Column(
            "incident", sa.Uuid(), sa.ForeignKey("ops_incident.id"), nullable=True
        ),
        sa.Column("shape", sa.String(64), nullable=True),
        sa.Column("code", sa.Uuid(), nullable=False, unique=True),
        sa.CheckConstraint("ends>starts AND version>=1", name="ck_mf_grant"),
    )
    op.create_index(
        "ix_mf_grant_link_person_ends",
        "mf_grant",
        ["link", "person", "ends"],
        unique=False,
    )
    op.create_table(
        "mf_meeting",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("grant_id", sa.Uuid(), sa.ForeignKey("mf_grant.id"), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False, unique=True),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used", sa.DateTime(timezone=True), nullable=True),
        sa.Column("family", sa.Uuid(), nullable=False),
        sa.CheckConstraint("until IS NOT NULL", name="ck_mf_meeting"),
    )
    op.create_table(
        "mf_command",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("actor", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("family", sa.Uuid(), nullable=False),
        sa.Column("link", sa.Uuid(), nullable=True),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("key", sa.Uuid(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("target", sa.String(64), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("license_version", sa.BigInteger(), nullable=False),
        sa.Column("until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.String(20), nullable=False),
        sa.Column("applied", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("version>=1", name="ck_mf_command"),
    )
    op.create_index(
        "ix_mf_command_actor_key", "mf_command", ["actor", "key"], unique=True
    )
    op.create_table(
        "mf_outbox",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("retry_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ack", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.CheckConstraint("epoch>=1 AND seq>=1 AND attempts>=0", name="ck_mf_outbox"),
    )
    op.create_index(
        "ix_mf_outbox_link_epoch_seq",
        "mf_outbox",
        ["link", "epoch", "seq"],
        unique=True,
    )
    op.create_index(
        "ix_mf_outbox_retry_at_lease",
        "mf_outbox",
        ["retry_at", "lease"],
        unique=False,
        postgresql_where=sa.text("ack IS NULL"),
        sqlite_where=sa.text("ack IS NULL"),
    )
    op.create_table(
        "mf_inbox",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("link", sa.Uuid(), sa.ForeignKey("mf_link.id"), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("epoch>=1 AND seq>=1", name="ck_mf_inbox"),
    )
    op.create_index(
        "ix_mf_inbox_link_epoch_seq", "mf_inbox", ["link", "epoch", "seq"], unique=True
    )
    op.create_table(
        "mf_checkpoint",
        sa.Column("id", sa.Uuid(), nullable=False, primary_key=True),
        sa.Column("seq", sa.BigInteger(), nullable=False, unique=True),
        sa.Column("incarnation", sa.Uuid(), nullable=False),
        sa.Column("witnessed", sa.Uuid(), nullable=False),
        sa.Column("operator", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.CheckConstraint("seq>=1", name="ck_mf_checkpoint"),
    )


TABLES = [
    "mf_runtime",
    "mf_customer",
    "mf_link",
    "mf_peer",
    "mf_offer",
    "mf_slot",
    "mf_assignment",
    "mf_actor",
    "mf_request",
    "mf_decision",
    "mf_grant",
    "mf_meeting",
    "mf_command",
    "mf_outbox",
    "mf_inbox",
    "mf_checkpoint",
]


def downgrade():
    db = op.get_bind()
    if db.scalar(sa.text("SELECT 1 FROM users WHERE mf_only LIMIT 1")) or any(
        db.scalar(sa.text(f"SELECT 1 FROM {table} LIMIT 1")) for table in TABLES
    ):
        raise RuntimeError(
            "MSSP history or restrictions present. Restore a backup for the target schema."
        )
    for table in reversed(TABLES):
        op.drop_table(table)
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("ck_mf_managed", type_="check")
        batch.drop_column("mf_only")
