"""Install an empty customer workspace. Never convert existing users."""

from alembic import op
import sqlalchemy as sa

revision = "0015_customer_experience"
down_revision = "0014_mssp_foundation"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_context().dialect.name == "postgresql":
        op.execute("SET LOCAL lock_timeout = '5s'")
    op.add_column(
        "users",
        sa.Column("cx_only", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    with op.batch_alter_table("users") as batch:
        batch.create_check_constraint(
            "ck_cx_managed",
            "NOT cx_only OR (access_mode='managed' AND role='viewer' AND NOT local_recovery_ready AND NOT mf_only)",
        )
    op.create_table(
        "cx_state",
        sa.Column("singleton", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("installation", sa.Uuid(), nullable=False),
        sa.Column("incarnation", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("frozen", sa.Boolean(), nullable=False),
        sa.Column("journal_high", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "singleton=1 AND epoch>0 AND revision>0 AND journal_high>=0",
            name="ck_cx_state",
        ),
    )
    op.create_table(
        "cx_period",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "link_id",
            sa.Uuid(),
            sa.ForeignKey("mf_link.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("started", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("package_version", sa.BigInteger(), nullable=True),
        sa.Column("theme_version", sa.BigInteger(), nullable=True),
        sa.Column("contact_code", sa.String(32), nullable=True),
        sa.CheckConstraint(
            "epoch>0 AND version>0 AND (ended IS NULL OR ended>=started)",
            name="ck_cx_period",
        ),
        sa.UniqueConstraint("link_id", "epoch"),
        sa.CheckConstraint(
            "(status='open' AND ended IS NULL) OR (status='closed' AND ended IS NOT NULL)",
            name="ck_cx_period_state",
        ),
    )
    op.create_index(
        "ix_cx_period_status",
        "cx_period",
        ["status"],
        unique=True,
        postgresql_where=sa.text("ended IS NULL"),
        sqlite_where=sa.text("ended IS NULL"),
    )
    op.create_table(
        "cx_mandate",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("category", sa.String(20), nullable=False),
        sa.Column("evidence_ref", sa.Uuid(), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "valid_until>valid_from AND version>0", name="ck_cx_mandate"
        ),
    )
    op.create_index(
        "ix_cx_mandate_period_category_valid_until",
        "cx_mandate",
        ["period", "category", "valid_until"],
    )
    op.create_table(
        "cx_package",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("code", sa.String(20), nullable=False),
        sa.Column("targets", sa.JSON(), nullable=False),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("supersedes", sa.BigInteger(), nullable=True),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "version>0 AND code IN ('monitoring','support')", name="ck_cx_package"
        ),
        sa.UniqueConstraint("period", "version"),
    )
    op.create_table(
        "cx_theme",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("mandate", sa.Uuid(), nullable=False),
        sa.Column("client_mandate", sa.Uuid(), nullable=True),
        sa.Column("safe_name", sa.String(60), nullable=False),
        sa.Column("palette", sa.String(16), nullable=False),
        sa.Column("brand", sa.LargeBinary(), nullable=True),
        sa.Column("client", sa.LargeBinary(), nullable=True),
        sa.Column("brand_hash", sa.String(64), nullable=True),
        sa.Column("client_hash", sa.String(64), nullable=True),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("version>0", name="ck_cx_theme"),
        sa.UniqueConstraint("period", "version"),
        sa.ForeignKeyConstraint(
            ["period", "mandate"],
            ["cx_mandate.period", "cx_mandate.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "client_mandate"],
            ["cx_mandate.period", "cx_mandate.id"],
            ondelete="RESTRICT",
        ),
    )
    op.create_table(
        "cx_member",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "person",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("employment", sa.BigInteger(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column(
            "approved_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("starts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "starts<ends AND version>0 AND person<>approved_by AND kind IN ('member','coordinator')",
            name="ck_cx_member",
        ),
    )
    op.create_index("ix_cx_member_person_period", "cx_member", ["person", "period"])
    op.create_index(
        "ix_cx_member_period_kind_revoked", "cx_member", ["period", "kind", "revoked"]
    )
    op.create_index(
        "ix_cx_member_period_person",
        "cx_member",
        ["period", "person"],
        unique=True,
        postgresql_where=sa.text("revoked IS NULL"),
        sqlite_where=sa.text("revoked IS NULL"),
    )
    op.create_table(
        "cx_publication",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("ref", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("object_ref", sa.Uuid(), nullable=False),
        sa.Column("source_digest", sa.String(64), nullable=False),
        sa.Column("field_set", sa.String(24), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("expires", sa.DateTime(timezone=True), nullable=False),
        sa.Column("mandate", sa.Uuid(), nullable=False),
        sa.Column(
            "approved_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "revision>0 AND kind IN ('asset','finding','case','report')",
            name="ck_cx_publication",
        ),
        sa.UniqueConstraint("period", "ref"),
        sa.ForeignKeyConstraint(
            ["period", "mandate"],
            ["cx_mandate.period", "cx_mandate.id"],
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_cx_publication_period_state_kind_id",
        "cx_publication",
        ["period", "state", "kind", "id"],
    )
    op.create_table(
        "cx_recipient",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("publication", sa.Uuid(), nullable=False),
        sa.Column("member", sa.Uuid(), nullable=False),
        sa.Column("employment", sa.BigInteger(), nullable=False),
        sa.Column("ended", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("employment>0", name="ck_cx_recipient"),
        sa.ForeignKeyConstraint(
            ["period", "publication"],
            ["cx_publication.period", "cx_publication.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "member"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("publication", "member", "employment"),
    )
    op.create_index(
        "ix_cx_recipient_member_ended_publication",
        "cx_recipient",
        ["member", "ended", "publication"],
    )
    op.create_table(
        "cx_ticket",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("ref", sa.Uuid(), nullable=False),
        sa.Column("author", sa.Uuid(), nullable=False),
        sa.Column("publication", sa.Uuid(), nullable=True),
        sa.Column("coordinator", sa.Uuid(), nullable=True),
        sa.Column("package_version", sa.BigInteger(), nullable=False),
        sa.Column("priority", sa.String(16), nullable=False),
        sa.Column("category", sa.String(20), nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("previous", sa.String(24), nullable=True),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seq", sa.BigInteger(), nullable=False),
        sa.Column("predecessor", sa.Uuid(), nullable=True),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("version>0 AND last_seq>=0", name="ck_cx_ticket"),
        sa.ForeignKeyConstraint(
            ["period", "author"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "coordinator"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "publication"],
            ["cx_publication.period", "cx_publication.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "predecessor"],
            ["cx_ticket.period", "cx_ticket.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("period", "ref"),
        sa.ForeignKeyConstraint(
            ["period", "package_version"],
            ["cx_package.period", "cx_package.version"],
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_cx_ticket_period_author_state_created_id",
        "cx_ticket",
        ["period", "author", "state", "created", "id"],
    )
    op.create_index(
        "ix_cx_ticket_period_coordinator_state_created_id",
        "cx_ticket",
        ["period", "coordinator", "state", "created", "id"],
    )
    op.create_table(
        "cx_event",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("ticket", sa.Uuid(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("code", sa.String(32), nullable=False),
        sa.Column("reason_code", sa.String(32), nullable=False),
        sa.Column(
            "actor",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("authority_version", sa.BigInteger(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attestation_ref", sa.Uuid(), nullable=True),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("seq>0", name="ck_cx_event"),
        sa.ForeignKeyConstraint(
            ["period", "ticket"],
            ["cx_ticket.period", "cx_ticket.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("ticket", "seq"),
    )
    op.create_table(
        "cx_goal",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("ticket", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target_seconds", sa.Integer(), nullable=False),
        sa.Column("due", sa.DateTime(timezone=True), nullable=False),
        sa.Column("achieved", sa.DateTime(timezone=True), nullable=True),
        sa.Column("breached_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "version>0 AND target_seconds>0 AND kind IN ('reaction','result')",
            name="ck_cx_goal",
        ),
        sa.ForeignKeyConstraint(
            ["period", "ticket"],
            ["cx_ticket.period", "cx_ticket.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("ticket", "kind"),
    )
    op.create_index(
        "ix_cx_goal_due_ticket",
        "cx_goal",
        ["due", "ticket"],
        unique=False,
        postgresql_where=sa.text("achieved IS NULL"),
        sqlite_where=sa.text("achieved IS NULL"),
    )
    op.create_table(
        "cx_command",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column(
            "actor",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("family", sa.Uuid(), nullable=False),
        sa.Column("key", sa.Uuid(), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("result_ref", sa.Uuid(), nullable=True),
        sa.Column("audit_ref", sa.Uuid(), nullable=False),
        sa.Column("expires", sa.DateTime(timezone=True), nullable=False),
        sa.Column("applied", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("version>=0", name="ck_cx_command"),
        sa.UniqueConstraint("actor", "generation", "key"),
    )
    op.create_table(
        "cx_intent",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("event_id", sa.Uuid(), nullable=True),
        sa.Column("goal_id", sa.Uuid(), nullable=True),
        sa.Column("stage", sa.String(20), nullable=False),
        sa.Column("recipient", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("available", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint(
            "(event_id IS NULL) <> (goal_id IS NULL)", name="ck_cx_intent"
        ),
        sa.ForeignKeyConstraint(
            ["period", "event_id"],
            ["cx_event.period", "cx_event.id"],
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["period", "goal_id"], ["cx_goal.period", "cx_goal.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["period", "recipient"],
            ["cx_member.period", "cx_member.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("event_id", "stage", "recipient"),
        sa.UniqueConstraint("goal_id", "stage", "recipient"),
    )
    op.create_index(
        "ix_cx_intent_status_available_id", "cx_intent", ["status", "available", "id"]
    )
    op.create_table(
        "cx_inbox",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("intent", sa.Uuid(), nullable=False),
        sa.Column("seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delivered", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.ForeignKeyConstraint(
            ["period", "intent"],
            ["cx_intent.period", "cx_intent.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("intent"),
    )
    op.create_table(
        "cx_checkpoint",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "period",
            sa.Uuid(),
            sa.ForeignKey("cx_period.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("inventory_digest", sa.String(64), nullable=False),
        sa.Column(
            "verified_by",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("witness_ref", sa.Uuid(), nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("period", "id"),
        sa.CheckConstraint("epoch>0 AND seq>=0", name="ck_cx_checkpoint"),
        sa.UniqueConstraint("period", "epoch", "seq", "result"),
    )
    if op.get_context().dialect.name == "postgresql":
        op.execute("""CREATE FUNCTION cx_require_profile() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.cx_only IS DISTINCT FROM OLD.cx_only THEN
  RAISE EXCEPTION 'Immutable customer profile';
 END IF;
 RETURN NEW;
END $$""")
        op.execute(
            "CREATE TRIGGER cx_profile BEFORE UPDATE OF cx_only ON users FOR EACH ROW EXECUTE FUNCTION cx_require_profile()"
        )


_TABLES = [
    "cx_state",
    "cx_period",
    "cx_mandate",
    "cx_package",
    "cx_theme",
    "cx_member",
    "cx_publication",
    "cx_recipient",
    "cx_ticket",
    "cx_event",
    "cx_goal",
    "cx_command",
    "cx_intent",
    "cx_inbox",
    "cx_checkpoint",
]


def downgrade():
    if op.get_context().as_sql:
        raise RuntimeError("Online verification required before customer downgrade")
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL lock_timeout = '5s'")
        op.execute(
            "LOCK TABLE users," + ",".join(_TABLES) + " IN ACCESS EXCLUSIVE MODE"
        )
    if bind.scalar(sa.text("SELECT 1 FROM users WHERE cx_only LIMIT 1")) or any(
        bind.scalar(sa.text("SELECT 1 FROM " + table + " LIMIT 1")) for table in _TABLES
    ):
        raise RuntimeError("Customer profiles or retained history prevent downgrade")
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER cx_profile ON users")
        op.execute("DROP FUNCTION cx_require_profile()")
    for name in reversed(_TABLES):
        op.drop_table(name)
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("ck_cx_managed", type_="check")
        batch.drop_column("cx_only")
