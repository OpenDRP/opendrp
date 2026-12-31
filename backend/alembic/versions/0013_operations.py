"""Enterprise Operations. Add empty tables only. Retain all prior history."""

import sqlalchemy as sa
from alembic import op

revision = "0013_operations"
down_revision = "0012_audit_evidence"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("ops_read_clock", sa.Column("nonce", sa.Uuid(), primary_key=True))
    op.create_table(
        "ops_access",
        sa.Column("person", sa.Uuid(), nullable=False),
        sa.Column("mode", sa.String(length=12), nullable=False),
        sa.Column("asset", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("employment", sa.BigInteger(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("person", "asset", "action", name="uq_ops_access"),
    )
    op.create_table(
        "ops_command",
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=False),
        sa.Column("family", sa.Uuid(), nullable=False),
        sa.Column("key", sa.Uuid(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("challenge", sa.String(length=64), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("expires", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("epoch", "actor", "key", name="uq_ops_key"),
    )
    op.create_table(
        "ops_incident",
        sa.Column("code", sa.String(length=35), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("created", sa.DateTime(timezone=True), nullable=False),
        sa.Column("changed", sa.DateTime(timezone=True), nullable=False),
        sa.Column("phase", sa.String(length=32), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("impact", sa.String(length=12), nullable=False),
        sa.Column("urgency", sa.String(length=12), nullable=False),
        sa.Column("owner", sa.Uuid(), nullable=True),
        sa.Column("employment", sa.BigInteger(), nullable=True),
        sa.Column("team", sa.Uuid(), nullable=True),
        sa.Column("archived", sa.Boolean(), nullable=False),
        sa.Column("review", sa.Boolean(), nullable=False),
        sa.Column("orphan", sa.Boolean(), nullable=False),
        sa.Column("canonical", sa.Uuid(), nullable=True),
        sa.Column("risk_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("proposal", sa.JSON(), nullable=True),
        sa.Column("next_check", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "version>=1 AND ordinal>=1 AND priority BETWEEN 1 AND 4",
            name="ck_ops_incident",
        ),
        sa.ForeignKeyConstraint(
            ["canonical"],
            ["ops_incident.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("code"),
    )
    op.create_index(
        "ix_ops_incident_risk_until", "ops_incident", ["risk_until"], unique=False
    )
    op.create_index(
        "ix_ops_owner", "ops_incident", ["owner", "created", "id"], unique=False
    )
    op.create_index(
        "ix_ops_registry",
        "ops_incident",
        ["phase", "priority", "created", "id"],
        unique=False,
    )
    op.create_table(
        "ops_policy",
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("effective", sa.DateTime(timezone=True), nullable=False),
        sa.Column("levels", sa.JSON(), nullable=False),
        sa.Column("author", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("version"),
    )
    op.create_table(
        "ops_reconciliation",
        sa.Column("freeze", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("freeze"),
    )
    op.create_table(
        "ops_cycle",
        sa.Column("incident", sa.Uuid(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("policy", sa.Uuid(), nullable=True),
        sa.Column("opened", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_due", sa.DateTime(timezone=True), nullable=True),
        sa.Column("seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ack", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first", sa.DateTime(timezone=True), nullable=True),
        sa.Column("submitted", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended", sa.DateTime(timezone=True), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=True),
        sa.Column("peak", sa.Integer(), nullable=False),
        sa.Column("rejects", sa.Integer(), nullable=False),
        sa.Column("waited", sa.Double(), nullable=False),
        sa.Column("waiting", sa.DateTime(timezone=True), nullable=True),
        sa.Column("participants", sa.JSON(), nullable=False),
        sa.Column("limits", sa.JSON(), nullable=False),
        sa.Column("original", sa.JSON(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "ordinal>0 AND (ack IS NULL OR ack>=opened) AND (started IS NULL OR started>=ack) AND (verified IS NULL OR verified>=accepted)",
            name="ck_ops_order",
        ),
        sa.ForeignKeyConstraint(
            ["incident"],
            ["ops_incident.id"],
        ),
        sa.ForeignKeyConstraint(
            ["policy"],
            ["ops_policy.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident", "ordinal", name="uq_ops_cycle"),
    )
    op.create_index(
        "ix_ops_cycle_next_due", "ops_cycle", ["next_due"], unique=False
    )
    op.create_index("ix_ops_cycle_opened", "ops_cycle", ["opened"], unique=False)
    op.create_index(
        "uq_ops_current",
        "ops_cycle",
        ["incident"],
        unique=True,
        postgresql_where=sa.text("ended IS NULL"),
        sqlite_where=sa.text("ended IS NULL"),
    )
    op.create_table(
        "ops_link",
        sa.Column("incident", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("source", sa.Uuid(), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("keys", sa.JSON(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("missing", sa.Boolean(), nullable=False),
        sa.Column("checked", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["incident"],
            ["ops_incident.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident", "kind", "source", name="uq_ops_link"),
    )
    op.create_index("ix_ops_link_checked", "ops_link", ["checked"], unique=False)
    op.create_index(
        "uq_ops_active",
        "ops_link",
        ["kind", "source"],
        unique=True,
        postgresql_where=sa.text("active"),
        sqlite_where=sa.text("active"),
    )
    op.create_table(
        "ops_scope",
        sa.Column("incident", sa.Uuid(), nullable=False),
        sa.Column("asset", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["incident"],
            ["ops_incident.id"],
        ),
        sa.PrimaryKeyConstraint("incident", "asset"),
    )
    op.create_index("ix_ops_assets", "ops_scope", ["asset", "incident"], unique=False)
    op.create_table(
        "ops_state",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("installation", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("frozen", sa.Boolean(), nullable=False),
        sa.Column("policy", sa.Uuid(), nullable=True),
        sa.Column("routing", sa.JSON(), nullable=False),
        sa.Column("freeze", sa.Uuid(), nullable=True),
        sa.CheckConstraint("id=1 AND revision>0", name="ck_ops_state"),
        sa.ForeignKeyConstraint(
            ["policy"],
            ["ops_policy.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "ops_fact",
        sa.Column("incident", sa.Uuid(), nullable=False),
        sa.Column("cycle", sa.Uuid(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=True),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("decision", sa.JSON(), nullable=False),
        sa.Column("note", sa.String(length=2000), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["cycle"],
            ["ops_cycle.id"],
        ),
        sa.ForeignKeyConstraint(
            ["incident"],
            ["ops_incident.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident", "seq", name="uq_ops_sequence"),
    )
    op.create_index("ix_ops_fact_at", "ops_fact", ["at"], unique=False)
    op.create_table(
        "ops_intent",
        sa.Column("cycle", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("milestone", sa.String(length=64), nullable=False),
        sa.Column("due", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("lease", sa.Uuid(), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("level", sa.Integer(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["cycle"],
            ["ops_cycle.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("epoch", "cycle", "milestone", name="uq_ops_intent"),
    )
    op.create_index("ix_ops_ready", "ops_intent", ["status", "due", "id"], unique=False)
    op.create_table(
        "ops_responsibility",
        sa.Column("cycle", sa.Uuid(), nullable=False),
        sa.Column("subject", sa.Uuid(), nullable=False),
        sa.Column("person", sa.Uuid(), nullable=True),
        sa.Column("team", sa.Uuid(), nullable=True),
        sa.Column("employment", sa.BigInteger(), nullable=True),
        sa.Column("since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("until_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["cycle"],
            ["ops_cycle.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_ops_responsible",
        "ops_responsibility",
        ["subject"],
        unique=True,
        postgresql_where=sa.text("until_at IS NULL"),
        sqlite_where=sa.text("until_at IS NULL"),
    )
    op.create_table(
        "ops_task",
        sa.Column("cycle", sa.Uuid(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("parent", sa.Uuid(), nullable=True),
        sa.Column("required", sa.Boolean(), nullable=False),
        sa.Column("owner", sa.Uuid(), nullable=True),
        sa.Column("employment", sa.BigInteger(), nullable=True),
        sa.Column("due", sa.DateTime(timezone=True), nullable=False),
        sa.Column("code", sa.String(length=40), nullable=False),
        sa.Column("review", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint(
            "id<>parent AND version>=1 AND status IN ('todo','doing','blocked','done','cancelled')",
            name="ck_ops_task",
        ),
        sa.ForeignKeyConstraint(
            ["cycle", "parent"], ["ops_task.cycle", "ops_task.id"], name="fk_ops_parent"
        ),
        sa.ForeignKeyConstraint(
            ["cycle"],
            ["ops_cycle.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cycle", "id", name="uq_ops_task"),
    )
    op.create_table(
        "ops_edge",
        sa.Column("cycle", sa.Uuid(), nullable=False),
        sa.Column("task", sa.Uuid(), nullable=False),
        sa.Column("dependency", sa.Uuid(), nullable=False),
        sa.CheckConstraint("task<>dependency", name="ck_ops_edge"),
        sa.ForeignKeyConstraint(
            ["cycle", "dependency"],
            ["ops_task.cycle", "ops_task.id"],
            name="fk_ops_dependency",
        ),
        sa.ForeignKeyConstraint(
            ["cycle", "task"], ["ops_task.cycle", "ops_task.id"], name="fk_ops_task"
        ),
        sa.PrimaryKeyConstraint("cycle", "task", "dependency"),
    )
    op.create_table(
        "ops_inbox",
        sa.Column("intent", sa.Uuid(), nullable=False),
        sa.Column("recipient", sa.Uuid(), nullable=True),
        sa.Column("level", sa.Integer(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["intent"],
            ["ops_intent.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("intent"),
    )


def downgrade():
    # Prevent concurrent inserts between the emptiness check and the first DROP.
    conn = op.get_bind()
    tables = [
        "ops_access",
        "ops_command",
        "ops_incident",
        "ops_policy",
        "ops_reconciliation",
        "ops_cycle",
        "ops_link",
        "ops_scope",
        "ops_state",
        "ops_fact",
        "ops_intent",
        "ops_responsibility",
        "ops_task",
        "ops_edge",
        "ops_inbox",
    ]
    if conn.dialect.name == "postgresql":
        conn.execute(
            sa.text("LOCK TABLE " + ", ".join(tables) + " IN ACCESS EXCLUSIVE MODE")
        )
    for name in tables:
        if conn.execute(sa.text("SELECT 1 FROM " + name + " LIMIT 1")).first():
            raise RuntimeError(
                "Enterprise Operations history requires restoring a complete backup"
            )
    # Optional read fences are installation-local. Their nonces do not
    # represent operations history. Remove only this revision's triggers.
    if conn.dialect.name == "postgresql":
        for table in (
            "assets", "drp_breaches", "drp_findings", "drp_phishing_domains",
            "dns_security_observations", "source_observations", "ops_scope",
            "ops_link", "ops_incident", "ops_cycle", "ops_task", "ops_fact",
            "ops_inbox", "ops_intent", "ops_state",
        ):
            op.execute(f"DROP TRIGGER IF EXISTS ops_change ON public.{table}")
        op.execute("DROP FUNCTION IF EXISTS public.ops_mark_change()")
    op.drop_table("ops_read_clock")
    op.drop_table("ops_inbox")
    op.drop_table("ops_edge")
    op.drop_table("ops_task")
    op.drop_table("ops_responsibility")
    op.drop_table("ops_intent")
    op.drop_table("ops_fact")
    op.drop_table("ops_state")
    op.drop_table("ops_scope")
    op.drop_table("ops_link")
    op.drop_table("ops_cycle")
    op.drop_table("ops_reconciliation")
    op.drop_table("ops_policy")
    op.drop_table("ops_incident")
    op.drop_table("ops_command")
    op.drop_table("ops_access")
