"""Extend the audit trail without backfilling historical attribution."""

import sqlalchemy as sa
from alembic import op

revision = "0012_audit_evidence"
down_revision = "0011_scim_provisioning"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "audit_attempts",
        sa.Column("event", sa.Uuid(), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.String(length=32), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "audit_bundles",
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("owner", sa.Uuid(), nullable=True),
        sa.Column("number", sa.BigInteger(), nullable=True),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=True),
        sa.Column("expires", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created", sa.DateTime(timezone=True), nullable=False),
        sa.Column("receipt", sa.JSON(), nullable=True),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("epoch", "number", name="uq_segment_serial"),
    )
    op.create_table(
        "audit_deliveries",
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("event", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("available", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tries", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=40), nullable=True),
        sa.Column("lease", sa.Uuid(), nullable=True),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("epoch", "generation", "event"),
    )
    op.create_index(
        "ix_delivery_ready",
        "audit_deliveries",
        ["generation", "state", "available"],
        unique=False,
    )
    op.create_table(
        "audit_holds",
        sa.Column("category", sa.String(length=48), nullable=True),
        sa.Column("start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("released", sa.Boolean(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.CheckConstraint('"end" > start', name="ck_audit_hold_range"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "audit_intents",
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=False),
        sa.Column("family", sa.Uuid(), nullable=False),
        sa.Column("access_version", sa.BigInteger(), nullable=False),
        sa.Column("policy", sa.BigInteger(), nullable=False),
        sa.Column("license_version", sa.BigInteger(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("command", sa.JSON(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("proof_ref", sa.String(length=64), nullable=True),
        sa.Column("state", sa.String(length=24), nullable=False),
        sa.Column("created", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires", sa.DateTime(timezone=True), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_evidence_jobs", "audit_intents", ["state", "expires"], unique=False
    )
    op.create_table(
        "audit_purges",
        sa.Column("created", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("cutoff", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "audit_scope_state",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("installation", sa.Uuid(), nullable=False),
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("frozen", sa.Boolean(), nullable=False),
        sa.Column("archive", sa.Boolean(), nullable=False),
        sa.Column("periods", sa.JSON(), nullable=False),
        sa.Column("destination", sa.String(length=64), nullable=True),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("paused", sa.Boolean(), nullable=False),
        sa.Column("gap", sa.DateTime(timezone=True), nullable=True),
        sa.Column("since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checkpoint", sa.String(length=64), nullable=True),
        sa.Column("number", sa.BigInteger(), nullable=False),
        sa.CheckConstraint("id = 1 AND revision > 0", name="ck_audit_singleton"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.add_column(
        "drp_audit_logs", sa.Column("envelope_version", sa.Integer(), nullable=True)
    )
    op.add_column("drp_audit_logs", sa.Column("operation_id", sa.Uuid(), nullable=True))
    op.add_column("drp_audit_logs", sa.Column("cause_id", sa.Uuid(), nullable=True))
    op.add_column(
        "drp_audit_logs",
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "drp_audit_logs", sa.Column("actor_kind", sa.String(length=24), nullable=True)
    )
    op.add_column(
        "drp_audit_logs", sa.Column("stage", sa.String(length=32), nullable=True)
    )
    op.add_column(
        "drp_audit_logs", sa.Column("outcome", sa.String(length=16), nullable=True)
    )
    op.add_column(
        "drp_audit_logs", sa.Column("event_class", sa.String(length=48), nullable=True)
    )
    op.add_column("drp_audit_logs", sa.Column("context", sa.JSON(), nullable=True))
    op.create_index(
        "ix_audit_class_time",
        "drp_audit_logs",
        ["event_class", "timestamp", "id"],
        unique=False,
    )
    op.create_index(
        "ix_audit_operation", "drp_audit_logs", ["operation_id"], unique=False
    )
    op.create_table(
        "audit_case_items",
        sa.Column("operation", sa.Uuid(), nullable=False),
        sa.Column("event", sa.Uuid(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["operation"],
            ["audit_intents.id"],
        ),
        sa.PrimaryKeyConstraint("operation", "event"),
        sa.UniqueConstraint("operation", "ordinal", name="uq_audit_position"),
    )
    op.create_index("ix_case_event", "audit_case_items", ["event"], unique=False)
    op.create_table(
        "audit_consents",
        sa.Column("hold_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=False),
        sa.Column("intent", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["hold_id"],
            ["audit_holds.id"],
        ),
        sa.ForeignKeyConstraint(
            ["intent"],
            ["audit_intents.id"],
        ),
        sa.PrimaryKeyConstraint("hold_id", "version", "actor"),
        sa.UniqueConstraint("intent"),
    )
    op.create_table(
        "audit_segment_items",
        sa.Column("epoch", sa.Uuid(), nullable=False),
        sa.Column("event", sa.Uuid(), nullable=False),
        sa.Column("segment", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["segment"],
            ["audit_bundles.id"],
        ),
        sa.PrimaryKeyConstraint("epoch", "event"),
    )
    op.create_index(
        "ix_audit_segment_items_segment",
        "audit_segment_items",
        ["segment"],
        unique=False,
    )


def downgrade():
    conn = op.get_bind()
    tables = [
        "audit_segment_items",
        "audit_consents",
        "audit_case_items",
        "audit_scope_state",
        "audit_purges",
        "audit_intents",
        "audit_holds",
        "audit_deliveries",
        "audit_bundles",
        "audit_attempts",
    ]
    for table in tables:
        if conn.scalar(sa.select(sa.literal(1)).select_from(sa.table(table)).limit(1)):
            raise RuntimeError("Audit evidence prevents downgrade")
    logs = sa.table("drp_audit_logs", sa.column("envelope_version"))
    if conn.scalar(
        sa.select(sa.literal(1))
        .select_from(logs)
        .where(logs.c.envelope_version.is_not(None))
        .limit(1)
    ):
        raise RuntimeError("Structured audit rows prevent downgrade")
    for table in tables:
        op.drop_table(table)
    for index in ["ix_audit_class_time", "ix_audit_operation"]:
        op.drop_index(index, table_name="drp_audit_logs")
    for field in [
        "envelope_version",
        "operation_id",
        "cause_id",
        "recorded_at",
        "actor_kind",
        "stage",
        "outcome",
        "event_class",
        "context",
    ]:
        op.drop_column("drp_audit_logs", field)
