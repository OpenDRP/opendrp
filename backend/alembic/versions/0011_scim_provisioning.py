"""Provisioning resources, evidence, incident history and reconciliation."""

import sqlalchemy as sa
from alembic import op

revision = "0011_scim_provisioning"
down_revision = "0010_session_policies"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "eam_scim_sources",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("provider_key", sa.String(64), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("client_id", sa.String(255), nullable=False),
        sa.Column("org", sa.String(128), nullable=False),
        sa.Column("profile", sa.String(32), nullable=False),
        sa.Column("trust_version", sa.BigInteger(), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("configuration", sa.JSON(), nullable=False),
        sa.Column("last_success", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline", sa.BigInteger(), nullable=False),
        sa.Column("cutoff", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "id", name="uq_scim_sources_0"),
        sa.UniqueConstraint("installation_id", "name", name="uq_scim_sources_1"),
        sa.CheckConstraint(
            "state IN ('draft','active','incident','quarantined','retired') AND baseline>=0 AND trust_version>0",
            name="ck_scim_sources_2",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_sources_3"),
    )
    op.create_table(
        "eam_scim_credentials",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("scopes", sa.String(32), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("trust_version", sa.BigInteger(), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_credentials_0"),
        sa.UniqueConstraint("key_id", name="uq_scim_credentials_1"),
        sa.CheckConstraint("ends_at>starts_at AND epoch>0", name="ck_scim_credentials_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_credentials_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_credentials_5"),
    )
    op.create_index("ix_scim_credentials_2", "eam_scim_credentials", ["source_id", "revoked_at"])
    op.create_table(
        "eam_scim_users",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("user_name", sa.String(255), nullable=False),
        sa.Column("comparison_key", sa.String(255), nullable=False),
        sa.Column("external_id", sa.String(255), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("profile", sa.JSON(), nullable=False),
        sa.Column("work_mail", sa.String(254), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_users_0"),
        sa.CheckConstraint("length(user_name)>0", name="ck_scim_users_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_users_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_users_5"),
    )
    op.create_index(
        "uq_scim_users_1",
        "eam_scim_users",
        ["installation_id", "source_id", "comparison_key"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
        sqlite_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index("ix_scim_users_2", "eam_scim_users", ["installation_id", "source_id", "external_id"])
    op.create_table(
        "eam_scim_groups",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("display_name", sa.String(255), nullable=False),
        sa.Column("comparison_key", sa.String(768), nullable=False),
        sa.Column("external_id", sa.String(255), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_groups_0"),
        sa.CheckConstraint("length(display_name)>0", name="ck_scim_groups_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_groups_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_groups_5"),
    )
    op.create_index(
        "uq_scim_groups_1",
        "eam_scim_groups",
        ["installation_id", "source_id", "comparison_key"],
        unique=True,
        postgresql_where=sa.text("deleted_at IS NULL"),
        sqlite_where=sa.text("deleted_at IS NULL"),
    )
    op.create_index("ix_scim_groups_2", "eam_scim_groups", ["installation_id", "source_id", "external_id"])
    op.create_table(
        "eam_scim_members",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column("person_id", sa.Uuid(), nullable=False),
        sa.Column("requested", sa.Boolean(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("positive_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("last_removed_version", sa.BigInteger(), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_members_0"),
        sa.UniqueConstraint("group_id", "person_id", name="uq_scim_members_1"),
        sa.CheckConstraint(
            "state IN ('eligible','withdrawn','requested','retired')", name="ck_scim_members_3"
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_members_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_members_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "group_id"],
            ["eam_scim_groups.installation_id", "eam_scim_groups.source_id", "eam_scim_groups.id"],
            ondelete="RESTRICT",
            name="fk_scim_members_6",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "person_id"],
            ["eam_scim_users.installation_id", "eam_scim_users.source_id", "eam_scim_users.id"],
            ondelete="RESTRICT",
            name="fk_scim_members_7",
        ),
    )
    op.create_index("ix_scim_members_2", "eam_scim_members", ["person_id", "group_id"])
    op.create_table(
        "eam_scim_periods",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("person_id", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(24), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("local_deny", sa.Boolean(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("paused_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_periods_0"),
        sa.UniqueConstraint("person_id", "sequence", name="uq_scim_periods_1"),
        sa.CheckConstraint(
            "state IN ('prepared','verified','enabled','suspended','return_pending','ended','quarantined') AND sequence>0",
            name="ck_scim_periods_3",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_periods_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_periods_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "person_id"],
            ["eam_scim_users.installation_id", "eam_scim_users.source_id", "eam_scim_users.id"],
            ondelete="RESTRICT",
            name="fk_scim_periods_6",
        ),
    )
    op.create_index(
        "uq_scim_periods_2",
        "eam_scim_periods",
        ["person_id"],
        unique=True,
        postgresql_where=sa.text("ended_at IS NULL"),
        sqlite_where=sa.text("ended_at IS NULL"),
    )
    op.create_table(
        "eam_scim_anchors",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("org", sa.String(128), nullable=False),
        sa.Column("provider_key", sa.String(64), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("person_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_anchors_0"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_anchors_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_anchors_4"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "person_id"],
            ["eam_scim_users.installation_id", "eam_scim_users.source_id", "eam_scim_users.id"],
            ondelete="RESTRICT",
            name="fk_scim_anchors_5",
        ),
    )
    op.create_index("ix_scim_anchors_1", "eam_scim_anchors", ["installation_id", "provider_key", "digest"])
    op.create_index(
        "uq_scim_anchors_2",
        "eam_scim_anchors",
        ["installation_id", "provider_key", "digest"],
        unique=True,
        postgresql_where=sa.text("state = 'verified'"),
        sqlite_where=sa.text("state = 'verified'"),
    )
    op.create_table(
        "eam_scim_bindings",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=True),
        sa.Column(
            "link_id", sa.Uuid(), sa.ForeignKey("eam_identity_links.id", ondelete="RESTRICT"), nullable=True
        ),
        sa.Column("link_version", sa.BigInteger(), nullable=True),
        sa.Column("user_version", sa.BigInteger(), nullable=True),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("admission", sa.String(16), nullable=False),
        sa.Column("approved_by", sa.Uuid(), nullable=True),
        sa.Column("approval_version", sa.BigInteger(), nullable=True),
        sa.Column("rule_version", sa.BigInteger(), nullable=False),
        sa.Column("anchor_id", sa.Uuid(), nullable=True),
        sa.Column("subject_digest", sa.String(64), nullable=True),
        sa.Column("barrier", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_bindings_0"),
        sa.UniqueConstraint("period_id", name="uq_scim_bindings_1"),
        sa.CheckConstraint(
            "mode IN ('owner','link','membership') AND admission IN ('pending','approved','blocked','ended')",
            name="ck_scim_bindings_4",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_bindings_5",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_bindings_6"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "period_id"],
            ["eam_scim_periods.installation_id", "eam_scim_periods.source_id", "eam_scim_periods.id"],
            ondelete="RESTRICT",
            name="fk_scim_bindings_7",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "anchor_id"],
            ["eam_scim_anchors.installation_id", "eam_scim_anchors.source_id", "eam_scim_anchors.id"],
            ondelete="RESTRICT",
            name="fk_scim_bindings_8",
        ),
    )
    op.create_index(
        "uq_scim_bindings_2",
        "eam_scim_bindings",
        ["installation_id", "user_id"],
        unique=True,
        postgresql_where=sa.text("mode = 'owner' AND admission <> 'ended'"),
        sqlite_where=sa.text("mode = 'owner' AND admission <> 'ended'"),
    )
    op.create_index("ix_scim_bindings_3", "eam_scim_bindings", ["link_id"])
    op.create_table(
        "eam_scim_mappings",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("group_id", sa.Uuid(), nullable=False),
        sa.Column(
            "identity_mapping_id",
            sa.Uuid(),
            sa.ForeignKey("eam_identity_mappings.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("mapping_version", sa.BigInteger(), nullable=False),
        sa.Column(
            "target_id", sa.Uuid(), sa.ForeignKey("eam_user_groups.id", ondelete="RESTRICT"), nullable=False
        ),
        sa.Column("provider_key", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("barrier", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_mappings_0"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_mappings_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_mappings_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "group_id"],
            ["eam_scim_groups.installation_id", "eam_scim_groups.source_id", "eam_scim_groups.id"],
            ondelete="RESTRICT",
            name="fk_scim_mappings_6",
        ),
    )
    op.create_index(
        "uq_scim_mappings_1",
        "eam_scim_mappings",
        ["installation_id", "identity_mapping_id"],
        unique=True,
        postgresql_where=sa.text("state = 'active'"),
        sqlite_where=sa.text("state = 'active'"),
    )
    op.create_index("ix_scim_mappings_2", "eam_scim_mappings", ["group_id"])
    op.create_index("ix_scim_mappings_3", "eam_scim_mappings", ["identity_mapping_id"])
    op.create_table(
        "eam_scim_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("binding_id", sa.Uuid(), nullable=False),
        sa.Column("mapping_id", sa.Uuid(), nullable=False),
        sa.Column("member_id", sa.Uuid(), nullable=False),
        sa.Column(
            "membership_id",
            sa.Uuid(),
            sa.ForeignKey("eam_identity_memberships.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("membership_version", sa.BigInteger(), nullable=False),
        sa.Column("binding_version", sa.BigInteger(), nullable=False),
        sa.Column("mapping_version", sa.BigInteger(), nullable=False),
        sa.Column("member_version", sa.BigInteger(), nullable=False),
        sa.Column("period_version", sa.BigInteger(), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("trust_version", sa.BigInteger(), nullable=False),
        sa.Column("license_version", sa.BigInteger(), nullable=False),
        sa.Column("challenge_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_evidence_0"),
        sa.UniqueConstraint("membership_id", "membership_version", name="uq_scim_evidence_1"),
        sa.CheckConstraint("valid_until>verified_at", name="ck_scim_evidence_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_evidence_5"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "binding_id"],
            ["eam_scim_bindings.installation_id", "eam_scim_bindings.source_id", "eam_scim_bindings.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_6",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "mapping_id"],
            ["eam_scim_mappings.installation_id", "eam_scim_mappings.source_id", "eam_scim_mappings.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_7",
        ),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "member_id"],
            ["eam_scim_members.installation_id", "eam_scim_members.source_id", "eam_scim_members.id"],
            ondelete="RESTRICT",
            name="fk_scim_evidence_8",
        ),
    )
    op.create_index("ix_scim_evidence_2", "eam_scim_evidence", ["binding_id", "valid_until"])
    op.create_table(
        "eam_scim_changes",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("actor_kind", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column("key_id", sa.String(64), nullable=True),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("operation", sa.String(64), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("operation_id", sa.String(128), nullable=True),
        sa.Column("revision", sa.BigInteger(), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("correlation", sa.String(64), nullable=False),
        sa.Column("effect", sa.JSON(), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_changes_0"),
        sa.UniqueConstraint("source_id", "sequence", name="uq_scim_changes_1"),
        sa.UniqueConstraint("source_id", "generation", "operation_id", name="uq_scim_changes_2"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_changes_4",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_changes_5"),
    )
    op.create_index("ix_scim_changes_3", "eam_scim_changes", ["target_id", "created_at"])
    op.create_table(
        "eam_scim_impacts",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("change_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("prior", sa.BigInteger(), nullable=False),
        sa.Column("current", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_impacts_0"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_impacts_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_impacts_4"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "change_id"],
            ["eam_scim_changes.installation_id", "eam_scim_changes.source_id", "eam_scim_changes.id"],
            ondelete="RESTRICT",
            name="fk_scim_impacts_5",
        ),
    )
    op.create_index("ix_scim_impacts_1", "eam_scim_impacts", ["installation_id", "created_at", "target_id"])
    op.create_index("ix_scim_impacts_2", "eam_scim_impacts", ["source_id", "created_at", "target_id"])
    op.create_table(
        "eam_scim_incidents",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("change_id", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("baseline", sa.BigInteger(), nullable=False),
        sa.Column("threshold", sa.BigInteger(), nullable=False),
        sa.Column("targets", sa.JSON(), nullable=False),
        sa.Column("resolved_by", sa.Uuid(), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_incidents_0"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_incidents_2",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_incidents_3"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "change_id"],
            ["eam_scim_changes.installation_id", "eam_scim_changes.source_id", "eam_scim_changes.id"],
            ondelete="RESTRICT",
            name="fk_scim_incidents_4",
        ),
    )
    op.create_index("ix_scim_incidents_1", "eam_scim_incidents", ["source_id", "state"])
    op.create_table(
        "eam_scim_reconciliations",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("reference", sa.String(128), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("total", sa.BigInteger(), nullable=False),
        sa.Column("ordinal", sa.BigInteger(), nullable=False),
        sa.Column("entries", sa.BigInteger(), nullable=False),
        sa.Column("phase", sa.String(16), nullable=False),
        sa.Column("verified_by", sa.Uuid(), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("baseline", sa.BigInteger(), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_reconciliations_0"),
        sa.UniqueConstraint(
            "source_id", "generation", "reference", "ordinal", name="uq_scim_reconciliations_1"
        ),
        sa.CheckConstraint("total>0 AND ordinal>=0 AND ordinal<total", name="ck_scim_reconciliations_2"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_reconciliations_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_reconciliations_4"),
    )
    op.create_table(
        "eam_scim_outbox",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("installation_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("change_id", sa.Uuid(), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("generation", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("effect_version", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("attempts", sa.BigInteger(), nullable=False),
        sa.Column("next_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("installation_id", "source_id", "id", name="uq_scim_outbox_0"),
        sa.UniqueConstraint("change_id", "action", "subject_id", name="uq_scim_outbox_1"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id"],
            ["eam_scim_sources.installation_id", "eam_scim_sources.id"],
            ondelete="RESTRICT",
            name="fk_scim_outbox_3",
        ),
        sa.CheckConstraint("version >= 1", name="ck_scim_outbox_4"),
        sa.ForeignKeyConstraint(
            ["installation_id", "source_id", "change_id"],
            ["eam_scim_changes.installation_id", "eam_scim_changes.source_id", "eam_scim_changes.id"],
            ondelete="RESTRICT",
            name="fk_scim_outbox_5",
        ),
    )
    op.create_index("ix_scim_outbox_2", "eam_scim_outbox", ["state", "next_at"])


def downgrade():
    bind = op.get_bind()
    tables = (
        "eam_scim_outbox",
        "eam_scim_reconciliations",
        "eam_scim_incidents",
        "eam_scim_impacts",
        "eam_scim_changes",
        "eam_scim_evidence",
        "eam_scim_mappings",
        "eam_scim_bindings",
        "eam_scim_anchors",
        "eam_scim_periods",
        "eam_scim_members",
        "eam_scim_groups",
        "eam_scim_users",
        "eam_scim_credentials",
        "eam_scim_sources",
    )
    if bind.dialect.name == "postgresql":
        for table in tables:
            bind.execute(sa.text(f'LOCK TABLE "{table}" IN ACCESS EXCLUSIVE MODE'))
    for table in tables:
        if bind.scalar(sa.text(f'SELECT 1 FROM "{table}" LIMIT 1')):
            raise RuntimeError("Cannot downgrade a directory with provisioning history")
    op.drop_table("eam_scim_outbox")
    op.drop_table("eam_scim_reconciliations")
    op.drop_table("eam_scim_incidents")
    op.drop_table("eam_scim_impacts")
    op.drop_table("eam_scim_changes")
    op.drop_table("eam_scim_evidence")
    op.drop_table("eam_scim_mappings")
    op.drop_table("eam_scim_bindings")
    op.drop_table("eam_scim_anchors")
    op.drop_table("eam_scim_periods")
    op.drop_table("eam_scim_members")
    op.drop_table("eam_scim_groups")
    op.drop_table("eam_scim_users")
    op.drop_table("eam_scim_credentials")
    op.drop_table("eam_scim_sources")
