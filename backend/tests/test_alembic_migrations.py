"""Alembic migration tests against a real PostgreSQL database.

Verifies the single baseline revision: table creation, extensions, indexes,
defaults, the declarations it seeds, and the downgrade round trip.

Required environment variable:
    INTEGRATION_MIGRATION_DATABASE_URL=postgresql+asyncpg://...
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, select, text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import settings
from scripts import migrate as services_migrate
from scripts.check_migrations import REVISION_ID_MAX_LENGTH

_DATABASE_URL = os.environ.get("INTEGRATION_MIGRATION_DATABASE_URL")


def _key_expression(column: str) -> str:
    """``sql_key`` as PostgreSQL stores it: ``lower(rtrim(trim(x), '.'))``."""
    return f"lower(rtrim(trim(bothfrom{column}),'.'::text))"
if not _DATABASE_URL:
    _message = "set INTEGRATION_MIGRATION_DATABASE_URL to run Alembic PostgreSQL tests"
    if os.environ.get("REQUIRE_INTEGRATION") == "1":
        raise RuntimeError(f"{_message} — REQUIRE_INTEGRATION=1 forbids skipping")
    pytest.skip(_message, allow_module_level=True)

pytestmark = pytest.mark.integration

_ROOT = Path(__file__).resolve().parents[1]


def _alembic_config() -> Config:
    config = Config(str(_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(_ROOT / "alembic"))
    return config


def _head_revision() -> str:
    from alembic.script import ScriptDirectory

    return ScriptDirectory.from_config(_alembic_config()).get_current_head()


def _run_migration(action: str, revision: str) -> None:
    config = _alembic_config()
    if action == "upgrade":
        command.upgrade(config, revision)
    elif action == "downgrade":
        command.downgrade(config, revision)
    else:
        raise ValueError(f"unsupported migration action: {action}")


async def _table_names(engine) -> set[str]:
    async with engine.connect() as connection:
        return set(
            await connection.run_sync(lambda sync: inspect(sync).get_table_names())
        )


#: The module-definition keys stored in ``json`` columns. A ``text()`` query
#: carries no type information, so whether one of these arrives as a decoded
#: object or as its text depends on the driver's codecs, while the rest of the row
#: is plain text in every case.
_JSON_MODULE_KEYS = frozenset({"asset_types", "fields", "dedup_fields", "storage"})


def _as_stored(value, key: str):
    """A stored module value as Python, whichever layer decoded it."""
    import json

    if key in _JSON_MODULE_KEYS and isinstance(value, str):
        return json.loads(value)
    return value


def _json_value(value):
    """A JSON column as Python, whichever layer decoded it."""
    import json

    return json.loads(value) if isinstance(value, str) else value


async def _column_names(engine, table_name: str) -> set[str]:
    async with engine.connect() as connection:
        return set(
            await connection.run_sync(
                lambda sync: {
                    column["name"] for column in inspect(sync).get_columns(table_name)
                }
            )
        )


@pytest.mark.asyncio
async def test_clean_database_upgrades_to_head_and_seeds_required_registry(monkeypatch):
    """A fresh PostgreSQL database reaches the head and holds the declarations.

    The baseline is the whole history, so this is what a new installation is:
    the schema plus the platform's own registry rows, and nothing else.
    """
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")

        tables = await _table_names(engine)
        assert {
            "alembic_version",
            "users",
            "assets",
            "drp_phishing_domains",
            "drp_breaches",
            "reports",
            "jobs",
            "drp_connectors",
            "drp_modules",
            "drp_findings",
            "system_settings",
            "drp_audit_logs",
            "drp_refresh_families",
            "alert_deliveries",
            "dns_security_observations",
            "source_observations",
            "dns_expiry_monitors",
            "ingestion_events",
            "source_accounts",
            "installation_license",
            "report_branding_profile",
            "report_branding_versions",
            "eam_policy",
            "eam_roles",
            "eam_user_groups",
            "eam_asset_groups",
            "eam_role_actions",
            "eam_user_group_members",
            "eam_asset_group_members",
            "eam_assignments", "eam_limits", "eam_candidates", "eam_paths", "eam_delegated", "eam_receipts",
            "eam_reviews", "eam_review_decisions",
            "eam_identity_providers", "eam_identity_links", "eam_identity_mappings", "eam_identity_memberships", "eam_identity_sessions",
            "eam_session_policies", "eam_family_assurance", "eam_provider_assurance_profiles", "eam_session_proof_receipts",
            "eam_report_proofs",
            "eam_report_assets",
            "eam_report_recipients",
            "eam_report_files",
        } <= tables

        async with engine.connect() as connection:
            revision = (
                await connection.execute(
                    text("SELECT version_num FROM alembic_version")
                )
            ).scalar_one()
            assert revision == _head_revision()

            connectors = (
                await connection.execute(
                    text(
                        "SELECT id,name,connector_type,default_job_type,aliases,status,config,token_hash,last_seen_at,last_error,api_version "
                        "FROM drp_connectors ORDER BY name"
                    )
                )
            ).all()
            #: The registry the baseline seeds: every standard label follows
            #: `<module>-<provider>[-<task>]`, and the module a connector feeds is
            #: the module id itself.
            expected_connectors = sorted(
                [
                    ("breaches-hibp", "breaches", "breaches.hibp"),
                    ("dns-ctlogs", "dns", "dns.ctlogs"),
                    ("dns-netlas", "dns", "dns.netlas"),
                    ("dns-rdap", "dns", "dns.rdap"),
                    ("dns-resolver", "dns", "dns.resolver"),
                    ("dns-shodan", "dns", "dns.shodan"),
                    ("dns-tlsprobe", "dns", "dns.tlsprobe"),
                    ("dns-virustotal", "dns", "dns.virustotal"),
                    ("exposure-netlas", "exposure", "exposure.netlas"),
                    ("phishing-dnstwist", "phishing", "phishing.dnstwist"),
                    ("phishing-netlas", "phishing", "phishing.netlas"),
                    ("phishing-shodan", "phishing", "phishing.shodan"),
                ]
            )
            assert [
                (row.name, row.connector_type, row.default_job_type)
                for row in connectors
            ] == expected_connectors
            aliases = {row.name: row.aliases for row in connectors}
            #: A connector answers to every spelling it has ever had, and the
            #: *first* alias is the value a source identity is derived from. That
            #: order is the whole point: it is what keeps an already-issued token
            #: authenticating and an existing observation attached to the provider
            #: that reported it.
            assert aliases["phishing-shodan"] == ["shodan", "shodan-phishing-default"]
            shipped = {row.name: row for row in connectors}
            #: Where a row's settings live: the keyed provider an operator switches
            #: on by hand carries an empty config for them to fill in, while the
            #: rows a Compose profile enables are declared with none. The netlas
            #: rows are the exception: they carry the provider's own limits as
            #: config (AUD-021), because the core applies a declaration instead of
            #: naming a provider, and the certificate bucket needs its own cap.
            netlas_caps = {
                "requests_per_minute_ceiling": 60,
                "certificate_requests_per_minute": 3,
            }
            for name in ("dns-netlas", "phishing-netlas", "exposure-netlas"):
                assert _json_value(shipped[name].config) == netlas_caps
            for name in ("phishing-shodan", "dns-virustotal", "dns-shodan", "breaches-hibp", "dns-ctlogs"):
                assert shipped[name].status == "disabled"
                assert _json_value(shipped[name].config) == {}
            assert shipped["phishing-dnstwist"].config is None
            assert shipped["phishing-dnstwist"].token_hash is None
            assert {row.name for row in connectors if row.status == "enabled"} == {
                "phishing-dnstwist", "dns-resolver", "dns-tlsprobe",
            }
            assert shipped["dns-rdap"].status == "disabled"

            assert aliases["breaches-hibp"] == ["hibp", "hibp-breaches-default"]
            #: The active probe carries no provider credential, so its row declares no
            #: source account and no config: an operator turns it on by token alone.
            assert shipped["dns-tlsprobe"].config is None
            assert aliases["dns-tlsprobe"] == ["dns-tlsprobe", "tlsprobe-dns-security-default"]
            assert aliases["dns-rdap"] == ["dns-rdap", "rdap-dns-security-default"]
            assert aliases["dns-resolver"] == [
                "dns-resolver",
                "resolver-dns-security-default",
            ]
            assert aliases["dns-ctlogs"] == ["dns-ctlogs", "ctlogs-dns-security-default"]
            assert aliases["dns-virustotal"] == [
                "dns-virustotal",
                "virustotal-dns-security-default",
            ]
            assert aliases["dns-shodan"] == ["dns-shodan", "shodan-dns-security-default"]
            #: Every connector carries at least one alias. Together with the name
            #: they are the spellings a worker may authenticate under, so a label
            #: that stops being accepted breaks tokens and source identity without
            #: failing a single scan.
            assert all(row.aliases for row in connectors)
            #: One account per *provider*, and only for the providers this release
            #: ships. A withdrawn provider has no account here, because a seeded
            #: row that cannot run is a row an operator has to clean up.
            accounts = (
                await connection.execute(
                    text(
                        "SELECT source_id, name, policy, access_state FROM "
                        "source_accounts ORDER BY source_id"
                    )
                )
            ).all()
            assert [(row.source_id, row.name) for row in accounts] == [
                ("hibp", "default"),
                ("netlas", "default"),
                ("shodan", "default"),
                ("virustotal", "default"),
            ]
            #: A seeded account declares that the provider exists; it does not
            #: decide that using it is allowed, so none of them is approved.
            assert all(
                _json_value(row.policy) == {"approved": False} for row in accounts
            )
            assert {row.access_state for row in accounts} == {"unknown"}
            assert (
                await connection.execute(
                    text("SELECT count(*) FROM drp_connectors WHERE aliases IS NULL")
                )
            ).scalar_one() == 0
            opt_in = (
                await connection.execute(
                    text(
                        "SELECT status, provider, quota_group FROM drp_connectors WHERE provider IS NOT NULL"
                    )
                )
            ).all()
            #: Netlas is the optional passive provider that ships switched off, so
            #: its three workers are the whole opt-in set: seeded disabled, waiting
            #: for an operator's key, an approved quota and explicit enablement.
            #: Shodan and VirusTotal are provider-backed too, and are enabled by
            #: the profile that starts them rather than by a seeded registry row.
            assert len(opt_in) == 7
            assert all(row.quota_group == "default" for row in opt_in)
            assert sorted(row.provider for row in opt_in) == [
                "hibp",
                "netlas",
                "netlas",
                "netlas",
                "shodan",
                "shodan",
                "virustotal",
            ]
            assert all(row.status == "disabled" for row in opt_in)
            #: The breach worker reads a provider key, so it is one of the
            #: provider-backed rows and is gated the same way: seeded disabled
            #: until an operator configures its key and approves the account.
            hibp = (
                await connection.execute(
                    text(
                        "SELECT provider, quota_group, status, source_account_id "
                        "FROM drp_connectors WHERE name = 'breaches-hibp'"
                    )
                )
            ).one()
            assert (hibp.provider, hibp.quota_group, hibp.status) == (
                "hibp",
                "default",
                "disabled",
            )
            assert hibp.source_account_id is not None
            #: A fresh installation seeds the platform's own declarations and
            #: nothing else. Everything that carries an observation, a finding or
            #: a queue position starts empty, so the operator's first scan is the
            #: first row in each of these tables.
            for table in (
                "source_observations",
                "dns_security_observations",
                "dns_expiry_monitors",
                "drp_findings",
                "drp_phishing_domains",
                "drp_breaches",
                "assets",
                "jobs",
                "schedule_occurrences",
                "report_artifact_cleanup",
                "report_audit_outbox",
            ):
                assert (
                    await connection.execute(text(f"SELECT count(*) FROM {table}"))
                ).scalar_one() == 0, f"{table} is not empty on a fresh install"

            modules = (
                (
                    await connection.execute(
                        text(
                            "SELECT id, label, description, finding_kind, asset_types, "
                            "fields, dedup_fields, title_field, storage, enabled, builtin "
                            "FROM drp_modules ORDER BY id"
                        )
                    )
                )
                .mappings()
                .all()
            )
            assert [(row["id"], row["finding_kind"]) for row in modules] == [
                ("brand_abuse", "brand_abuse"),
                ("breaches", "breach"),
                ("dns", "dns_observation"),
                ("exposure", "exposure"),
                ("leaks", "secret_leak"),
                ("phishing", "phishing"),
                ("threat_feeds", "threat_feed_match"),
            ]
            # Every seeded value, not just the ids: a module row is data the core
            # dispatches on (``storage.adapter`` selects the write path, and
            # ``dedup_fields`` decides what counts as a duplicate), so a seed that
            # differs from the application's own definition is a functional
            # difference — invisible until a connector submits through that
            # module, and invisible to the SQLite suite, which seeds no rows at
            # all because it builds its schema from the models.
            from app.services.module_registry import BUILTIN_MODULE_DEFINITIONS

            stored = {row["id"]: dict(row) for row in modules}
            for definition in BUILTIN_MODULE_DEFINITIONS:
                row = stored[definition["id"]]
                for key, value in definition.items():
                    assert (
                        _as_stored(row[key], key) == value
                    ), f"{definition['id']}.{key} drifted"
                assert row["enabled"] is True
                assert row["builtin"] is True

            schedule = (
                await connection.execute(
                    text(
                        "SELECT schedule_phishing, schedule_breaches, "
                        "schedule_dns_security, schedule_exposure, schedules FROM system_settings"
                    )
                )
            ).one()
            assert schedule.schedule_phishing is not None
            assert schedule.schedule_breaches is not None
            assert schedule.schedule_dns_security is not None
            assert schedule.schedule_exposure is None
            seeded_dynamic = _json_value(schedule.schedules)
            assert isinstance(seeded_dynamic, dict)
            assert set(seeded_dynamic.keys()) >= {"threat_feeds", "brand_abuse"}

        user_columns = await _column_names(engine, "users")
        assert {
            "rate_limit_minutes",
            "must_change_password",
            "must_enrol_mfa",
            "mfa_failed_attempts",
            "mfa_locked_until",
        } <= user_columns
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_full_migration_round_trip_to_base_and_back(monkeypatch):
    """The baseline must downgrade cleanly and re-apply."""
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", "base")

        tables_at_base = await _table_names(engine)
        assert tables_at_base <= {"alembic_version"}
        async with engine.connect() as connection:
            revision = (
                await connection.execute(
                    text("SELECT version_num FROM alembic_version")
                )
            ).scalar_one_or_none()
            assert revision is None

        await asyncio.to_thread(_run_migration, "upgrade", "head")
        tables_at_head = await _table_names(engine)
        assert {
            "users",
            "assets",
            "drp_phishing_domains",
            "drp_breaches",
            "reports",
            "jobs",
            "drp_connectors",
            "system_settings",
            "drp_audit_logs",
            "drp_refresh_families",
            "drp_modules",
            "drp_findings",
            "alert_deliveries",
            "dns_security_observations",
            "source_observations",
            "dns_expiry_monitors",
            "ingestion_events",
            "source_accounts",
        } <= tables_at_head
        async with engine.connect() as connection:
            revision = (
                await connection.execute(
                    text("SELECT version_num FROM alembic_version")
                )
            ).scalar_one()
            assert revision == _head_revision()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_migrated_schema_matches_orm_metadata(monkeypatch):
    """The check that would have caught the unhealthy backend on 2026-09-24.

    ``SystemSettings`` mapped a ``telegram_chat_id`` column that no revision
    created. The unit suite cannot see that, because it builds its schema with
    ``Base.metadata.create_all`` — from the very metadata under test. This test
    compares the metadata against a database built by the migrations, and a
    disagreement between those two is a startup failure: the lifespan in
    ``app/main.py`` selects every mapped column before the API serves anything.
    """
    from app.core.database import Base

    import app.models  # noqa: F401  (populates Base.metadata)

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        database_tables = await _table_names(engine)

        problems: list[str] = []
        for table_name, table in sorted(Base.metadata.tables.items()):
            if table_name not in database_tables:
                problems.append(
                    f"{table_name}: mapped by the models but no revision creates it"
                )
                continue
            in_database = await _column_names(engine, table_name)
            mapped = {column.name for column in table.columns}
            for column in sorted(mapped - in_database):
                problems.append(
                    f"{table_name}.{column}: mapped by the models but not created by "
                    f"the migrations"
                )
            for column in sorted(in_database - mapped):
                problems.append(
                    f"{table_name}.{column}: created by the migrations but not mapped "
                    f"by any model"
                )

        assert problems == [], (
            "the migrated schema and Base.metadata disagree — a fresh deployment "
            "reads the models, so every difference here is a failed startup:\n  "
            + "\n  ".join(problems)
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_the_startup_seeder_runs_against_a_freshly_migrated_database(monkeypatch):
    """``scripts.seed_defaults``, exactly as the container entrypoint runs it.

    This is the step that actually failed on a fresh deployment: the seeder is
    the first ORM read in the entrypoint, the entrypoint runs with ``set -e``, so
    the container exited before Uvicorn started and Docker reported only
    "unhealthy". Reproducing it here means the next mismatch of this kind fails a
    test rather than a `docker compose up`.
    """
    from app.models import SystemSettings
    from scripts import seed_defaults

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")

        await seed_defaults._seed()

        session_factory = async_sessionmaker(
            engine, class_=AsyncSession, expire_on_commit=False
        )
        async with session_factory() as session:
            row = (
                await session.execute(select(SystemSettings).limit(1))
            ).scalar_one_or_none()
        assert row is not None

        async with engine.connect() as connection:
            count = (
                await connection.execute(text("SELECT count(*) FROM system_settings"))
            ).scalar_one()
        assert count == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_asset_matching_order_and_search_indexes_exist(monkeypatch):
    """WI-15: the predicates that read by asset, the list order and substring search.

    Every asset-scoped read filters on the module's denormalized ``matched_*``
    column, and every page of the asset list orders by ``created_at, id`` — both
    were sequential scans (AST-17/18). Substring search (``ILIKE '%term%'``) keeps
    its own access path, a trigram GIN index (AST-19), which is why the
    ``pg_trgm`` extension has to be installable by the migrating role. The same
    applies to the phishing list's three searched columns (AST-47).
    """
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    btree_indexes = {
        "drp_phishing_domains": "ix_drp_phishing_domains_matched_asset",
        "drp_findings": "ix_drp_findings_matched_asset",
        "source_observations": "ix_source_observations_matched_asset",
        "assets": "ix_assets_created_at_id",
    }
    trigram_indexes = (
        "ix_assets_normalized_value_trgm",
        "ix_assets_asset_value_trgm",
        # AST-47: the phishing list's substring search over the domain, the
        # matched asset and the address. Without these every search reads the
        # candidate table, exactly as the asset search did before its indexes.
        "ix_drp_phishing_domains_phishing_domain_trgm",
        "ix_drp_phishing_domains_matched_asset_trgm",
        "ix_drp_phishing_domains_ip_address_trgm",
    )
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")

        async with engine.connect() as connection:
            for table, index in btree_indexes.items():
                names = await connection.run_sync(
                    lambda sync, table=table: {
                        item["name"] for item in inspect(sync).get_indexes(table)
                    }
                )
                assert index in names, f"{table} is missing {index}"
            definitions = {
                name: definition
                for name, definition in (
                    await connection.execute(
                        text(
                            "SELECT indexname, indexdef FROM pg_indexes "
                            "WHERE indexname = ANY(:names)"
                        ),
                        {"names": list(trigram_indexes)},
                    )
                ).all()
            }
        assert set(definitions) == set(trigram_indexes), definitions
        for name, definition in definitions.items():
            assert "USING gin" in definition, definition
            assert "gin_trgm_ops" in definition, definition

        # Dropping the only revision removes both index families and leaves the
        # extension alone: it is database-wide, and an operator's own query may be
        # using it.
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        async with engine.connect() as connection:
            remaining = (
                await connection.execute(
                    text(
                        "SELECT count(*) FROM pg_indexes WHERE indexname = ANY(:names)"
                    ),
                    {"names": [*btree_indexes.values(), *trigram_indexes]},
                )
            ).scalar_one()
            assert remaining == 0, "downgrade left the new indexes behind"
            installed = (
                await connection.execute(
                    text("SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm'")
                )
            ).scalar_one()
            assert installed == 1, "downgrade removed the shared pg_trgm extension"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_the_candidate_scoring_schema_is_created_and_removed(monkeypatch):
    """WI-07/WI-08: the scoring columns, the signal table and their indexes.

    Scoring reads `confidence` on every page of the candidate list and on every
    alert decision, and answers "why is this candidate at 85?" from
    `phishing_candidate_signals` — so both have to exist after a real migration,
    and the downgrade has to take them away again. The unit suite cannot see
    either: it builds its schema from the same models the drift gate compares, and
    this revision's dialect is not SQLite.
    """
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    candidate_columns = {
        "confidence",
        "signals",
        "digest_queued_at",
        # WI-12 (W1.6): the manual verdict, its reason and its author.
        "verdict",
        "verdict_reason",
        "verdict_by",
        "verdict_at",
    }
    signal_columns = {
        "id",
        "candidate_id",
        "name",
        "value",
        "confidence",
        "observed_at",
        "source",
    }
    indexes = {
        "drp_phishing_domains": (
            "ix_phishing_confidence",
            "ix_phishing_domains_confidence_status",
        ),
        "phishing_candidate_signals": ("ix_phishing_candidate_signals_candidate",),
    }
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")

        assert candidate_columns <= await _column_names(engine, "drp_phishing_domains")
        assert signal_columns <= await _column_names(
            engine, "phishing_candidate_signals"
        )
        async with engine.connect() as connection:
            for table, expected in indexes.items():
                names = await connection.run_sync(
                    lambda sync, table=table: {
                        item["name"] for item in inspect(sync).get_indexes(table)
                    }
                )
                missing = set(expected) - names
                assert not missing, f"{table} is missing {sorted(missing)}"

        # The child table goes first: dropping the candidate table with a signal
        # row still referencing it is what a downgrade must not attempt.
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        remaining = await _table_names(engine)
        assert "phishing_candidate_signals" not in remaining
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_the_timed_reads_are_backed_by_their_own_indexes(monkeypatch):
    """A-20: the two reads that happen on a timer, each with an access path.

    ``ConnectorService.claim_work`` filters on ``status='pending'`` and orders by
    ``created_at``; it is the read every connector makes on every poll, which
    makes it the most frequent one this table has. ``dispatch_notification_events``
    and ``enrich_one_event`` filter on ``kind``, ``processed_at IS NULL`` and a due
    ``next_attempt_at`` every fifteen seconds, over the rows the retention window
    keeps — the whole table the dispatcher exists to drain. A single-column index
    serves neither predicate, and the DDL lives in one place, so this asserts the
    composites are there after a real migration and gone after the downgrade.
    """
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    expected = {
        "jobs": "ix_jobs_status_created",
        "ingestion_events": "ix_ingestion_events_due",
    }
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")

        async with engine.connect() as connection:
            for table, index in expected.items():
                names = await connection.run_sync(
                    lambda sync, table=table: {
                        item["name"] for item in inspect(sync).get_indexes(table)
                    }
                )
                assert index in names, f"{table} is missing {index}: {sorted(names)}"

        await asyncio.to_thread(_run_migration, "downgrade", "base")
        async with engine.connect() as connection:
            remaining = (
                await connection.execute(
                    text(
                        "SELECT count(*) FROM pg_indexes WHERE indexname = ANY(:names)"
                    ),
                    {"names": list(expected.values())},
                )
            ).scalar_one()
        assert remaining == 0, "downgrade left the claim/outbox indexes behind"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_the_matching_rule_is_backed_by_expression_indexes(monkeypatch):
    """WI-20: the indexes the matched predicates can actually use.

    The ``matched_*`` columns are also indexed as stored, but the matching rule
    compares ``lower(rtrim(trim(x), '.'))`` — an index on the bare column is not
    usable by that expression, so every asset-scoped lookup scanned the table.
    These expression indexes match the predicate character for character, which is
    what turns the involvement counters and the ``has_findings`` filter into index
    lookups. The email domain index is the email-to-domain branch of the rule.
    """
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    #: ``index name -> the expression PostgreSQL stores``. ``sql_key`` renders
    #: ``lower(rtrim(trim(x), '.'))``, which the server normalizes to the text
    #: below; the email domain branch is ``EmailDomain``'s PostgreSQL rendering.
    expression_indexes = {
        "ix_drp_phishing_domains_matched_asset_key": _key_expression("matched_asset"),
        "ix_drp_findings_matched_asset_key": _key_expression("matched_asset"),
        "ix_source_observations_matched_asset_key": _key_expression("matched_asset"),
        "ix_dns_security_observations_subject_key": _key_expression("subject"),
        "ix_dns_security_observations_value_key": _key_expression("value"),
        "ix_drp_breaches_matched_domain_key": _key_expression("matched_domain"),
        "ix_drp_breaches_matched_email_key": _key_expression("matched_email"),
        "ix_drp_breaches_matched_email_domain": (
            "lower(split_part((matched_email)::text,'@'::text,2))"
        ),
        "ix_assets_normalized_value_key": (
            "lower(rtrim(trim(bothfromcoalesce(normalized_value,asset_value)),'.'::text))"
        ),
    }
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "head")

        async with engine.connect() as connection:
            definitions = {
                name: definition
                for name, definition in (
                    await connection.execute(
                        text(
                            "SELECT indexname, indexdef FROM pg_indexes "
                            "WHERE indexname = ANY(:names)"
                        ),
                        {"names": list(expression_indexes)},
                    )
                ).all()
            }
        assert set(definitions) == set(expression_indexes), definitions
        for name, fragment in expression_indexes.items():
            # The planner only uses an expression index whose expression it finds
            # verbatim, so the index text is the contract, not a detail.
            normalized = definitions[name].lower().replace(" ", "").replace('"', "")
            assert fragment.replace(" ", "") in normalized, definitions[name]

        # The only revision there is owns these indexes, so dropping it removes
        # them: nothing in the schema outlives the baseline.
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        async with engine.connect() as connection:
            remaining = (
                await connection.execute(
                    text("SELECT count(*) FROM pg_indexes WHERE indexname = ANY(:names)"),
                    {"names": list(expression_indexes)},
                )
            ).scalar_one()
            assert remaining == 0, "downgrade left the expression indexes behind"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_version_column_width_matches_the_revision_id_limit(monkeypatch):
    """The migration gate enforces a revision-id length; pin the real width."""
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with engine.connect() as connection:
            width = (
                await connection.execute(
                    text(
                        "SELECT character_maximum_length FROM "
                        "information_schema.columns WHERE table_name = "
                        "'alembic_version' AND column_name = 'version_num'"
                    )
                )
            ).scalar_one()
        assert width == REVISION_ID_MAX_LENGTH
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_a_database_whose_recorded_revision_vanished_is_adopted(monkeypatch):
    """The upgrade path for an installation created before the history collapsed.

    Such a database holds the schema the baseline creates while recording an id
    whose file is gone, which is the one state Alembic refuses to move. The
    wrapper records the baseline, and the upgrade that follows must then be a
    no-op — not a second creation of tables that already exist. `alembic stamp`
    is not a candidate here: it reads the recorded revision before writing and
    fails on this database, which is why the wrapper writes the row itself.
    """
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    vanished = "0016_vanished_revision"
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", "0002_connector_addon")
        async with engine.begin() as connection:
            await connection.execute(
                text("UPDATE alembic_version SET version_num = :vanished"),
                {"vanished": vanished},
            )

        async with engine.connect() as connection:
            # The state the wrapper must recognise as "not one of ours any more".
            assert services_migrate._unresolvable(
                services_migrate._alembic_config(), vanished
            )
            await connection.run_sync(services_migrate._adopt)

        async with engine.connect() as connection:
            recorded = (
                await connection.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
        assert recorded == "0002_connector_addon"

        # The next upgrade adds the installation identity without skipping a revision.
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with engine.connect() as connection:
            assert (await connection.execute(text("SELECT version_num FROM alembic_version"))).scalar_one() == _head_revision()
            assert (await connection.execute(text("SELECT count(*) FROM installation_license"))).scalar_one() == 1
            assert (
                await connection.execute(
                    text("SELECT count(*) FROM drp_modules WHERE builtin IS TRUE")
                )
            ).scalar_one() == 7
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_license_migration_and_concurrent_replacement(monkeypatch):
    from uuid import UUID, uuid4
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.licensing.service import LicenseService
    from app.licensing.verifier import LicenseError, fingerprint
    from tests.test_licensing import NOW, _claims, _document

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", "0002_connector_addon")
        assert "installation_license" not in await _table_names(engine)
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with factory() as db:
            initial = await LicenseService(db).status()
        assert UUID(initial["deployment_id"]).version == 4
        assert initial["state"] == "community"
        signer = Ed25519PrivateKey.generate()
        keys = {"test-only": signer.public_key()}
        documents = [
            _document(signer, _claims(initial["deployment_id"], sequence=number))
            for number in (1, 2)
        ]
        actors = [uuid4(), uuid4()]

        async def activate(token, actor):
            async with factory() as db:
                service = LicenseService(db, keys, lambda: NOW)
                try:
                    result = await service.activate(
                        token, initial["version"], fingerprint(token),
                        user_id=actor, ip_address="127.0.0.1",
                    )
                    return result["version"]
                except LicenseError as exc:
                    await db.rollback()
                    return str(exc)

        results = await asyncio.gather(*(activate(doc, actor) for doc, actor in zip(documents, actors)))
        assert results.count(initial["version"] + 1) == 1
        assert results.count("license_conflict") == 1
        async with factory() as db:
            assert (await LicenseService(db, keys, lambda: NOW).status())["version"] == 2
            count = (await db.execute(text(
                "SELECT count(*) FROM drp_audit_logs WHERE action='license.activated' "
                "AND user_id IN (:first, :second)"
            ), {"first": actors[0], "second": actors[1]})).scalar_one()
            assert count == 1
        with pytest.raises(RuntimeError, match="Structured audit rows"):
            await asyncio.to_thread(_run_migration, "downgrade", "0011_scim_provisioning")
        # Only these two synthetic actors belong to this fixture. Prove that the
        # refused downgrade preserved their single effect before disposing of it.
        async with engine.begin() as connection:
            affected = (await connection.execute(text(
                "DELETE FROM drp_audit_logs WHERE action='license.activated' "
                "AND user_id IN (:first, :second) AND envelope_version=1 RETURNING id"
            ), {"first": actors[0], "second": actors[1]})).all()
            assert len(affected) == 1
    finally:
        # This suite uses the dedicated migration database. Restore its fresh
        # Community state for the subsequent PostgreSQL-only suites.
        await asyncio.to_thread(_run_migration, "downgrade", "0002_connector_addon")
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await engine.dispose()


@pytest.mark.asyncio
async def test_report_branding_migration_preserves_legacy_rows(monkeypatch):
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    report_id, job_id = uuid4(), uuid4()
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", "0003_installation_license")
        async with engine.begin() as conn:
            await conn.execute(text(
                "INSERT INTO reports(id,report_name,file_path,status) "
                "VALUES (:id,'Legacy queued report','','pending')"
            ), {"id": report_id})
            await conn.execute(text(
                "INSERT INTO jobs(id,job_type,status,params) "
                "VALUES (:id,'report.generate','pending',json_build_object('report_id',cast(:rid as text)))"
            ), {"id": job_id, "rid": str(report_id)})
            before_report = (await conn.execute(text(
                "SELECT to_jsonb(r) FROM reports r WHERE id=:id"
            ), {"id": report_id})).scalar_one()
            before_job = (await conn.execute(text(
                "SELECT to_jsonb(j) FROM jobs j WHERE id=:id"
            ), {"id": job_id})).scalar_one()
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with engine.connect() as conn:
            row = (await conn.execute(text(
                "SELECT to_jsonb(r)-'template'-'sections'-'branding_version', "
                "template, sections, branding_version FROM reports r WHERE id=:id"
            ), {"id": report_id})).one()
            assert tuple(row) == (before_report, "standard", None, None)
            assert (await conn.execute(text(
                "SELECT to_jsonb(j) FROM jobs j WHERE id=:id"
            ), {"id": job_id})).scalar_one() == {**before_job, "session_authority": None}
            assert tuple((await conn.execute(text(
                "SELECT v.version,v.display_name,v.accent_color,v.logo_png "
                "FROM report_branding_profile p JOIN report_branding_versions v "
                "ON p.current_version=v.version WHERE p.id=1"
            ))).one()) == (1, "OpenDRP", "#16A34A", None)
    finally:
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM jobs WHERE id=:id"), {"id": job_id})
            await conn.execute(text("DELETE FROM reports WHERE id=:id"), {"id": report_id})
        await engine.dispose()

@pytest.mark.asyncio
async def test_access_migration_legacy_data_and_pristine_roundtrip(monkeypatch):
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    ids = [uuid4() for _ in range(3)]
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", "0004_report_branding")
        async with engine.begin() as conn:
            for uid, role, active in zip(ids, ["admin", "analyst", "viewer"], [True, True, False]):
                await conn.execute(text(
                    "INSERT INTO users(id,email,password_hash,role,is_active) "
                    "VALUES (:id,:email,'synthetic',CAST(:role AS user_role),:active)"
                ), {"id": uid, "email": f"{uid}@example.invalid", "role": role, "active": active})
            before = (await conn.execute(text(
                "SELECT to_jsonb(u) FROM users u WHERE id=ANY(:ids) ORDER BY id"
            ), {"ids": ids})).scalars().all()
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with engine.connect() as conn:
            after = (await conn.execute(text(
                "SELECT to_jsonb(u)-'access_mode'-'access_version'-'local_recovery_ready'-'mf_only'-'cx_only', "
                "access_mode,access_version,local_recovery_ready,mf_only,cx_only FROM users u WHERE id=ANY(:ids) ORDER BY id"
            ), {"ids": ids})).all()
            assert [row[0] for row in after] == before
            assert all(tuple(row[1:]) == ("legacy", 1, False, False, False) for row in after)
            assert tuple((await conn.execute(text(
                "SELECT id,revision,protected_enrollment FROM eam_policy"
            ))).one()) == (1, 1, False)
        await asyncio.to_thread(_run_migration, "downgrade", "0004_report_branding")
        async with engine.connect() as conn:
            restored = (await conn.execute(text(
                "SELECT to_jsonb(u) FROM users u WHERE id=ANY(:ids) ORDER BY id"
            ), {"ids": ids})).scalars().all()
            assert restored == before
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM users WHERE id=ANY(:ids)"), {"ids": ids})
        await engine.dispose()


@pytest.mark.asyncio
async def test_access_downgrade_refuses_managed_user_and_policy_history(monkeypatch):
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    uid = uuid4()
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with engine.begin() as conn:
            await conn.execute(text(
                "INSERT INTO users(id,email,password_hash,role,access_mode) "
                "VALUES (:id,:email,'synthetic','viewer','managed')"
            ), {"id": uid, "email": f"{uid}@example.invalid"})
        with pytest.raises(RuntimeError, match="user access state"):
            await asyncio.to_thread(_run_migration, "downgrade", "0004_report_branding")
        async with engine.begin() as conn:
            assert (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar_one() == _head_revision()
            assert (await conn.execute(text("SELECT access_mode FROM users WHERE id=:id"), {"id": uid})).scalar_one() == "managed"
            await conn.execute(text("DELETE FROM users WHERE id=:id"), {"id": uid})
            await conn.execute(text("UPDATE eam_policy SET revision=2 WHERE id=1 AND revision=1"))
        with pytest.raises(RuntimeError, match="policy state"):
            await asyncio.to_thread(_run_migration, "downgrade", "0004_report_branding")
        async with engine.connect() as conn:
            assert (await conn.execute(text("SELECT revision FROM eam_policy WHERE id=1"))).scalar_one() == 2
    finally:
        # Dedicated migration test database: remove only synthetic fixture state.
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM users WHERE id=:id"), {"id": uid})
            await conn.execute(text("UPDATE eam_policy SET revision=1 WHERE id=1 AND revision=2"))
        await engine.dispose()


@pytest.mark.asyncio
async def test_access_migration_failure_is_transactional(monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", "0004_report_branding")
        async with engine.begin() as conn:
            # A collision after user columns and the first table have been added
            # proves transactional DDL, without injecting a production failpoint.
            await conn.execute(text("CREATE TABLE eam_roles(synthetic_marker integer)"))
        with pytest.raises(SQLAlchemyError):
            await asyncio.to_thread(_run_migration, "upgrade", "head")
        tables = await _table_names(engine)
        assert "eam_roles" in tables and "eam_policy" not in tables
        assert "access_mode" not in await _column_names(engine, "users")
        async with engine.begin() as conn:
            assert (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar_one() == "0004_report_branding"
            await conn.execute(text("DROP TABLE eam_roles"))
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_restricted_archive_downgrade_requires_empty_storage(monkeypatch):
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    rid = uuid4()
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        async with engine.begin() as conn:
            await conn.execute(text(
                "INSERT INTO reports(id,report_name,file_path,status,is_truncated) "
                "VALUES (:id,'Restricted report','','restricted',false)"
            ), {"id": rid})
        with pytest.raises(RuntimeError, match="restricted archive"):
            await asyncio.to_thread(_run_migration, "downgrade", "0005_access_management")
        async with engine.connect() as conn:
            assert (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar_one() == _head_revision()
            assert (await conn.execute(text("SELECT status FROM reports WHERE id=:id"), {"id": rid})).scalar_one() == "restricted"
    finally:
        async with engine.begin() as conn:
            await conn.execute(text("DELETE FROM reports WHERE id=:id"), {"id": rid})
        await engine.dispose()


@pytest.mark.asyncio
async def test_external_identity_upgrade_and_downgrade_guard(monkeypatch):
    from uuid import uuid4
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "0008_access_reviews")
        previous = await _table_names(engine)
        await asyncio.to_thread(_run_migration, "upgrade", "0009_external_identity")
        added = {"eam_identity_providers", "eam_identity_links", "eam_identity_mappings",
                 "eam_identity_memberships", "eam_identity_sessions"}
        assert (await _table_names(engine)) - previous == added
        async with engine.begin() as connection:
            await connection.execute(text("""
                INSERT INTO eam_identity_links (id, installation_id, issuer, subject, provider_key,
                    state, version, created_at)
                VALUES (:id, :installation, 'https://synthetic.example', 'subject',
                    :provider, 'revoked', 1, now())
            """), {"id": uuid4(), "installation": uuid4(), "provider": "a" * 64})
        with pytest.raises(RuntimeError, match="External identity history"):
            await asyncio.to_thread(_run_migration, "downgrade", "0008_access_reviews")
        assert added <= await _table_names(engine)
        # Only the synthetic fixture in this dedicated database is removed.
        async with engine.begin() as connection:
            await connection.execute(text("DELETE FROM eam_identity_links"))
        await asyncio.to_thread(_run_migration, "downgrade", "0008_access_reviews")
        assert await _table_names(engine) == previous
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()

@pytest.mark.asyncio
async def test_session_policy_foundation_upgrade_and_downgrade_guard(monkeypatch):
    from uuid import uuid4
    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        await asyncio.to_thread(_run_migration, "downgrade", "base")
        await asyncio.to_thread(_run_migration, "upgrade", "0009_external_identity")
        previous = await _table_names(engine)
        await asyncio.to_thread(_run_migration, "upgrade", "0010_session_policies")
        added = {"eam_session_policies", "eam_family_assurance", "eam_provider_assurance_profiles", "eam_session_proof_receipts"}
        assert (await _table_names(engine)) - previous == added
        async with engine.begin() as connection:
            for table in sorted(added):
                assert (await connection.execute(text(f"SELECT count(*) FROM {table}"))).scalar_one() == 0
            await connection.execute(text("""
                INSERT INTO eam_session_policies
                    (id, installation_id, version, selector, phase, idle_minutes,
                     absolute_hours, proof_minutes, factors, operations, effective_at,
                     transition_end, created_by, created_at)
                VALUES (:id, :installation, 1, 'managed', 'draft', 30, 8, 10,
                        '["local_totp"]', '["export"]', now(), now(), :actor, now())
            """), {"id": uuid4(), "installation": uuid4(), "actor": uuid4()})
        with pytest.raises(RuntimeError, match="Session policy history"):
            await asyncio.to_thread(_run_migration, "downgrade", "0009_external_identity")
        assert added <= await _table_names(engine)
        async with engine.begin() as connection:
            await connection.execute(text("DELETE FROM eam_session_policies"))
            job_id = uuid4()
            await connection.execute(text(
                "INSERT INTO jobs (id,job_type,status,session_authority) "
                "VALUES (:id,'report.generate','pending','{}')"
            ), {"id": job_id})
        with pytest.raises(RuntimeError, match="Session-bound work"):
            await asyncio.to_thread(_run_migration, "downgrade", "0009_external_identity")
        async with engine.begin() as connection:
            assert (await connection.execute(text(
                "SELECT session_authority FROM jobs WHERE id=:id"
            ), {"id": job_id})).scalar_one() == {}
            await connection.execute(text("DELETE FROM jobs WHERE id=:id"), {"id": job_id})
        await asyncio.to_thread(_run_migration, "downgrade", "0009_external_identity")
        assert await _table_names(engine) == previous
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_scim_schema_interrupt_retry_and_history_guard(monkeypatch):
    from uuid import uuid4
    from alembic.operations import Operations

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    parent = "0010_session_policies"
    names = {
        "eam_scim_" + suffix for suffix in (
            "sources", "credentials", "users", "groups", "members", "anchors", "periods",
            "bindings", "mappings", "evidence", "changes", "incidents", "impacts",
            "outbox", "reconciliations",
        )
    }
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        before = await _table_names(engine)
        original = Operations.create_table

        def interrupt(operations, name, *args, **kwargs):
            result = original(operations, name, *args, **kwargs)
            if name == "eam_scim_users":
                raise RuntimeError("synthetic interruption")
            return result

        with monkeypatch.context() as scoped:
            scoped.setattr(Operations, "create_table", interrupt)
            with pytest.raises(RuntimeError, match="synthetic interruption"):
                await asyncio.to_thread(_run_migration, "upgrade", "0011_scim_provisioning")
        assert await _table_names(engine) == before
        for _ in range(2):
            await asyncio.to_thread(_run_migration, "upgrade", "0011_scim_provisioning")
        assert await _table_names(engine) == before | names
        key = uuid4()
        async with engine.begin() as connection:
            for table in sorted(names):
                assert (await connection.execute(text(f"SELECT count(*) FROM {table}"))).scalar_one() == 0
            await connection.execute(text("""
                INSERT INTO eam_scim_sources
                    (id, installation_id, version, created_at, updated_at, name, state,
                     provider_key, issuer, client_id, org, profile, trust_version,
                     generation, sequence, configuration, baseline)
                VALUES (:id, :iid, 1, now(), now(), 'Synthetic', 'draft',
                        'fixture', 'https://example.invalid', 'local', 'test', 'standard',
                        1, :generation, 0, '{}', 0)
            """), {"id": key, "iid": uuid4(), "generation": uuid4()})
        with pytest.raises(RuntimeError, match="provisioning history"):
            await asyncio.to_thread(_run_migration, "downgrade", parent)
        async with engine.begin() as connection:
            assert (await connection.execute(text(
                "SELECT name FROM eam_scim_sources WHERE id=:id"
            ), {"id": key})).scalar_one() == "Synthetic"
            await connection.execute(text("DELETE FROM eam_scim_sources WHERE id=:id"), {"id": key})
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_evidence_upgrade_interruption_and_guard(monkeypatch):
    from alembic.operations import Operations
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    parent = "0011_scim_provisioning"
    names = {"audit_" + name for name in (
        "attempts", "bundles", "deliveries", "holds", "intents", "purges",
        "scope_state", "case_items", "consents", "segment_items"
    )}
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        before = await _table_names(engine)
        original = Operations.create_table

        def interrupt(operations, name, *args, **kwargs):
            result = original(operations, name, *args, **kwargs)
            if name == "audit_segment_items":
                raise RuntimeError("synthetic interruption")
            return result

        with monkeypatch.context() as scoped:
            scoped.setattr(Operations, "create_table", interrupt)
            with pytest.raises(RuntimeError, match="synthetic interruption"):
                await asyncio.to_thread(_run_migration, "upgrade", "head")
        assert await _table_names(engine) == before
        assert "outcome" not in await _column_names(engine, "drp_audit_logs")
        for _ in range(2):
            await asyncio.to_thread(_run_migration, "upgrade", "0012_audit_evidence")
        assert await _table_names(engine) == before | names
        k = uuid4()
        async with engine.begin() as connection:
            await connection.execute(text("""
                INSERT INTO audit_holds(id,start,"end",version,released)
                VALUES (:k,now(),now()+interval '1 day',1,false)
            """), {"k": k})
        with pytest.raises(RuntimeError, match="Audit evidence"):
            await asyncio.to_thread(_run_migration, "downgrade", parent)
        async with engine.begin() as connection:
            assert await connection.scalar(text("SELECT id FROM audit_holds WHERE id=:k"), {"k": k}) == k
            await connection.execute(text("DELETE FROM audit_holds WHERE id=:k"), {"k": k})
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()


async def test_operations_interruption_retry_and_nonempty_guard(monkeypatch):
    """The EAC baseline and all of its rows survive an interrupted EO upgrade."""
    from alembic.operations import Operations
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    parent = "0012_audit_evidence"
    names = {"ops_" + name for name in (
        "read_clock",
        "access", "command", "incident", "policy", "reconciliation", "cycle", "link",
        "scope", "state", "fact", "intent", "responsibility", "task", "edge", "inbox",
    )}
    hold, permit = uuid4(), uuid4()
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        before = await _table_names(engine)
        assert not (before & names)
        async with engine.begin() as conn:
            await conn.execute(text("""
                INSERT INTO audit_holds(id,start,"end",version,released)
                VALUES (:k,now(),now()+interval '1 day',1,false)
            """), {"k": hold})
        original = Operations.create_table

        def interrupted(operations, name, *args, **kwargs):
            result = original(operations, name, *args, **kwargs)
            if name == "ops_task":
                raise RuntimeError("synthetic operations interruption")
            return result

        with monkeypatch.context() as patch:
            patch.setattr(Operations, "create_table", interrupted)
            with pytest.raises(RuntimeError, match="synthetic operations interruption"):
                await asyncio.to_thread(_run_migration, "upgrade", "0013_operations")
        assert await _table_names(engine) == before
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT version_num FROM alembic_version")) == parent
        for _ in range(2):
            await asyncio.to_thread(_run_migration, "upgrade", "0013_operations")
            assert await _table_names(engine) == before | names
        async with engine.begin() as conn:
            await conn.execute(text("""
                INSERT INTO ops_access(id,person,asset,action,mode,employment,revoked)
                VALUES (:id,:person,:asset,'incidents.read','legacy',1,true)
            """), {"id": permit, "person": uuid4(), "asset": uuid4()})
        with pytest.raises(RuntimeError, match="Enterprise Operations history"):
            await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before | names
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT revoked FROM ops_access WHERE id=:id"), {"id": permit})
            await conn.execute(text("DELETE FROM ops_access WHERE id=:id"), {"id": permit})
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT id FROM audit_holds WHERE id=:id"), {"id": hold}) == hold
            await conn.execute(text("DELETE FROM audit_holds WHERE id=:id"), {"id": hold})
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()

_CUSTOMER_TABLES = {"cx_" + name for name in (
    "state", "period", "mandate", "package", "theme", "member", "publication",
    "recipient", "ticket", "event", "goal", "command", "intent", "inbox", "checkpoint",
)}


async def test_mssp_interruption_retry_and_nonempty_guard(monkeypatch):
    """Failure after DDL must leave the EO database and its history intact."""
    from alembic.operations import Operations
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    parent = "0013_operations"
    names = {"mf_" + name for name in (
        "runtime", "customer", "link", "peer", "offer", "slot", "assignment", "actor",
        "request", "decision", "grant", "meeting", "command", "outbox", "inbox", "checkpoint",
    )} | _CUSTOMER_TABLES
    permit, employee = uuid4(), uuid4()
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        before = await _table_names(engine)
        assert not (names & before)
        async with engine.begin() as conn:
            await conn.execute(text("""
                INSERT INTO ops_access(id,person,asset,action,mode,employment,revoked)
                VALUES (:id,:person,:asset,'incidents.read','legacy',1,true)
            """), {"id": permit, "person": employee, "asset": uuid4()})
        original = Operations.create_table

        def interrupted(operations, name, *args, **kwargs):
            table = original(operations, name, *args, **kwargs)
            if name == "mf_grant":
                raise RuntimeError("synthetic MF interruption")
            return table

        with monkeypatch.context() as patch:
            patch.setattr(Operations, "create_table", interrupted)
            with pytest.raises(RuntimeError, match="synthetic MF interruption"):
                await asyncio.to_thread(_run_migration, "upgrade", "head")
        assert await _table_names(engine) == before
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT version_num FROM alembic_version")) == parent
            assert "mf_only" not in await conn.run_sync(
                lambda sync: {c["name"] for c in inspect(sync).get_columns("users")}
            )
        for _ in range(2):
            await asyncio.to_thread(_run_migration, "upgrade", "head")
            assert await _table_names(engine) == before | names
        async with engine.begin() as conn:
            await conn.execute(text("""
                INSERT INTO mf_runtime(singleton,mode,deployment,incarnation,provider,epoch,
                                       revision,quarantine,checkpoint)
                VALUES (1,'provider',:id,:inc,:p,1,1,true,0)
            """), {"id": uuid4(), "inc": uuid4(), "p": uuid4()})
        with pytest.raises(RuntimeError, match="MSSP history"):
            await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before | names
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT quarantine FROM mf_runtime WHERE singleton=1"))
            await conn.execute(text("DELETE FROM mf_runtime WHERE singleton=1"))
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT revoked FROM ops_access WHERE id=:id"), {"id": permit})
            await conn.execute(text("DELETE FROM ops_access WHERE id=:id"), {"id": permit})
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()


async def test_customer_interruption_upgrade_and_guard(monkeypatch):
    """An interrupted workspace install cannot convert existing identities."""
    from alembic.operations import Operations
    from uuid import uuid4

    monkeypatch.setattr(settings, "DATABASE_URL", _DATABASE_URL)
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    parent = "0014_mssp_foundation"
    try:
        await asyncio.to_thread(_run_migration, "upgrade", "head")
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        before = await _table_names(engine)
        assert not before & _CUSTOMER_TABLES
        original = Operations.create_table

        def interrupted(operations, name, *args, **kwargs):
            table = original(operations, name, *args, **kwargs)
            if name == "cx_ticket":
                raise RuntimeError("synthetic customer interruption")
            return table

        with monkeypatch.context() as patch:
            patch.setattr(Operations, "create_table", interrupted)
            with pytest.raises(RuntimeError, match="synthetic customer interruption"):
                await asyncio.to_thread(_run_migration, "upgrade", "head")
        assert await _table_names(engine) == before
        async with engine.begin() as conn:
            assert not await conn.scalar(text("""
                SELECT 1 FROM information_schema.columns
                WHERE table_schema=current_schema() AND table_name='users' AND column_name='cx_only'
            """))
        for _ in range(2):
            await asyncio.to_thread(_run_migration, "upgrade", "head")
            assert await _table_names(engine) == before | _CUSTOMER_TABLES
        async with engine.begin() as conn:
            assert not await conn.scalar(text("SELECT 1 FROM users WHERE cx_only"))
            await conn.execute(text("""
                INSERT INTO cx_state(singleton,installation,incarnation,epoch,revision,frozen,journal_high)
                VALUES (1,:id,:inc,1,1,true,7)
            """), {"id": uuid4(), "inc": uuid4()})
        with pytest.raises(RuntimeError, match="retained history"):
            await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before | _CUSTOMER_TABLES
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT journal_high FROM cx_state WHERE singleton=1 AND frozen")) == 7
            await conn.execute(text("DELETE FROM cx_state WHERE singleton=1"))
        await asyncio.to_thread(_run_migration, "downgrade", parent)
        assert await _table_names(engine) == before
        await asyncio.to_thread(_run_migration, "upgrade", "head")
    finally:
        await engine.dispose()
