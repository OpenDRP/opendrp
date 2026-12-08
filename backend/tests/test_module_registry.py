"""Modules are data: the registry, declared field specs and dedup keys.

Until this change the set of modules and their finding schemas were constants in
core code, so a data source whose findings fit neither table could not be
onboarded without a release. These tests pin what replaced that:

* the built-in modules are seeded from one definition, and the migration that
  inserts them cannot drift from it;
* a module definition is validated before it is stored (id grammar, field types,
  dedup coherence, title field, finding-kind uniqueness);
* a declared module's payload is validated against *its own* field
  specification — unknown keys and wrong types are refused, and the source's
  attributes still cannot smuggle a nested object into the JSON column;
* the dedup key and headline come from the module's declaration.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from app.core.exceptions import BadRequestException, NotFoundException
from app.models.job import Job, JobStatus
from app.models.module import Module
from app.models.connector import Connector
from app.services.connector_manifest import (
    ModuleSpec,
    declared_dedup_key,
    declared_finding_model,
    declared_title,
    normalize_declared_fields,
    normalize_dedup_fields,
)
from app.services.module_registry import (
    BUILTIN_MODULE_DEFINITIONS,
    create_module,
    ensure_builtin_modules,
    load_modules,
    set_module_enabled,
    update_module_metadata,
)

_MODULES_DIR = Path(__file__).resolve().parents[1] / "alembic" / "versions"


def _load_migration(name: str):
    """Import a migration file (its name starts with a digit, so no ``import``)."""
    path = _MODULES_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _declared_spec(**overrides) -> ModuleSpec:
    """A module declared the way an operator would: own fields, own dedup."""
    base = {
        "id": "code_leak",
        "label": "Code leaks",
        "description": "Source code exposed in public repositories.",
        "finding_kind": "code_leak",
        "asset_types": ("domain",),
        "fields": {
            "repository": {"type": "str", "required": True},
            "file_path": {"type": "str"},
            "secret_kind": {"type": "str", "required": True},
            "lines": {"type": "int"},
            "first_seen": {"type": "date"},
            "tags": {"type": "list_str"},
            "is_public": {"type": "bool"},
        },
        "dedup_fields": ("repository", "file_path", "secret_kind"),
        "title_field": "repository",
        "storage": {"kind": "generic", "adapter": "generic"},
        "enabled": True,
        "builtin": False,
    }
    base.update(overrides)
    return ModuleSpec(**base)


# ---------------------------------------------------------------------------
# Built-in modules and the migration that seeds them
# ---------------------------------------------------------------------------


class TestBuiltinModules:
    def test_the_migration_seed_matches_the_applications_definition(self):
        """A migration is replayed verbatim; drift here would split deployments.

        The migration must not import application code (it describes its own
        revision), so the two copies are compared instead of shared. Every module
        this release ships has to be in the baseline, and every key is compared,
        ``storage`` included: the baseline is the only revision there is, so a
        module it omits is a module no fresh installation has, and a module it
        adds is a row whose finding kind, adapter and table nothing else declares.

        ``storage.adapter`` is the reason this test earns its place. It is not
        decoration — ``ingestion_service._NATIVE_INGESTORS`` dispatches on it, so a
        seeded adapter the application does not recognise sends every finding of
        that module down the generic path, into ``drp_findings`` instead of its own
        table, without raising anything. It shipped once as ``breaches`` against an
        application that knows ``breach``.
        """
        migration = _load_migration("0001_initial_schema")
        seeded = {row["id"]: row for row in migration._MODULE_SEED}
        declared = {row["id"]: row for row in BUILTIN_MODULE_DEFINITIONS}

        assert set(seeded) == set(declared)
        for module_id, row in declared.items():
            # Equal in both directions: a key the application declares and the
            # baseline omits, and one it seeds that the application cannot read,
            # are both drift.
            assert set(seeded[module_id]) == set(row), f"{module_id} keys drifted"
            for key, value in row.items():
                assert seeded[module_id][key] == value, f"{module_id}.{key} drifted"
            # Every built-in module writes into its own table through its own
            # adapter; the module identifier is not a table name.
            storage = seeded[module_id]["storage"]
            assert storage["kind"] in ("table", "generic")
            assert storage["adapter"] == row["storage"]["adapter"]
        # Named for what it stores, not for the first source that filled it.
        assert seeded["breaches"]["storage"]["table"] == "drp_breaches"
        assert seeded["dns"]["storage"]["table"] == "dns_security_observations"

    @pytest.mark.asyncio
    async def test_builtin_modules_are_available_to_the_core(self, db_session):
        specs = await load_modules(db_session)
        assert {"phishing", "breaches", "dns", "exposure"} <= set(specs)
        assert specs["phishing"].finding_kind == "phishing"
        assert specs["breaches"].finding_kind == "breach"
        assert specs["dns"].finding_kind == "dns_observation"
        # The built-in modules keep their own write adapters.
        assert specs["phishing"].adapter == "phishing"
        assert specs["breaches"].adapter == "breach"
        assert specs["dns"].adapter == "dns_observation"
        assert specs["phishing"].storage_kind == "table"
        assert all(spec.builtin for spec in specs.values())

    @pytest.mark.asyncio
    async def test_seeding_is_idempotent_and_never_overwrites_an_admin_decision(
        self, db_session
    ):
        assert await ensure_builtin_modules(db_session) == 0  # nothing missing
        await set_module_enabled(db_session, "breaches", enabled=False)
        await ensure_builtin_modules(db_session)
        assert (await load_modules(db_session))["breaches"].enabled is False


# ---------------------------------------------------------------------------
# Module definitions
# ---------------------------------------------------------------------------


class TestModuleDefinitionValidation:
    @pytest.mark.asyncio
    async def test_declaring_a_module_stores_its_declaration(self, db_session):
        spec = await create_module(
            db_session,
            module_id="Code_Leak",
            label="  Code leaks  ",
            fields={"repository": {"type": "str", "required": True}},
            dedup_fields=["repository"],
            asset_types=["domain", "domain"],
        )
        assert spec.id == "code_leak"  # normalized
        assert spec.label == "Code leaks"
        assert spec.finding_kind == "code_leak"
        assert spec.asset_types == ("domain",)
        assert spec.title_field == "repository"  # defaults to the first dedup field
        # Declared modules always use generic storage.
        assert spec.storage_kind == "generic" and spec.adapter == "generic"
        assert spec.builtin is False and spec.enabled is True

    @pytest.mark.asyncio
    async def test_a_module_must_declare_fields_and_a_dedup_key(self, db_session):
        with pytest.raises(BadRequestException, match="must declare the fields"):
            await create_module(db_session, module_id="empty", label="Empty", fields={})
        with pytest.raises(BadRequestException, match="at least one dedup field"):
            await create_module(
                db_session,
                module_id="nodedup",
                label="No dedup",
                fields={"repository": {"type": "str"}},
                dedup_fields=[],
            )

    @pytest.mark.asyncio
    async def test_declared_fields_dedup_and_title_must_be_coherent(self, db_session):
        with pytest.raises(BadRequestException, match="not a declared field"):
            await create_module(
                db_session,
                module_id="mismatch",
                label="Mismatch",
                fields={"repository": {"type": "str"}},
                dedup_fields=["file_path"],
            )
        with pytest.raises(BadRequestException, match="title_field"):
            await create_module(
                db_session,
                module_id="badtitl",
                label="Bad title",
                fields={"repository": {"type": "str"}},
                dedup_fields=["repository"],
                title_field="nope",
            )
        with pytest.raises(BadRequestException, match="invalid"):
            await create_module(
                db_session,
                module_id="badtype",
                label="Bad type",
                fields={"repository": {"type": "uuid"}},
                dedup_fields=["repository"],
            )

    @pytest.mark.asyncio
    async def test_duplicate_ids_and_finding_kinds_are_refused(self, db_session):
        await create_module(
            db_session,
            module_id="code_leak",
            label="Code leaks",
            fields={"repository": {"type": "str"}},
            dedup_fields=["repository"],
        )
        with pytest.raises(BadRequestException, match="already exists"):
            await create_module(
                db_session,
                module_id="code_leak",
                label="Again",
                fields={"repository": {"type": "str"}},
                dedup_fields=["repository"],
            )
        with pytest.raises(BadRequestException, match="already exists"):
            # The built-in modules own their ids too.
            await create_module(
                db_session,
                module_id="phishing",
                label="Hijack",
                fields={"domain": {"type": "str"}},
                dedup_fields=["domain"],
            )

    @pytest.mark.asyncio
    async def test_a_declared_module_is_visible_to_the_registry_immediately(
        self, db_session
    ):
        await create_module(
            db_session,
            module_id="code_leak",
            label="Code leaks",
            fields={"repository": {"type": "str"}},
            dedup_fields=["repository"],
        )
        specs = await load_modules(db_session)
        assert "code_leak" in specs
        # A declared field carries its full descriptor, defaults included.
        assert specs["code_leak"].fields == {
            "repository": {"type": "str", "required": False}
        }

    @pytest.mark.asyncio
    async def test_disabling_a_module_is_recorded(self, db_session):
        await create_module(
            db_session,
            module_id="code_leak",
            label="Code leaks",
            fields={"repository": {"type": "str"}},
            dedup_fields=["repository"],
        )
        spec = await set_module_enabled(db_session, "code_leak", enabled=False)
        assert spec.enabled is False
        assert (await load_modules(db_session))["code_leak"].enabled is False

    @pytest.mark.asyncio
    async def test_disabling_a_module_cancels_the_work_it_had_queued(self, db_session):
        """A switched-off module must not still have provider work waiting.

        Disabling is a statement that this installation stops collecting the
        module. A pending connector job left behind is that statement being false:
        the next worker to poll picks it up, calls a metered provider, and stores
        findings for a module an administrator switched off. Already-finished work
        is history and stays as it is.
        """
        await create_module(
            db_session,
            module_id="code_leak",
            label="Code leaks",
            fields={"repository": {"type": "str"}},
            dedup_fields=["repository"],
        )
        connector = Connector(
            name="code-leak-default",
            connector_type="code_leak",
            default_job_type="code_leak.scan",
            status="enabled",
            api_version="0.2.1",
        )
        db_session.add(connector)
        await db_session.flush()
        queued = Job(
            job_type="code_leak.scan",
            status=JobStatus.pending,
            params={"scan_admission_token": "token-1"},
        )
        finished = Job(job_type="code_leak.scan", status=JobStatus.success)
        db_session.add_all([queued, finished])
        await db_session.flush()

        await set_module_enabled(db_session, "code_leak", enabled=False)

        await db_session.refresh(queued)
        await db_session.refresh(finished)
        assert queued.status == JobStatus.cancelled
        assert queued.finished_at is not None
        assert queued.error_message == "Module disabled by administrator"
        assert finished.status == JobStatus.success

    @pytest.mark.asyncio
    async def test_a_label_outside_the_bounds_is_refused_on_create_and_update(self, db_session):
        for label in ("   ", "a" * 121):
            with pytest.raises(BadRequestException, match="module label must be 1-120 characters"):
                await create_module(
                    db_session,
                    module_id="labelled",
                    label=label,
                    fields={"repository": {"type": "str"}},
                    dedup_fields=["repository"],
                )

        await create_module(
            db_session,
            module_id="labelled",
            label="Labelled",
            fields={"repository": {"type": "str"}},
            dedup_fields=["repository"],
        )
        with pytest.raises(BadRequestException, match="module label must be 1-120 characters"):
            await update_module_metadata(db_session, "labelled", label="  ")

    @pytest.mark.asyncio
    async def test_metadata_updates_are_bounded_and_committed(self, db_session):
        """The description is prose for a page, so it is clipped rather than refused.

        A label is a name and is refused outside its bound; a description that is
        too long is truncated, and a blank one is stored as NULL so the page does
        not render an empty paragraph. Both paths commit, which is what the
        registry reads back.
        """
        await create_module(
            db_session,
            module_id="code_leak",
            label="Code leaks",
            description="short",
            fields={"repository": {"type": "str"}},
            dedup_fields=["repository"],
        )

        spec = await update_module_metadata(
            db_session, "code_leak", label="  Code exposure  ", description="x" * 2500
        )
        assert spec.label == "Code exposure"
        assert spec.description is not None and len(spec.description) == 2000

        spec = await update_module_metadata(db_session, "code_leak", description="   ")
        row = await db_session.get(Module, "code_leak")
        await db_session.refresh(row)
        assert row.description is None

    @pytest.mark.asyncio
    async def test_an_unknown_module_is_a_404_on_toggle_and_on_metadata(self, db_session):
        with pytest.raises(NotFoundException, match="Module not found"):
            await set_module_enabled(db_session, "never_declared", enabled=False)
        with pytest.raises(NotFoundException, match="Module not found"):
            await update_module_metadata(db_session, "never_declared", label="Nope")

    @pytest.mark.asyncio
    async def test_a_finding_kind_owned_by_another_row_is_refused(self, db_session):
        """The kind is the wire contract; two modules answering it split findings.

        A row whose id does not match its kind can exist (an adopted database, a
        release that renamed a module), so the check is on the stored kind rather
        than on the id. Without it, submissions for the older module would land in
        whichever declaration was written last.
        """
        db_session.add(
            Module(
                id="legacy_kind",
                label="Legacy",
                finding_kind="code_leak",
                asset_types=[],
                fields={"repository": {"type": "str"}},
                dedup_fields=["repository"],
                storage={"kind": "generic", "adapter": "generic"},
                enabled=True,
                builtin=False,
            )
        )
        await db_session.flush()

        with pytest.raises(BadRequestException, match="is already used by module 'legacy_kind'"):
            await create_module(
                db_session,
                module_id="code_leak",
                label="Code leaks",
                fields={"repository": {"type": "str"}},
                dedup_fields=["repository"],
            )

    def test_platform_fields_cannot_be_redeclared(self):
        with pytest.raises(BadRequestException, match="provided by the platform"):
            normalize_declared_fields({"attributes": {"type": "str"}})
        with pytest.raises(BadRequestException, match="provided by the platform"):
            normalize_declared_fields({"matched_asset": {"type": "str"}})

    def test_field_and_dedup_grammars_are_bounded(self):
        with pytest.raises(BadRequestException, match="at most 3"):
            normalize_dedup_fields(["a", "b", "c", "d"])
        with pytest.raises(BadRequestException, match="lowercase identifier"):
            normalize_declared_fields({"Bad Name": {"type": "str"}})


# ---------------------------------------------------------------------------
# Validation of a declared module's payload
# ---------------------------------------------------------------------------


class TestDeclaredPayloadValidation:
    def _model(self):
        return declared_finding_model(_declared_spec())

    def test_a_declared_payload_is_accepted_and_typed(self):
        finding = self._model().model_validate(
            {
                "repository": "github.com/acme/app",
                "secret_kind": "aws_key",
                "lines": 12,
                "first_seen": "2026-01-02",
                "tags": ["prod", "backend"],
                "is_public": True,
            }
        ).model_dump(mode="json")
        assert finding["repository"] == "github.com/acme/app"
        assert finding["lines"] == 12
        assert finding["first_seen"] == "2026-01-02"
        assert finding["tags"] == ["prod", "backend"]
        assert finding["is_public"] is True

    def test_required_fields_and_unknown_keys_are_refused(self):
        with pytest.raises(Exception):
            self._model().model_validate({"repository": "r"})  # secret_kind missing
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r", "secret_kind": "aws_key", "unexpected": 1}
            )

    def test_declared_types_are_enforced_not_coerced(self):
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r", "secret_kind": "aws_key", "lines": "twelve"}
            )
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r", "secret_kind": "aws_key", "is_public": "yes"}
            )
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r", "secret_kind": "aws_key", "first_seen": "not-a-date"}
            )

    def test_control_characters_and_oversized_values_are_refused(self):
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r\u0000x", "secret_kind": "aws_key"}
            )
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r" * 600, "secret_kind": "aws_key"}
            )
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r", "secret_kind": "aws_key", "tags": ["t"] * 200}
            )

    def test_source_attributes_stay_scalar_and_bounded(self):
        finding = self._model().model_validate(
            {
                "repository": "r",
                "secret_kind": "aws_key",
                "attributes": {"feed": "underground", "records": 12},
            }
        ).model_dump(mode="json")
        assert finding["attributes"] == {"feed": "underground", "records": 12}
        # A nested object can never reach the JSON column.
        with pytest.raises(Exception):
            self._model().model_validate(
                {
                    "repository": "r",
                    "secret_kind": "aws_key",
                    "attributes": {"nested": {"deep": 1}},
                }
            )
        with pytest.raises(Exception):
            self._model().model_validate(
                {"repository": "r", "secret_kind": "aws_key", "attributes": {"Bad-Key": 1}}
            )

    def test_the_platform_supplies_the_matched_asset(self):
        finding = self._model().model_validate(
            {"repository": "r", "secret_kind": "aws_key", "matched_asset": "acme.com"}
        ).model_dump(mode="json")
        assert finding["matched_asset"] == "acme.com"

    def test_a_changed_declaration_rebuilds_the_validator(self):
        """The cache key includes the fields, so edits take effect immediately."""
        first = declared_finding_model(_declared_spec())
        second = declared_finding_model(
            _declared_spec(fields={"repository": {"type": "str", "required": True}})
        )
        assert first is not second
        assert set(second.model_fields) == {"repository", "matched_asset", "attributes"}


# ---------------------------------------------------------------------------
# Declared dedup key and headline
# ---------------------------------------------------------------------------


class TestDeclaredDedupKeyAndTitle:
    def test_dedup_key_joins_the_declared_fields_in_order(self):
        key = declared_dedup_key(
            _declared_spec(),
            {"repository": " github.com/acme/app ", "file_path": "a/b.py", "secret_kind": "aws_key"},
        )
        assert key == "github.com/acme/app|a/b.py|aws_key"

    def test_dedup_key_is_whitespace_and_length_bounded(self):
        key = declared_dedup_key(
            _declared_spec(),
            {"repository": "r" * 700, "file_path": "  ", "secret_kind": "aws_key"},
        )
        assert len(key) <= 512
        assert declared_dedup_key(_declared_spec(), {}) == "||"

    def test_title_prefers_the_declared_field_then_falls_back(self):
        spec = _declared_spec()
        assert declared_title(spec, {"repository": "repo"}) == "repo"
        # No value for the title field: the dedup fields, then the module label.
        assert declared_title(spec, {"secret_kind": "aws_key"}) == "aws_key"
        assert declared_title(spec, {}) == "Code leaks"

    def test_a_module_without_a_title_field_still_gets_a_headline(self):
        # Falls back to the dedup fields, then any declared field, then the
        # module's own label — a finding never renders as an empty row.
        spec = _declared_spec(title_field=None, dedup_fields=("repository",))
        assert declared_title(spec, {"repository": "repo"}) == "repo"
        assert declared_title(spec, {"file_path": "x/y.py"}) == "x/y.py"
        assert declared_title(spec, {}) == "Code leaks"

    def test_the_public_view_exposes_declaration_not_implementation(self):
        public = _declared_spec().to_public_dict()
        assert public["storage"] == "generic"
        assert "table" not in json.dumps(public)
        assert public["fields"]["lines"]["type"] == "int"
