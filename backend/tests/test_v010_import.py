"""Offline import guardrails, independent of Docker or operator data."""

import importlib.util
import io
import re
import tarfile
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

spec = importlib.util.spec_from_file_location(
    "offline_import", Path(__file__).resolve().parents[2] / "scripts/migrate_v010.py"
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


@pytest.mark.parametrize("version", ["0.11.0", "0.11.1", "0.11.23", "0.12.0", "0.12.1", "0.12.2"])
def test_supported_checkout_and_output_version(tmp_path, monkeypatch, version):
    monkeypatch.setattr(m, "__file__", str(tmp_path / "scripts/migrate_v010.py"))
    source = tmp_path / "backend/app/__init__.py"
    source.parent.mkdir(parents=True)
    source.write_text(f'__version__ = "{version}"\n')
    assert m.target_version() == version
    monkeypatch.setattr(m, "TARGET_VERSION", version)
    out = tmp_path / "converted"
    m.publish(out, b"PGDMPfixture", {}, {})
    path = next(out.glob("*.manifest"))
    assert m.read_bundle(path, version, "0015_customer_experience")[0] == b"PGDMPfixture"
    with pytest.raises(m.Refused):
        m.read_bundle(path)


@pytest.mark.parametrize("version", ["0.10.0", "0.12.3", "0.13.0", "0.11.01", "0.12", "v0.12.0", "0.12.0-rc1"])
def test_unreviewed_target_is_refused(tmp_path, monkeypatch, version):
    monkeypatch.setattr(m, "__file__", str(tmp_path / "scripts/migrate_v010.py"))
    source = tmp_path / "backend/app/__init__.py"
    source.parent.mkdir(parents=True)
    source.write_text(f'__version__ = "{version}"\n')
    with pytest.raises(m.Refused):
        m.target_version()


@pytest.mark.parametrize("declaration", [
    'version = "0.12.0"', '__version__ = 12', '__version__ =', '__version__ = compute()',
    '__version__ = "0.12.0"\n__version__ = "0.12.1"',
])
def test_invalid_checkout_declaration_is_refused(tmp_path, monkeypatch, declaration):
    monkeypatch.setattr(m, "__file__", str(tmp_path / "scripts/migrate_v010.py"))
    source = tmp_path / "backend/app/__init__.py"
    source.parent.mkdir(parents=True)
    source.write_text(declaration)
    with pytest.raises(m.Refused):
        m.target_version()


@pytest.fixture
def bundle(tmp_path):
    target = tmp_path / "output"
    m.publish(target, b"PGDMPexample", {"one.pdf": b"%PDF-content"}, {"counts": {}})
    path = next(target.glob("*.manifest"))
    path.write_text(path.read_text().replace(m.TARGET_VERSION, "0.10.0").replace(m.NEW, m.OLD))
    return path


def test_no_overwrite_even_if_output_is_empty(bundle, tmp_path):
    out = tmp_path / "other"
    out.mkdir()
    with pytest.raises(m.Refused, match="must not exist"):
        m.migrate(bundle, out, "unused", [], b"")
    assert not any(out.iterdir())


@pytest.mark.parametrize("file", ["*.dump", "*.tgz"])
def test_corruption_before_restore(bundle, file):
    part = next(bundle.parent.glob(file))
    part.write_bytes(part.read_bytes()[:-1])
    with pytest.raises(m.Refused, match="checksum"):
        m.read_bundle(bundle)


@pytest.mark.parametrize(
    "old,new",
    [("0.10.0", "0.9.0"), ("0.10.0", "0.12.0"), (m.OLD, m.NEW),
     ("version=", "duplicate=1\nversion="), ("version=", "broken")],
)
def test_exact_release_and_format(bundle, old, new):
    bundle.write_text(bundle.read_text().replace(old, new))
    with pytest.raises(m.Refused):
        m.read_bundle(bundle)


def replace_store(path, names):
    store = next(path.parent.glob("*.tgz"))
    with tarfile.open(store, "w:gz") as tf:
        for name in names:
            item = tarfile.TarInfo(name)
            item.size = 7
            tf.addfile(item, io.BytesIO(b"%PDF-ok"))
    path.write_text(
        path.read_text().split("reports=")[0]
        + "reports="
        + m.record(store.read_bytes())
        + "\n"
    )


@pytest.mark.parametrize(
    "entry",
    [
        "../extra.pdf",
        "reports/../extra.pdf",
        "reports/fake.txt",
        "reports/test.pdf/else.pdf",
        "reports/one.pdf",
    ],
)
def test_unexpected_member_or_duplicate_rejected(bundle, entry):
    replace_store(bundle, ["reports/one.pdf", entry])
    with pytest.raises(m.Refused):
        m.read_bundle(bundle)


def test_drop_only_known_scheduler_file(bundle):
    replace_store(bundle, ["reports/one.pdf", "reports/celerybeat-schedule.db"])
    dump, files, excluded = m.read_bundle(bundle)
    assert dump == b"PGDMPexample"
    assert files == {"one.pdf": b"%PDF-ok"}
    assert excluded == ["celerybeat-schedule.db"]


def test_rehearsal_manifest_must_be_explicitly_selected(tmp_path):
    target = tmp_path / "candidate"
    m.publish(target, b"PGDMPexample", {}, {})
    path = next(target.glob("*.manifest"))
    with pytest.raises(m.Refused):
        m.read_bundle(path)
    from app import __version__

    assert m.read_bundle(path, __version__, m.NEW) == (b"PGDMPexample", {}, [])
    with pytest.raises(m.Refused, match="Unsupported source version"):
        m.read_bundle(path, "0.11.0", m.NEW)


def test_upgrade_checks_the_same_patch_as_the_manifest(monkeypatch):
    from app import __version__

    calls = []
    monkeypatch.setattr(m, "docker", lambda *args, **kwargs: calls.append(args))
    m.upgrade("scratch", "unused", "candidate", "work", m.NEW)
    assert calls[0][-2:] == (m.NEW, __version__)


def test_original_key_not_accepted_for_target():
    key = Fernet.generate_key()
    with pytest.raises(m.Refused, match="separate"):
        m.check_keys("unused", [key], key)


def test_completed_pdf_set_exact(monkeypatch):
    monkeypatch.setattr(m, "sql", lambda *_: '["one.pdf","two.pdf"]')
    m.validate_pdfs("unused", {"two.pdf": b"", "one.pdf": b""})
    for files in ({"one.pdf": b""}, {"one.pdf": b"", "other.pdf": b""}):
        with pytest.raises(m.Refused):
            m.validate_pdfs("unused", files)

def test_offline_import_classifies_all_access_management_tables():
    from app.models.access import AccessReview

    tables = {name for name in AccessReview.metadata.tables if name.startswith("eam_")}
    assert {"eam_reviews", "eam_review_decisions", "eam_identity_providers", "eam_identity_links",
            "eam_identity_mappings", "eam_identity_memberships", "eam_identity_sessions",
            "eam_session_policies", "eam_family_assurance", "eam_provider_assurance_profiles", "eam_session_proof_receipts"} <= tables
    assert m.EAM_TABLES == tables
    assert m.EO_TABLES == {
        name for name in AccessReview.metadata.tables if name.startswith("ops_")
    }
    assert "ops_read_clock" in m.EO_TABLES
    assert len(m.EO_TABLES) == 16


def test_snapshot_of_legacy_data_excludes_only_new_access_state(monkeypatch):
    # Model the table inventory before and after a legacy import. A full
    # snapshot still includes the new tables and changes to their contents.
    counts = {"reports": 1, "users": 1}

    def sql(_cid, statement):
        if "from pg_tables" in statement:
            return "\n".join(sorted(counts))
        tables = re.findall(r"SELECT '([a-z_]+)',count", statement)
        return "\n".join(f"{table}|{counts[table]}|digest-{counts[table]}" for table in tables)

    monkeypatch.setattr(m, "sql", sql)
    before = m.snapshot("scratch")
    counts.update({"eam_reviews": 0, "eam_review_decisions": 0})
    assert m.snapshot("scratch") == before
    full = m.snapshot("scratch", full=True)
    assert set(full) == set(counts)
    counts.update({"eam_reviews": 1, "eam_review_decisions": 1})
    assert m.snapshot("scratch") == before
    assert m.snapshot("scratch", full=True) != full
    counts["reports"] = 2
    assert m.snapshot("scratch") != before


@pytest.mark.parametrize("nonempty", ["eam_reviews", "eam_review_decisions", "eam_identity_providers",
                                       "eam_identity_links", "eam_identity_mappings",
                                       "eam_identity_memberships", "eam_identity_sessions",
                                       "eam_session_policies", "eam_family_assurance", "eam_provider_assurance_profiles", "eam_session_proof_receipts"])
def test_verify_closed_refuses_review_history_in_legacy_import(monkeypatch, nonempty):
    def sql(_cid, statement):
        if statement == f"select count(*) from {nonempty}":
            return "1"
        if " where id=1" in statement or statement in (
            "select count(*) from report_branding_versions",
            "select count(*) from report_branding_versions where version=1 "
            "and display_name='OpenDRP' and accent_color='#16A34A' and logo_png is null",
        ):
            return "1"
        return "\n".join("0" for _ in statement.split(";"))

    monkeypatch.setattr(m, "sql", sql)
    with pytest.raises(m.Refused, match="Unexpected access management data"):
        m.verify_closed("scratch")
