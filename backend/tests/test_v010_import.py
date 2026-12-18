"""Offline import guardrails, independent of Docker or operator data."""

import importlib.util
import io
import tarfile
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

spec = importlib.util.spec_from_file_location(
    "offline_import", Path(__file__).resolve().parents[2] / "scripts/migrate_v010.py"
)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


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
    [("0.10.0", "0.9.0"), (m.OLD, m.NEW), ("version=", "duplicate=1\nversion=")],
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
