"""Exercise the same offline handoff as an operator with only synthetic data."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import migrate_v010 as m

SOURCE = "ghcr.io/opendrp/opendrp/backend@sha256:230cba9003dbf9968f1f428c0134945242dbfb38e480efe4c697e4b6e9ecd9f8"


def start(cid, password, image, version):
    env = m.backend_env(password, "work", m.Fernet.generate_key())
    m.docker(
        "run",
        "--rm",
        "--network",
        "container:" + cid,
        "--pull",
        "never",
        *(arg for key in env for arg in ("-e", key)),
        image,
        "python",
        "-c",
        "import app,sys;from scripts.migrate import main;"
        "sys.exit(main() if app.__version__ == sys.argv[1] else 1)",
        version,
        env=env,
    )


def exercise(candidate, root):
    previous = m.image_id(SOURCE)
    current = m.image_id(candidate)
    source = root / "source"
    target = root / "target"
    keys = [m.Fernet.generate_key()]
    fresh = m.Fernet.generate_key()
    with m.empty_scratch() as (cid, password):
        start(cid, password, previous, "0.10.0")
        m.require(
            m.sql(cid, "select version_num from alembic_version") == m.OLD,
            "Source revision",
        )
        m.sql(
            cid,
            """
        INSERT INTO reports (id,report_name,file_path,status,is_truncated,created_at,updated_at)
        VALUES (gen_random_uuid(),'Example','report.pdf','completed',false,now(),now());
        INSERT INTO drp_connectors (id,name,connector_type,status,default_job_type,aliases,
                                   token_hash,created_at,updated_at)
        VALUES (gen_random_uuid(),'fixture','phishing','enabled','phishing.fixture','[]',
                repeat('0',64),now(),now());
        """,
        )
        full = m.snapshot(cid, full=True)
        kept = m.snapshot(cid)
        dump = m.docker(
            "exec", cid, "pg_dump", "-U", "postgres", "-Fc", "-O", "-x", "work"
        )
    # Reproduce the published backup format, independently of the target writer.
    import io
    import tarfile

    source.mkdir()
    stamp = "20261217T000000Z-v1"
    manifest = source / f"opendrp-{stamp}.manifest"
    pdf = b"%PDF-1.4\n% synthetic fixture\n%%EOF\n"
    store = source / f"reports-{stamp}.tgz"
    with tarfile.open(store, "w:gz") as tf:
        item = tarfile.TarInfo("reports/report.pdf")
        item.size = len(pdf)
        tf.addfile(item, io.BytesIO(pdf))
    manifest.with_suffix(".dump").write_bytes(dump)
    manifest.write_text(
        f"id={stamp}\nversion=0.10.0\nrevision={m.OLD}\n"
        f"database={m.record(dump)}\nreports={m.record(store.read_bytes())}\n",
        encoding="ascii",
    )
    preview = m.migrate(manifest, None, current, keys, fresh)
    result = m.migrate(manifest, target, current, keys, fresh)
    m.require(result == {**preview, "mode": "migrated"}, "Preview mismatch")
    migrated, files, _ = m.read_bundle(next(target.glob("*.manifest")), m.TARGET_VERSION, m.NEW)
    with m.scratch(migrated) as (cid, password):
        start(cid, password, current, m.TARGET_VERSION)
        m.require(m.sql(cid, "select version_num from alembic_version") == m.NEW, "Unexpected revision")
        m.verify_closed(cid)
        m.require(
            m.snapshot(cid) == kept and files == {"report.pdf": pdf}, "Import mismatch"
        )
    original, original_files, _ = m.read_bundle(manifest)
    with m.scratch(original) as (cid, password):
        start(cid, password, previous, "0.10.0")
        m.require(m.sql(cid, "select version_num from alembic_version") == m.OLD, "Unexpected revision")
        m.require(
            m.snapshot(cid, full=True) == full and original_files == files,
            "Rollback mismatch",
        )
    print(
        f"Verified v0.10.0 import, v{m.TARGET_VERSION} startup, PDF bytes and independent rollback"
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--source"]:
        print(SOURCE)
    else:
        with tempfile.TemporaryDirectory() as folder:
            exercise(sys.argv[1], Path(folder))
