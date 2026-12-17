"""The backup has two halves, and the gate only ever proved one of them.

`scripts/backup.sh` writes a dump and, beside it, an archive of the report store.
`scripts/verify_restore.sh` — the step `make backup-verify` runs and CI runs on
every push — restored the dump into a scratch database and read three values back,
and never opened the archive. The store half of a backup therefore had no proof at
all: an empty, truncated or wrongly-rooted `reports-*.tgz` passed every gate the
repository has, and the runbook's own warning ("a restore that stops at the
database ... reads like a permissions problem rather than an unfinished restore")
described the outcome, not a check.

These tests drive the two shipped scripts the way the container does — a POSIX
shell with `pg_dump`, `pg_restore` and `psql` replaced by stubs that record what
they were asked to do — so they assert the scripts' decisions rather than a copy of
them. `tar` is the host's real one: the archive layout is the fact under test.

What each guard pins:

* the store is archived when it is there, with the members the runbook tells an
  operator to extract (`reports/…`, the basename of `REPORTS_DIR`), and the pass
  fails when the archive it just wrote cannot be read back;
* a store that is not there is *named* in the output instead of passing as a clean
  backup, because the run's success line is what an operator reads before trusting
  it;
* the verification opens the archive beside the dump, fails on one that cannot be
  listed, reports the file it read back, and — under `REQUIRE_REPORT_ARCHIVE=1`,
  which is what CI sets — fails when a backup that should carry the store does not;
* the database half still decides the result on its own, so a green run cannot be
  bought by a good archive.

The shell is the reason this file skips at all: there is no way to run a `sh` script
without one, and the run is skipped (and inventoried) rather than failing on a
Windows host that has no Git for Windows on `PATH`.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_BACKUP = _ROOT / "scripts" / "backup.sh"
_VERIFY = _ROOT / "scripts" / "verify_restore.sh"

_SHELL = shutil.which("sh")

pytestmark = pytest.mark.skipif(
    _SHELL is None,
    reason="running the backup scripts needs a POSIX shell",
)

_STAMP = "20260101T000000Z"
_DUMP_NAME = f"opendrp-{_STAMP}.dump"
_ARCHIVE_NAME = f"reports-{_STAMP}.tgz"

#: Writes the file it was told to write and succeeds: the dump's own content is not
#: what these tests are about, only that the script treats it as a dump.
_PG_DUMP = """\
for arg in "$@"; do
    case "$arg" in
        --file=*) printf 'PGDMP fixture' > "${arg#--file=}" ;;
    esac
done
exit 0
"""

_PG_RESTORE = """\
if [ -n "${PG_RESTORE_FAILS:-}" ]; then
    echo "pg_restore: error: fixture" >&2
    exit 1
fi
exit 0
"""

#: `psql` answers the read-back query and nothing else. The three values are the
#: shape the script parses: tables, modules, revision rows.
_PSQL = """\
if [ -n "${PSQL_SILENT:-}" ]; then
    exit 0
fi
for arg in "$@"; do
    case "$arg" in
        *file_path*)
            if [ -n "${REPORT_FINISHES:-}" ] && [ -f published ]; then
                echo generated.pdf
            else
                echo "${FIXTURE_PDF:-}"
            fi
            touch published ;;
        *pg_stat_activity*) echo 0 ;;
        *version_num*) echo 0001_initial_schema ;;
        *information_schema*) printf '12|2|1\\n' ;;
    esac
done
exit 0
"""

#: A `tar` that writes something for `-czf` and refuses to list it, which is the
#: only way to reach the "an archive I cannot read back is not a backup" branch.
_BAD_TAR = """\
case "$1" in
    -czf)
        printf 'not a tar archive' > "$2"
        exit 0
        ;;
    *)
        echo "tar: not a tar archive" >&2
        exit 1
        ;;
esac
"""


def _stub(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def _tools(directory: Path, *, tar: str | None = None) -> Path:
    """Stub executables for one run, first on `PATH`."""
    directory.mkdir(parents=True, exist_ok=True)
    _stub(directory, "pg_dump", _PG_DUMP)
    _stub(directory, "pg_restore", _PG_RESTORE)
    _stub(directory, "psql", _PSQL)
    if tar is not None:
        _stub(directory, "tar", tar)
    return directory


def _store(directory: Path, *names: str) -> Path:
    """A report store with one generated PDF per name."""
    directory.mkdir(parents=True, exist_ok=True)
    for name in names:
        (directory / name).write_bytes(b"%PDF-1.4 fixture report\n")
    return directory


def _archive(path: Path, store_name: str, files: dict[str, bytes]) -> Path:
    """An archive laid out the way `backup.sh` writes one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(f"{store_name}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def _run(
    script: Path,
    tools: Path,
    *,
    cwd: Path,
    variables: dict[str, str] | None,
    args: list[str] | None = None,
):
    """Run one script from the directory it was given relative paths for.

    The paths are relative on purpose. `tar -f` reads a `C:/…` argument as a
    *remote* archive (`Cannot connect to C:`), so a run driven with Windows-style
    absolute paths never reaches the archive branch at all — the test would pass
    for the wrong reason on the one host it cannot be reasoned about. A working
    directory and relative names sidestep the question: the shipped container is
    POSIX, and these runs exercise the script's decisions rather than its paths.
    """
    environment = dict(os.environ)
    environment["PATH"] = os.pathsep.join([tools.as_posix(), environment.get("PATH", "")])
    for name, value in (variables or {}).items():
        if value is None:
            environment.pop(name, None)
        else:
            environment[name] = value
    return subprocess.run(
        [_SHELL, script.as_posix(), *(args or [])],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=environment,
        cwd=cwd.as_posix(),
        timeout=120,
    )


def _newest(directory: Path, pattern: str) -> Path | None:
    """The file the pass wrote, named with the stamp it chose for itself."""
    matches = sorted(directory.glob(pattern))
    return matches[-1] if matches else None


def _backup(tmp_path: Path, *, store: str, tar: str | None = None, reports: str = "1"):
    backups = tmp_path / "backups"
    backups.mkdir(exist_ok=True)
    tools = _tools(tmp_path / "tools", tar=tar)
    result = _run(
        _BACKUP,
        tools,
        cwd=tmp_path,
        variables={
            "BACKUP_DIR": "backups",
            "BACKUP_ONCE": "1",
            "BACKUP_REPORTS": reports,
            "BACKUP_KEEP": "5",
            "REPORTS_DIR": store,
            "PGUSER": "opendrp",
            "PGPASSWORD": "fixture",
            "PGDATABASE": "opendrp",
            "PGHOST": "127.0.0.1",
        },
    )
    return result, backups


def _verify(
    tmp_path: Path,
    *,
    archive_name: str | None = _ARCHIVE_NAME,
    dump_name: str = _DUMP_NAME,
    **overrides,
):
    backups = tmp_path / "backups"
    backups.mkdir()
    (backups / dump_name).write_bytes(b"PGDMP fixture")
    if archive_name is not None:
        _archive(backups / archive_name, "reports", {"report.pdf": b"%PDF-1.4\n"})
    tools = _tools(tmp_path / "tools")
    variables = {
        "BACKUP_DIR": "backups",
        "REPORTS_DIR": "reports",
        "PGUSER": "opendrp",
        "PGPASSWORD": "fixture",
        "PGHOST": "127.0.0.1",
        "REQUIRE_REPORT_ARCHIVE": None,
    }
    variables.update(overrides)
    result = _run(
        _VERIFY,
        tools,
        cwd=tmp_path,
        variables=variables,
        args=[f"backups/{dump_name}"],
    )
    return result, backups


# ==============================================================================
# Taking the backup
# ==============================================================================
def test_the_report_store_is_archived_under_the_entry_the_runbook_names(tmp_path: Path) -> None:
    _store(tmp_path / "reports", "report.pdf")

    result, backups = _backup(tmp_path, store="reports")

    assert result.returncode == 0, result.stdout + result.stderr
    archive = _newest(backups, "reports-*.tgz")
    assert archive is not None, sorted(path.name for path in backups.iterdir())
    with tarfile.open(archive) as tar:
        names = tar.getnames()
    # `REPORTS_DIR` is `/reports` in both Compose file sets, so the archive's single
    # top-level entry is `reports`; the runbook's extraction instructions depend on
    # that name and used to state it wrongly.
    assert names[0] == "reports", names
    assert "reports/report.pdf" in names, names


def test_rotation_retains_previous_complete_set_and_skips_abandoned_dump(tmp_path: Path) -> None:
    _store(tmp_path / "reports", "report.pdf")
    backups = tmp_path / "backups"
    backups.mkdir()
    for day in range(1, 6):
        name = f"2020010{day}T000000Z-v1"
        for template in ("opendrp-{}.dump", "opendrp-{}.manifest", "reports-{}.tgz"):
            (backups / template.format(name)).write_bytes(b"previous")
    (backups / "opendrp-20220101T000000Z-v1.dump").write_bytes(b"incomplete")
    result, _ = _backup(tmp_path, store="reports")
    assert result.returncode == 0, result.stderr
    assert len(list(backups.glob("*.manifest"))) == 5
    assert (backups / "reports-20200102T000000Z-v1.tgz").exists()
    assert not (backups / "reports-20200101T000000Z-v1.tgz").exists()


def test_failed_pass_preserves_last_pointer(tmp_path: Path) -> None:
    _store(tmp_path / "reports", "report.pdf")
    backups = tmp_path / "backups"
    backups.mkdir()
    (backups / "latest.id").write_text("20200101T000000Z-v1")
    (backups / "latest.dump").write_bytes(b"previous")
    result, _ = _backup(tmp_path, store="reports", tar=_BAD_TAR)
    assert result.returncode != 0
    assert (backups / "latest.id").read_text() == "20200101T000000Z-v1"
    assert (backups / "latest.dump").read_bytes() == b"previous"


def test_a_store_that_is_not_mounted_is_named_in_the_run(tmp_path: Path) -> None:
    """The dump is still good, but the run must not read as a full backup."""
    result, backups = _backup(tmp_path, store="not-mounted")

    assert result.returncode != 0, result.stdout + result.stderr
    assert not (backups / "latest.dump").exists()
    assert _newest(backups, "reports-*.tgz") is None
    output = result.stdout + result.stderr
    assert "report store is NOT in this backup" in output, output
    assert "docs/backup-restore.md" in output, output


def test_a_report_archive_that_cannot_be_read_back_fails_the_pass(tmp_path: Path) -> None:
    """Symmetric with the dump's own `pg_restore --list` check."""
    _store(tmp_path / "reports", "report.pdf")

    result, _ = _backup(tmp_path, store="reports", tar=_BAD_TAR)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "report store" in (result.stdout + result.stderr)


def test_the_store_can_be_left_out_on_purpose(tmp_path: Path) -> None:
    """`BACKUP_REPORTS=0` is a database-only backup, not a warning."""
    _store(tmp_path / "reports", "report.pdf")

    result, backups = _backup(tmp_path, store="reports", reports="0")

    assert result.returncode == 0, result.stdout + result.stderr
    assert _newest(backups, "reports-*.tgz") is None
    assert "NOT in this backup" not in result.stdout + result.stderr


# ==============================================================================
# Proving the backup restores
# ==============================================================================
def test_the_verification_opens_the_archive_beside_the_dump(tmp_path: Path) -> None:
    result, _ = _verify(tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    output = result.stdout + result.stderr
    assert _ARCHIVE_NAME in output, output
    assert "report store" in output.lower(), output


def test_a_corrupt_report_archive_fails_the_verification(tmp_path: Path) -> None:
    _verify(tmp_path, archive_name=None)
    # A file with the right name and the wrong content: what a truncated copy off
    # the end of a full disk looks like.
    (tmp_path / "backups" / _ARCHIVE_NAME).write_bytes(b"PGDMP truncated archive")

    result = _run(
        _VERIFY,
        tmp_path / "tools",
        cwd=tmp_path,
        variables={
            "BACKUP_DIR": "backups",
            "REPORTS_DIR": "reports",
            "PGUSER": "opendrp",
            "PGPASSWORD": "fixture",
            "PGHOST": "127.0.0.1",
        },
        args=[f"backups/{_DUMP_NAME}"],
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert _ARCHIVE_NAME in (result.stdout + result.stderr)


def test_an_archive_rooted_elsewhere_than_the_store_is_refused(tmp_path: Path) -> None:
    """The runbook used to promise a `reports_store/` entry; extracting that leaves
    the PDFs beside the store instead of in it, so the verification has to notice."""
    result, backups = _verify(tmp_path, archive_name=None)
    _archive(backups / _ARCHIVE_NAME, "reports_store", {"report.pdf": b"%PDF-1.4\n"})

    result = _run(
        _VERIFY,
        tmp_path / "tools",
        cwd=tmp_path,
        variables={
            "BACKUP_DIR": "backups",
            "REPORTS_DIR": "reports",
            "PGUSER": "opendrp",
            "PGPASSWORD": "fixture",
            "PGHOST": "127.0.0.1",
        },
        args=[f"backups/{_DUMP_NAME}"],
    )

    assert result.returncode == 1, result.stdout + result.stderr
    output = result.stdout + result.stderr
    assert "reports_store" in output and "reports" in output, output


def test_a_database_only_backup_says_the_store_was_not_in_it(tmp_path: Path) -> None:
    result, _ = _verify(tmp_path, archive_name=None, REQUIRE_REPORT_ARCHIVE="0")

    assert result.returncode == 0, result.stdout + result.stderr
    output = result.stdout + result.stderr
    assert "database only" in output, output


def test_requiring_the_archive_fails_when_a_backup_has_none(tmp_path: Path) -> None:
    """What CI sets, so a job that gains no archive cannot pass quietly."""
    result, _ = _verify(tmp_path, archive_name=None, REQUIRE_REPORT_ARCHIVE="1")

    assert result.returncode == 1, result.stdout + result.stderr
    assert "REQUIRE_REPORT_ARCHIVE" in (result.stdout + result.stderr)


def test_verify_never_drops_an_existing_database(tmp_path: Path) -> None:
    result, _ = _verify(tmp_path, SCRATCH_DB="existing_fixture", PGDATABASE="existing_fixture")
    assert result.returncode != 0
    assert "scratch database name" in result.stdout


def test_latest_without_identity_cannot_pick_an_arbitrary_archive(tmp_path: Path) -> None:
    result, _ = _verify(tmp_path, dump_name="latest.dump")
    assert result.returncode != 0


def test_manifest_matches_and_bad_archive_fails_before_restore(tmp_path: Path) -> None:
    _store(tmp_path / "reports", "report.pdf")
    result, backups = _backup(tmp_path, store="reports")
    assert result.returncode == 0, result.stdout + result.stderr
    stamp = (backups / "latest.id").read_text().strip()
    assert (backups / f"opendrp-{stamp}.manifest").exists()
    variables = {"BACKUP_DIR": "backups", "REPORTS_DIR": "reports", "PGUSER": "opendrp",
                 "PGPASSWORD": "fixture", "PGHOST": "127.0.0.1"}
    tools = tmp_path / "tools"
    check = _run(_VERIFY, tools, cwd=tmp_path, variables=variables)
    assert check.returncode == 0, check.stdout + check.stderr
    (backups / f"reports-{stamp}.tgz").write_bytes(b"broken")
    check = _run(_VERIFY, tools, cwd=tmp_path, variables=variables)
    assert check.returncode != 0
    assert "scratch database" not in check.stdout


@pytest.mark.parametrize("damage", ["dump", "manifest", "pointer", "reports"])
def test_invalid_set_stops_restore_before_database_access(tmp_path: Path, damage: str) -> None:
    _store(tmp_path / "reports", "report.pdf")
    result, backups = _backup(tmp_path, store="reports")
    assert result.returncode == 0
    stamp = (backups / "latest.id").read_text().strip()
    if damage == "reports":
        (backups / f"reports-{stamp}.tgz").unlink()
    elif damage == "pointer":
        (backups / "latest.id").write_text(_STAMP)
    else:
        (backups / f"opendrp-{stamp}.{damage}").write_bytes(b"broken")
    variables = {
        "BACKUP_DIR": "backups", "REPORTS_DIR": "reports", "PGUSER": "opendrp",
        "PGPASSWORD": "fixture", "PGHOST": "127.0.0.1", "PGDATABASE": "fixture",
        "CONFIRM_RESTORE": "yes",
    }
    check = _run(_ROOT / "scripts" / "restore.sh", tmp_path / "tools", cwd=tmp_path, variables=variables)
    assert check.returncode != 0
    assert "validation failed before restore" in check.stderr


def test_the_database_checks_still_decide_the_result(tmp_path: Path) -> None:
    """A good archive cannot make an unrestorable dump pass."""
    result, _ = _verify(tmp_path, PSQL_SILENT="1")

    assert result.returncode == 1, result.stdout + result.stderr
    assert "schema is incomplete" in (result.stdout + result.stderr)


def test_verify_matches_all_completed_reports_to_the_restored_store(tmp_path: Path) -> None:
    result, _ = _verify(tmp_path, FIXTURE_PDF="missing.pdf")
    assert result.returncode != 0
    assert "completed report" in result.stdout


def test_backup_does_not_publish_with_missing_completed_pdf(tmp_path: Path, monkeypatch) -> None:
    _store(tmp_path / "reports", "other.pdf")
    monkeypatch.setenv("FIXTURE_PDF", "missing.pdf")
    result, backups = _backup(tmp_path, store="reports")
    assert result.returncode != 0
    assert not (backups / "latest.id").exists()


def test_verify_compares_actual_schema_revision_with_manifest(tmp_path: Path) -> None:
    _store(tmp_path / "reports", "report.pdf")
    result, backups = _backup(tmp_path, store="reports")
    assert result.returncode == 0
    manifest = next(backups.glob("*.manifest"))
    manifest.write_text(manifest.read_text().replace("0001_initial_schema", "wrong_revision"), newline="\n")
    result = _run(_VERIFY, tmp_path / "tools", cwd=tmp_path,
                  variables={"PGUSER": "opendrp", "PGPASSWORD": "fixture", "BACKUP_DIR": "backups"})
    assert result.returncode != 0
    assert "revision" in result.stdout


def test_report_finishing_during_backup_rejects_the_pass(tmp_path: Path, monkeypatch) -> None:
    _store(tmp_path / "reports", "generated.pdf")
    monkeypatch.setenv("REPORT_FINISHES", "1")
    result, backups = _backup(tmp_path, store="reports")
    assert result.returncode != 0
    assert "completed reports changed" in result.stdout
    assert not (backups / "latest.id").exists()


def test_mismatched_pdf_blocks_restore_before_target_change(tmp_path: Path) -> None:
    _store(tmp_path / "reports", "other.pdf")
    result, backups = _backup(tmp_path, store="reports")
    assert result.returncode == 0
    variables = {
        "BACKUP_DIR": "backups", "REPORTS_DIR": "reports", "PGUSER": "opendrp",
        "PGPASSWORD": "fixture", "PGDATABASE": "fixture", "CONFIRM_RESTORE": "yes",
        "FIXTURE_PDF": "missing.pdf",
    }
    result = _run(_ROOT / "scripts" / "restore.sh", tmp_path / "tools", cwd=tmp_path, variables=variables)
    assert result.returncode != 0
    assert "scratch verification failed" in result.stderr
    assert not list(backups.glob("pre-restore-*"))
    assert "dropping and recreating" not in result.stdout
