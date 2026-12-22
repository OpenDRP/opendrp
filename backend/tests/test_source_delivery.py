"""Offline regression tests for the shared delivery archive and Alpine inputs."""
import hashlib
from pathlib import Path
import re
import runpy
from urllib.error import HTTPError, URLError

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def archive():
    return runpy.run_path(str(ROOT / ".github/source_archive.py"))


def test_retry_uses_fresh_directory_and_logs_only_host(archive, tmp_path, monkeypatch, capsys):
    seen = []

    def download(index, pool, folder, fetch):
        assert not list(folder.iterdir())
        seen.append(folder)
        if len(seen) == 1:
            (folder / "partial").touch()
            raise URLError(TimeoutError())
        (folder / "example").write_bytes(b"ok")

    monkeypatch.setitem(archive["PACK"]["BUNDLE"], "verify_sources", download)
    monkeypatch.setattr(archive["time"], "sleep", lambda delay: None)
    archive["fetch"]("example", "https://example.invalid/private?q=hidden", "unused", tmp_path)
    assert len(seen) == 2
    assert (tmp_path / "example").read_bytes() == b"ok"
    message = capsys.readouterr().err
    assert "example.invalid" in message and "TimeoutError" in message and "attempt 1/" in message
    assert "private" not in message and "hidden" not in message


@pytest.mark.parametrize("error,attempts", [(TimeoutError(), 5), (HTTPError("", 404, "", {}, None), 1)])
def test_failed_download_stays_blocked(archive, tmp_path, monkeypatch, error, attempts):
    seen = []

    def download(*args):
        seen.append(1)
        raise error

    monkeypatch.setitem(archive["PACK"]["BUNDLE"], "verify_sources", download)
    monkeypatch.setattr(archive["time"], "sleep", lambda delay: None)
    with pytest.raises(RuntimeError, match="Source unavailable"):
        archive["fetch"]("example", "https://example.invalid/", "unused", tmp_path)
    assert len(seen) == attempts and not list(tmp_path.iterdir())


def test_reject_changed_archive_and_changed_contents(archive, tmp_path, monkeypatch):
    path = tmp_path / "sources.zip"
    path.write_bytes(b"wrong")
    with pytest.raises(ValueError, match="Unreviewed"):
        archive["prepare"](path, verify=True)
    import zipfile
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("unlisted", b"wrong")
    monkeypatch.setitem(archive["prepare"].__globals__, "SOURCE_SHA", hashlib.sha256(path.read_bytes()).hexdigest())
    with pytest.raises(ValueError, match="source files"):
        archive["prepare"](path, verify=True)


@pytest.mark.parametrize("file,producer,consumer", [
    ("ci", "image-sources", "candidate-images"),
    ("release", "verify-version", "build-and-push"),
])
def test_matrix_consumes_reviewed_sources(file, producer, consumer):
    jobs = yaml.safe_load((ROOT / f".github/workflows/{file}.yml").read_text())["jobs"]
    assert jobs[consumer]["needs"] == producer
    steps = jobs[producer]["steps"]
    assert sum(".github/source_archive.py" in step.get("run", "") for step in steps) == 1
    assert any(step.get("with", {}).get("name") == "image-sources" for step in steps)
    step, = [s for s in jobs[consumer]["steps"] if "build_candidate.sh" in s.get("run", "")]
    assert step["env"]["OPENDRP_SOURCE_ARCHIVE"].endswith("/input/sources.zip")
    script = (ROOT / ".github/build_candidate.sh").read_text()
    assert script.index("source_archive.py --verify") < script.index("docker buildx build")


def test_nginx_is_pinned_and_updates_are_scoped():
    dockerfile = (ROOT / "frontend/Dockerfile").read_text()
    bases = re.findall(r"^FROM (\S+) AS (?:web|alpine-updates)$", dockerfile, re.M)
    assert len(bases) == 2 and bases[0] == bases[1] and re.search(r"@sha256:[a-f0-9]{64}$", bases[0])
    assert "apk upgrade" not in dockerfile
    assert "sha256sum -c" in dockerfile and "apk verify" in dockerfile
    assert "--network=none" in dockerfile.split(" AS web\n")[1].split("COPY")[0]
    lines = (ROOT / "frontend/alpine-x86_64.sha256").read_text().splitlines()
    assert len(lines) == len(set(lines)) == 29
    assert all(re.fullmatch(r"[a-f0-9]{64}  [\w.+-]+\.apk", line) for line in lines)
