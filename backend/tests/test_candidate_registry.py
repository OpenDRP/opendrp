"""Opt-in read-back against a disposable loopback registry, never a public default.

Stage matching verified BuildKit outputs under OPENDRP_OCI_TEST_SETS/oci-<image>.
Seed <version>-candidate for each image in plain/ and referrers/. Only
referrers/ also has a tag for the runtime referrers index. Both copies
produce a check reference and a referrers index. Use a dedicated regctl
configuration and a network namespace with only loopback enabled.
"""

import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
INDEX = "application/vnd.oci.image.index.v1+json"
REGCTL_SHA256 = "5d29de7d03b04b50e03d7504bf57430d0d0cb434ffa126989b09960f1b0180e4"


def loopback(address):
    match = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})", address)
    if not match or int(match[1]) > 65535:
        raise ValueError("Expected 127.0.0.1:PORT")
    return address


@pytest.mark.parametrize("address", [
    "", "ghcr.io:443", "localhost:5000", "127.0.0.1:0", "127.0.0.1:65536",
    "127.0.0.1:5000/repo", "127.0.0.1:5000@example.org", "127.0.0.1.example.org:5000",
])
def test_registry_address_is_explicit_and_local(address):
    with pytest.raises(ValueError):
        loopback(address)
    assert loopback("127.0.0.1:5000") == "127.0.0.1:5000"


def assert_referrers(index, attestation):
    assert index["schemaVersion"] == 2
    assert index["mediaType"] == INDEX
    link, = index["manifests"]
    assert link["artifactType"] == "application/vnd.docker.attestation.manifest.v1+json"
    for field in ("digest", "mediaType", "size"):
        assert link[field] == attestation[field]


def assert_registry(repo, candidate, report, attestation, *, with_referrers):
    tag = report["runtime"].replace(":", "-")
    tags = subprocess.check_output(["regctl", "tag", "ls", repo], text=True).splitlines()
    expected = [candidate, tag] if with_referrers else [candidate]
    assert sorted(tags) == sorted(expected), repo
    digest = subprocess.check_output(["regctl", "image", "digest", f"{repo}:{candidate}"], text=True)
    assert digest.strip() == report["digest"], repo
    if with_referrers:
        raw = subprocess.check_output(["regctl", "manifest", "get", f"{repo}:{tag}", "--format", "raw-body"])
        assert_referrers(json.loads(raw), attestation)


def assert_layout(layout, report, attestation):
    # regctl v0.12.0 writes a fallback index for a manifest with a subject,
    # even when the source repository has no runtime digest tag.
    entries = json.loads((layout / "index.json").read_bytes())["manifests"]
    refs = {entry["annotations"]["org.opencontainers.image.ref.name"]: entry for entry in entries}
    tag = report["runtime"].replace(":", "-")
    assert len(entries) == len(refs) and set(refs) == {"check", tag}
    check = refs["check"]
    assert check["mediaType"] == refs[tag]["mediaType"] == INDEX
    assert check["digest"] == report["digest"]
    blobs = layout / "blobs/sha256"
    assert (blobs / check["digest"].removeprefix("sha256:")).stat().st_size == check["size"]
    aux = refs[tag]
    raw = (blobs / aux["digest"].removeprefix("sha256:")).read_bytes()
    assert len(raw) == aux["size"] and "sha256:" + hashlib.sha256(raw).hexdigest() == aux["digest"]
    assert_referrers(json.loads(raw), attestation)


@pytest.mark.integration
@pytest.mark.skipif("OPENDRP_OCI_TEST_REGISTRY" not in os.environ, reason="requires a seeded loopback registry")
def test_regctl_read_back(monkeypatch):
    address = loopback(os.environ["OPENDRP_OCI_TEST_REGISTRY"])
    sets = Path(os.environ["OPENDRP_OCI_TEST_SETS"])
    assert sets.is_absolute() and sets.is_dir()
    revision = os.environ["OPENDRP_OCI_TEST_REVISION"]
    binary = shutil.which("regctl")
    assert binary and hashlib.sha256(Path(binary).read_bytes()).hexdigest() == REGCTL_SHA256
    assert REGCTL_SHA256 in (ROOT / ".github/install_regctl.sh").read_text()
    delivery = runpy.run_path(str(ROOT / ".github/delivery.py"))
    digests = delivery["validate"](sets, revision)
    version = runpy.run_path(str(ROOT / "backend/app/__init__.py"))["__version__"]
    candidate = f"{version}-candidate"
    reports = {}
    attestations = {}
    for name, digest in digests.items():
        folder = sets / f"oci-{name}"
        report = json.loads((folder / "verified.json").read_bytes())
        assert report["digest"] == digest
        index = folder / "layout/blobs/sha256" / digest.removeprefix("sha256:")
        pair = json.loads(index.read_bytes())["manifests"]
        attestation, = (item for item in pair if item["digest"] == report["attestations"])
        reports[name] = report
        attestations[name] = attestation

    def check_source(namespace):
        for name, report in reports.items():
            assert_registry(f"{address}/{namespace}/{name}", candidate, report, attestations[name],
                            with_referrers=namespace == "referrers")

    @contextmanager
    def observed_directory():
        # Inspect each verified copy before cleanup without retaining four layouts.
        with tempfile.TemporaryDirectory() as tmp:
            yield tmp
            actual = json.loads((Path(tmp) / "proof/verified.json").read_bytes())
            name = actual["image"]
            assert actual == reports[name]
            assert_layout(Path(tmp) / "layout", actual, attestations[name])
            observed.append(name)

    read_back = delivery["read_back"]
    # Scope the cleanup observer to read_back. Leave copy, regctl and verify intact.
    monkeypatch.setitem(read_back.__globals__, "tempfile", SimpleNamespace(TemporaryDirectory=observed_directory))
    for namespace in ("plain", "referrers"):
        check_source(namespace)
        observed = []
        read_back(digests, revision, f"{address}/{namespace}")
        assert sorted(observed) == sorted(delivery["IMAGES"])
        check_source(namespace)
