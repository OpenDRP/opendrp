"""Opt-in read-back against a disposable loopback registry, never a public default.

Stage matching verified BuildKit outputs under OPENDRP_OCI_TEST_SETS/oci-<image>.
Seed the same four digests in plain/<image> without digest tags and in
referrers/<image> with the runtime referrers index. Use a dedicated regctl
configuration and a network namespace with only loopback enabled.
"""

import hashlib
import json
import os
import re
import runpy
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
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
    read_back = delivery["read_back"]
    copy = delivery["copy"]
    observed = []

    def inspect_copy(source, target):
        # Observe the real transport before read_back removes its temporary layout.
        copy(source, target)
        layout = Path(target.removeprefix("ocidir://").removesuffix(":check"))
        entries = json.loads((layout / "index.json").read_bytes())["manifests"]
        observed.append(len(entries))

    monkeypatch.setitem(read_back.__globals__, "copy", inspect_copy)
    for namespace, count in (("plain", 1), ("referrers", 2)):
        observed.clear()
        read_back(digests, revision, f"{address}/{namespace}")
        assert observed == [count] * len(delivery["IMAGES"])
