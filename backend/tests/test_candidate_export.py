"""BuildKit candidate evidence must refer to the tested manifest and source."""

import hashlib
import io
import json
import runpy
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
verify = runpy.run_path(str(ROOT / ".github/verify_oci.py"))["verify"]
REV = "a" * 40


def fixture(root, *, missing=False, wrong_subject=False, anonymous=False, private=False):
    folder = root / "blobs/sha256"
    folder.mkdir(parents=True)

    def blob(value):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        digest = hashlib.sha256(data).hexdigest()
        (folder / digest).write_bytes(data)
        return {"size": len(data), "digest": "sha256:" + digest}

    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        archive.addfile(tarfile.TarInfo("app/.env" if private else "app/main.py"))
    config = blob({"config": {"Labels": {"org.opencontainers.image.revision": REV}}})
    image = blob({"config": config, "layers": [blob(data.getvalue())]})
    image["platform"] = {"os": "linux", "architecture": "amd64"}
    layers = []
    for kind, content in [
        ("https://spdx.dev/Document", {"spdxVersion": "SPDX-2.3", "packages": [{"name": "app"}]}),
        ("https://slsa.dev/provenance/v1", {"buildDefinition": {
            "buildType": "https://github.com/moby/buildkit/fixture", "resolvedDependencies": ["base"]}}),
    ]:
        digest = "0" * 64 if wrong_subject else image["digest"][7:]
        layer = blob({"subject": [] if anonymous else [{"digest": {"sha256": digest}}],
                      "predicateType": kind, "predicate": content})
        layer["annotations"] = {"in-toto.io/predicate-type": kind}
        layers.append(layer)
    att = blob({"config": blob({}), "layers": layers[:1] if missing else layers})
    att["platform"] = {"os": "unknown"}
    att["annotations"] = {"vnd.docker.reference.digest": image["digest"]}
    top = blob({"manifests": [image, att]})
    (root / "index.json").write_text(json.dumps({"manifests": [top]}))
    return top["digest"]


def test_export_evidence(tmp_path):
    digest = fixture(tmp_path)
    out = tmp_path / "proof"
    result = verify(tmp_path, digest, REV, out)
    assert result["commit"] == REV
    assert result["digest"] == digest
    for key in ("sbom", "provenance"):
        assert "sha256:" + hashlib.sha256((out / (key + ".json")).read_bytes()).hexdigest() == result[key]
    with pytest.raises(ValueError, match="revision"):
        verify(tmp_path, digest, "b" * 40, out)
    with pytest.raises(ValueError, match="digest"):
        verify(tmp_path, "sha256:" + "c" * 64, REV, out)
    (tmp_path / "blobs/sha256" / digest[7:]).write_bytes(b"changed")
    with pytest.raises(ValueError, match="Blob mismatch"):
        verify(tmp_path, digest, REV, out)


@pytest.mark.parametrize("bad", ["missing", "wrong_subject", "anonymous", "private"])
def test_reject_incomplete_or_unrelated_export(tmp_path, bad):
    digest = fixture(tmp_path, **{bad: True})
    with pytest.raises(ValueError):
        verify(tmp_path, digest, REV, tmp_path / "proof")
    assert not (tmp_path / "proof").exists()


def test_candidate_images_cover_release():
    def matrix(workflow, job):
        jobs = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())["jobs"]
        return jobs[job]["strategy"]["matrix"]["include"]

    assert matrix("ci.yml", "candidate-images") == matrix("release.yml", "build-and-push")
