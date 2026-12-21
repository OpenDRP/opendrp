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
tool = runpy.run_path(str(ROOT / ".github/verify_oci.py"))
verify = tool["verify"]
REV = "a" * 40


def put(archive, name, data):
    item = tarfile.TarInfo(name)
    item.size = len(data)
    archive.addfile(item, io.BytesIO(data))


@pytest.fixture(autouse=True)
def miniature(monkeypatch):
    # Exercise the actual layer reader with small known inputs.
    checker = tool["CHECK"]
    original = checker["expected"]
    monkeypatch.setitem(verify.__globals__, "SOURCE_SHA", hashlib.sha256(b"sources").hexdigest())

    def expected(name, catalog, pool):
        _, index = original(name, catalog, pool)
        files = {path: hashlib.sha256(data).hexdigest() for path, data in FILES.items()}
        index.update(evidence={}, removed={}, lower={}, files=files.copy())
        return files, index

    monkeypatch.setitem(checker, "expected", expected)


FILES = {"usr/share/doc/opendrp/LICENSE": b"terms",
         "usr/share/doc/opendrp/SHA256SUMS": b"sums",
         "usr/share/nginx/html/licenses/THIRD_PARTY_NOTICES.txt": b"notices"}


def fixture(root, *, name="frontend", defect="", missing=False, wrong_subject=False, anonymous=False, private=False):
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
        if defect == "superseded":
            put(archive, "usr/share/nginx/html/licenses/THIRD_PARTY_NOTICES.txt", b"stale")
        for path, value in FILES.items():
            if defect == "license" and path.endswith("/LICENSE"):
                continue
            put(archive, path, b"" if defect == "notices" and "NOTICES" in path else value)
        if defect == "package":
            put(archive, "opt/site-packages/extra-1.dist-info/METADATA", b"unknown")
        if defect == "hidden":
            put(archive, "app/vendor.libs/lib.so.1", b"unknown")
    sources = io.BytesIO()
    with tarfile.open(fileobj=sources, mode="w:gz") as archive:
        if defect != "missing":
            put(archive, tool["SOURCE_PATH"], b"changed" if defect == "archive" else b"sources")
    config = blob({"os": "linux", "architecture": "amd64", "config": {"Labels": {
        "org.opencontainers.image.revision": REV, "org.opendrp.image": name}}})
    image = blob({"config": config, "layers": [blob(data.getvalue()), blob(sources.getvalue())]})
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
    result = verify(tmp_path, digest, REV, out, "frontend")
    assert result["commit"] == REV
    assert result["digest"] == digest
    for key in ("sbom", "provenance"):
        data = (tmp_path / "blobs/sha256" / result[key][7:]).read_bytes()
        assert "sha256:" + hashlib.sha256(data).hexdigest() == result[key]
    assert list(out.iterdir()) == [out / "verified.json"]
    with pytest.raises(ValueError, match="revision"):
        verify(tmp_path, digest, "b" * 40, out, "frontend")
    with pytest.raises(ValueError, match="digest"):
        verify(tmp_path, "sha256:" + "c" * 64, REV, out, "frontend")
    (tmp_path / "blobs/sha256" / digest[7:]).write_bytes(b"changed")
    with pytest.raises(ValueError, match="Blob mismatch"):
        verify(tmp_path, digest, REV, out, "frontend")


@pytest.mark.parametrize("bad", ["missing", "wrong_subject", "anonymous", "private"])
def test_reject_incomplete_or_unrelated_export(tmp_path, bad):
    digest = fixture(tmp_path, **{bad: True})
    with pytest.raises(ValueError):
        verify(tmp_path, digest, REV, tmp_path / "proof", "frontend")
    assert not (tmp_path / "proof").exists()


def test_candidate_images_cover_release():
    def matrix(workflow, job):
        jobs = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())["jobs"]
        return jobs[job]["strategy"]["matrix"]["include"]

    assert matrix("ci.yml", "candidate-images") == matrix("release.yml", "build-and-push")


@pytest.mark.parametrize("defect", ["license", "notices", "missing", "archive", "hidden", "package", "superseded",
                                    "digest", "incomplete", "revision", "ok"])
def test_verify_entire_set_before_upload(tmp_path, monkeypatch, defect):
    delivery = runpy.run_path(str(ROOT / ".github/delivery.py"))
    publish = delivery["publish"]
    monkeypatch.setitem(publish.__globals__, "OCI", tool)
    names = delivery["IMAGES"]
    digests = {}
    calls = []
    for name in names:
        folder = tmp_path / ("oci-" + name)
        if name == names[-1] and defect == "incomplete":
            continue
        layout = folder / "layout"
        bad = defect if name == names[-1] else ""
        digest = fixture(layout, name=name, defect=bad)
        digests[name] = digest
        if bad in ("license", "notices", "missing", "archive", "hidden", "package", "superseded"):
            (folder / "verified.json").write_text(json.dumps({"digest": digest}))
        else:
            record = verify(layout, digest, REV, folder, name)
            if bad == "digest":
                record["digest"] = "sha256:" + "e" * 64
                (folder / "verified.json").write_text(json.dumps(record))

    def transfer(source, target):
        name = target.split("/")[-1].split(":")[0]
        assert source.endswith("@" + digests[name])
        calls.append(target)

    def inspect(args, **kwargs):
        assert args[:3] == ["regctl", "image", "digest"]
        return digests[args[-1].split("/")[-1].split(":")[0]]

    monkeypatch.setitem(publish.__globals__, "copy", transfer)
    monkeypatch.setattr(delivery["subprocess"], "check_output", inspect)
    if defect == "ok":
        assert publish(tmp_path, REV, "test", "1.2.3") == digests
        assert calls == [f"test/{name}:1.2.3-candidate" for name in names]
        assert delivery["manifest"](digests, REV, "test", "1.2.3")["sources_sha256"] == tool["SOURCE_SHA"]
        return
    with pytest.raises(ValueError):
        publish(tmp_path, "b" * 40 if defect == "revision" else REV, "test", "1.2.3")
    assert calls == []
    print(defect, "transfer attempts", len(calls))


def test_required_results_and_no_pr_publisher(monkeypatch):
    source = (ROOT / ".github/workflows/ci.yml").read_text("utf8")
    ci = yaml.safe_load(source)
    jobs = ci["jobs"].copy()
    required = jobs.pop("ci-required")
    code = required["steps"][0]["run"].split("\n", 1)[1].rsplit("\nPY", 1)[0]
    results = {name: {"result": "success"} for name in jobs}
    monkeypatch.setenv("RESULTS", json.dumps(results))
    exec(code, {})
    for name in jobs:
        for result in ("failure", "skipped", "cancelled", None):
            broken = results.copy()
            if result is None:
                del broken[name]
            else:
                broken[name] = {"result": result}
            monkeypatch.setenv("RESULTS", json.dumps(broken))
            with pytest.raises(SystemExit):
                exec(code, {})
    for job in [ci, *jobs.values()]:
        for permission in ("contents", "packages"):
            assert job.get("permissions", {}).get(permission, "none") in ("read", "none")
    for workflow in ("release", "sdk"):
        release = yaml.safe_load((ROOT / f".github/workflows/{workflow}.yml").read_text("utf8"))
        triggers = release.get("on", release.get(True))
        assert set(triggers) <= {"push", "workflow_dispatch"}
        assert set(triggers["push"]) == {"tags"}
    script = (ROOT / ".github/build_candidate.sh").read_text("utf8")
    assert script.count("docker buildx build") == 1 and "type=oci" in script
    assert "verify_oci.py" in script and "--platform linux/amd64" in script
    for forbidden in ("--push", "type=registry", "docker push", "delivery.py publish", "docker/login-action"):
        assert forbidden not in script and forbidden not in source


def test_prepare_and_promote_reject_a_different_set(monkeypatch):
    release = runpy.run_path(str(ROOT / "scripts/release_set.py"))
    names = tool["CHECK"]["BUNDLE"]["IMAGES"]
    digests = {name: "sha256:" + str(i) * 64 for i, name in enumerate(names)}
    monkeypatch.setenv("PUBLISHED_DIGESTS", json.dumps(digests))
    release["check_published"](names, digests)
    with pytest.raises(ValueError):
        release["check_published"](names, {**digests, "backend": "sha256:" + "a" * 64})
    del digests["frontend"]
    with pytest.raises(ValueError):
        release["check_published"](list(digests), digests)


def test_release_manifest_binds_smoke_to_publication(tmp_path, monkeypatch):
    delivery = runpy.run_path(str(ROOT / ".github/delivery.py"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VERIFIED_SHA", REV)
    monkeypatch.setenv("GITHUB_REPOSITORY_OWNER", "OpenDRP")
    version = json.loads((ROOT / "backend/distribution/backend.json").read_bytes())["version"]
    monkeypatch.setenv("OPENDRP_VERSION", version)
    monkeypatch.setattr(delivery["subprocess"], "check_output", lambda *a, **kw: REV)
    digests = {name: "sha256:" + str(i) * 64 for i, name in enumerate(delivery["IMAGES"])}
    monkeypatch.setenv("PUBLISHED_DIGESTS", json.dumps(digests))
    monkeypatch.setenv("SCANNED_DIGESTS", json.dumps({**digests, "backend": "sha256:" + "b" * 64}))
    with pytest.raises(ValueError, match="changed"):
        delivery["main"]("manifest")
    assert not list(tmp_path.iterdir())
    monkeypatch.setenv("SCANNED_DIGESTS", json.dumps(digests))
    delivery["main"]("manifest")
    report = tmp_path / "image-delivery.json"
    data = json.loads(report.read_bytes())
    assert data["revision"] == REV
    assert data["images"] == {"ghcr.io/opendrp/opendrp/" + name: h for name, h in digests.items()}
    assert data["sources"] == "/usr/share/doc/opendrp/sources.zip"
    assert (tmp_path / "SHA256SUMS").read_text() == hashlib.sha256(report.read_bytes()).hexdigest() + (
        "  image-delivery.json\n"
    )


def test_sdk_receiver_checks_the_downloaded_assets():
    workflow = yaml.safe_load((ROOT / ".github/workflows/sdk.yml").read_text("utf8"))
    steps = workflow["jobs"]["publish"]["steps"]
    script = steps[-1]["run"]
    assert script.index("--verify sdk") < script.index("gh release create")
    assert script.index("gh release create") < script.index("gh release download")
    received = script.split("gh release download", 1)[1]
    assert '--verify "$RUNNER_TEMP/received"' in received
    assert "cmp sdk/SHA256SUMS" in received and "sha256sum --check SHA256SUMS" in received
    assert "sdk/LICENSE" in script and "--latest=false" in script
