"""BuildKit candidate evidence must refer to the tested manifest and source."""

import hashlib
import io
import json
import runpy
import shutil
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
delivery = runpy.run_path(str(ROOT / ".github/delivery.py"))
tool = delivery["OCI"]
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


INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
EMPTY = "application/vnd.oci.empty.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
REF = "org.opencontainers.image.ref.name"
ARTIFACT = "application/vnd.docker.attestation.manifest.v1+json"


def fixture(root, *, registry=False, name="frontend", defect="", missing=False,
            wrong_subject=False, anonymous=False, private=False, mutate_attestation=None):
    folder = root / "blobs/sha256"
    folder.mkdir(parents=True)

    def blob(value, media=CONFIG):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        digest = hashlib.sha256(data).hexdigest()
        (folder / digest).write_bytes(data)
        return {"mediaType": media, "size": len(data), "digest": "sha256:" + digest}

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
    if defect == "runtime_config_type":
        config["mediaType"] = EMPTY
    image = blob({"schemaVersion": 2, "mediaType": MANIFEST, "config": config,
                  "layers": [blob(data.getvalue(), LAYER), blob(sources.getvalue(), LAYER)]}, MANIFEST)
    image["platform"] = {"os": "linux", "architecture": "amd64"}
    layers = []
    for kind, content in [
        ("https://spdx.dev/Document", {"spdxVersion": "SPDX-2.3", "packages": [{"name": "app"}]}),
        ("https://slsa.dev/provenance/v1", {"buildDefinition": {
            "buildType": "https://github.com/moby/buildkit/fixture", "resolvedDependencies": ["base"]}}),
    ]:
        if defect == "empty_sbom" and "packages" in content:
            content["packages"] = []
        if defect == "empty_provenance" and "buildDefinition" in content:
            content["buildDefinition"]["resolvedDependencies"] = []
        digest = "0" * 64 if wrong_subject else image["digest"][7:]
        layer = blob({"subject": [] if anonymous else [{"digest": {"sha256": digest}}],
                      "predicateType": kind, "predicate": content}, "application/vnd.in-toto+json")
        layer["annotations"] = {"in-toto.io/predicate-type": kind}
        layers.append(layer)
    att_type = INDEX if defect == "manifest_type" else MANIFEST
    # BuildKit emits an OCI artifact with a separate, empty config.
    artifact = {
        "schemaVersion": 2, "mediaType": att_type, "artifactType": ARTIFACT,
        "subject": {key: image[key] for key in ("digest", "mediaType", "size")},
        "config": {**blob(b"{}", EMPTY), "data": "e30="},
        "layers": layers[:1] if missing else layers,
    }
    if defect == "config_type":
        artifact["config"]["mediaType"] = CONFIG
    if mutate_attestation:
        # Recompute the manifest, index and referrers after each mutation.
        mutate_attestation(artifact)
    att = blob(artifact, MANIFEST)
    att["platform"] = {"os": "unknown", "architecture": "unknown"}
    att["annotations"] = {"vnd.docker.reference.digest": image["digest"],
                          "vnd.docker.reference.type": "attestation-manifest"}

    if defect == "att_platform":
        att["platform"]["architecture"] = "amd64"
    if defect == "ref_type":
        att["annotations"]["vnd.docker.reference.type"] = "other"
    if defect == "ref_digest":
        att["annotations"]["vnd.docker.reference.digest"] = config["digest"]

    def index(entries):
        return {"schemaVersion": 2, "mediaType": INDEX, "manifests": entries}

    top = blob(index([image, att]), INDEX)
    entries = [top]
    if registry:
        top["annotations"] = {REF: "check"}
        child = {key: att[key] for key in ("digest", "mediaType", "size")}
        child["artifactType"] = ARTIFACT
        aux = blob(index([child]), INDEX)
        aux["annotations"] = {REF: image["digest"].replace(":", "-")}
        entries.insert(0, aux)
    (root / "index.json").write_text(json.dumps(index(entries)))
    return top["digest"]


@pytest.mark.parametrize("registry", [False, True])
@pytest.mark.parametrize("inline", [True, False])
def test_attestation_config(tmp_path, registry, inline):
    def configure(artifact):
        if not inline:
            del artifact["config"]["data"]

    digest = fixture(tmp_path, registry=registry, mutate_attestation=configure)
    proof = tmp_path / "proof"
    result = verify(tmp_path, digest, REV, proof, "frontend", registry=registry)
    assert result == json.loads((proof / "verified.json").read_bytes())
    assert result["digest"] == digest


@pytest.mark.parametrize("registry", [False, True])
@pytest.mark.parametrize("defect,reason", [
    ("runtime_config_type", "descriptor type"),
    ("config_type", "descriptor type"), ("config_size", "Invalid empty config"),
    ("config_digest", "Blob mismatch"), ("missing_blob", "Blob mismatch"),
    ("changed_blob", "Blob mismatch"), ("nonempty_config", "Invalid empty config"),
    ("inline_mismatch", "inline empty config"), ("inline_null", "inline empty config"),
    ("inline_malformed", "inline empty config"),
    ("artifact_type", "attestation artifact type"), ("no_artifact", "attestation artifact type"),
    ("no_subject", "descriptor type"), ("subject_type", "descriptor type"),
    ("subject_size", "does not reference"), ("subject_digest", "does not reference"),
])
def test_reject_invalid_attestation_manifest(tmp_path, registry, defect, reason):
    def invalidate(artifact):
        config = artifact["config"]
        subject = artifact["subject"]
        folder = tmp_path / "blobs/sha256"
        path = folder / config["digest"][7:]
        if defect == "config_size":
            config["size"] += 1
        elif defect == "config_digest":
            config["digest"] = "sha256:" + "0" * 64
        elif defect == "missing_blob":
            path.unlink()
        elif defect == "changed_blob":
            path.write_bytes(b"[]")
        elif defect == "nonempty_config":
            # Valid digest, size and inline data for the wrong two bytes.
            digest = hashlib.sha256(b"[]").hexdigest()
            (folder / digest).write_bytes(b"[]")
            config.update(digest="sha256:" + digest, data="W10=")
        elif defect.startswith("inline_"):
            config["data"] = {"inline_mismatch": "W10=", "inline_null": None, "inline_malformed": "!"}[defect]
        elif defect == "artifact_type":
            artifact["artifactType"] = MANIFEST
        elif defect == "no_artifact":
            del artifact["artifactType"]
        elif defect == "no_subject":
            del artifact["subject"]
        elif defect == "subject_type":
            subject["mediaType"] = INDEX
        elif defect == "subject_size":
            subject["size"] += 1
        elif defect == "subject_digest":
            subject["digest"] = config["digest"]

    digest = fixture(tmp_path, registry=registry, defect=defect, mutate_attestation=invalidate)
    proof = tmp_path / "proof"
    with pytest.raises(ValueError, match=reason):
        verify(tmp_path, digest, REV, proof, "frontend", registry=registry)
    assert not proof.exists()


def test_registry_read_back(tmp_path, monkeypatch):
    digests = {name: fixture(tmp_path / name, name=name, registry=True) for name in delivery["IMAGES"]}
    copied = []

    def transport(source, target):
        name = source.split("/")[-1].split("@")[0]
        assert source == f"local/{name}@{digests[name]}"
        assert target.startswith("ocidir://") and target.endswith(":check")
        shutil.copytree(tmp_path / name, target.removeprefix("ocidir://").removesuffix(":check"))
        copied.append(name)

    read_back = delivery["read_back"]
    monkeypatch.setitem(read_back.__globals__, "copy", transport)
    read_back(digests, REV, "local")
    assert copied == list(delivery["IMAGES"])


@pytest.mark.parametrize("shape", ["alone", "first", "last"])
def test_registry_layout(tmp_path, shape):
    digest = fixture(tmp_path, registry=True)
    path = tmp_path / "index.json"
    outer = json.loads(path.read_bytes())
    if shape == "alone":
        outer["manifests"].pop(0)
    elif shape == "last":
        outer["manifests"].reverse()
    path.write_text(json.dumps(outer))
    before = path.read_bytes()
    proof = tmp_path / "proof"
    if shape != "alone":
        with pytest.raises(ValueError, match="single export root"):
            verify(tmp_path, digest, REV, proof, "frontend")
        assert not proof.exists()
    result = verify(tmp_path, digest, REV, proof, "frontend", registry=True)
    assert result["digest"] == digest
    assert path.read_bytes() == before


@pytest.mark.parametrize("bad,reason", [
    ("missing", "one check"), ("duplicate", "one check"), ("extra", "extra registry"),
    ("unknown", "referrers name"), ("runtime", "referrers name"),
    ("digest", "Expected digest"), ("size", "Blob mismatch"), ("type", "descriptor type"),
    ("absent", "Blob mismatch"), ("aux_hash", "Blob mismatch"), ("aux_size", "Blob mismatch"),
    ("size_type", "descriptor size"),
    ("outer_schema", "OCI document"), ("array", "manifests list"), ("annotations", "annotations"),
    ("descriptor", "descriptor type"), ("aux_schema", "OCI document"), ("aux_type", "OCI document"),
    ("empty", "one referrer"), ("expanded", "one referrer"), ("artifact", "artifact type"),
    ("child_size", "does not match"), ("child_type", "descriptor type"), ("foreign", "does not match"),
    ("layer", "Blob mismatch"), ("revision", "revision"),
])
def test_registry_rejects_invalid_graph(tmp_path, bad, reason):
    digest = fixture(tmp_path, registry=True)
    root = tmp_path / "index.json"
    outer = json.loads(root.read_bytes())
    entries = outer["manifests"]
    aux, check = entries

    def path(desc):
        return tmp_path / "blobs/sha256" / desc["digest"][7:]

    index = json.loads(path(check).read_bytes())
    runtime = index["manifests"][0]
    if bad == "missing":
        entries.remove(check)
    elif bad == "duplicate":
        entries[0] = check
    elif bad == "extra":
        entries.append(aux)
    elif bad == "unknown":
        entries[0] = dict(check, annotations={REF: "unrelated"})
    elif bad == "runtime":
        aux["annotations"][REF] = digest.replace(":", "-")
    elif bad == "digest":
        digest = runtime["digest"]
    elif bad == "size":
        check["size"] += 1
    elif bad == "type":
        check["mediaType"] = MANIFEST
    elif bad == "absent":
        path(aux).unlink()
    elif bad == "aux_hash":
        path(aux).write_bytes(b"x" * aux["size"])
    elif bad == "aux_size":
        aux["size"] += 1
    elif bad == "size_type":
        aux["size"] = True
    elif bad == "outer_schema":
        outer["schemaVersion"] = "2"
    elif bad == "array":
        outer["manifests"] = {}
    elif bad == "annotations":
        check["annotations"] = []
    elif bad == "descriptor":
        entries[0] = None
    elif bad == "layer":
        manifest = json.loads(path(runtime).read_bytes())
        path(manifest["layers"][0]).write_bytes(b"changed")
    elif bad != "revision":
        # Re-hash the modified document so the test reaches the binding check.
        obj = json.loads(path(aux).read_bytes())
        links = obj["manifests"]
        if bad == "aux_schema":
            obj["schemaVersion"] = 1
        elif bad == "aux_type":
            obj["mediaType"] = MANIFEST
        elif bad == "empty":
            links.clear()
        elif bad == "expanded":
            links.append(links[0])
        elif bad == "artifact":
            links[0]["artifactType"] = MANIFEST
        elif bad == "child_size":
            links[0]["size"] += 1
        elif bad == "child_type":
            links[0]["mediaType"] = INDEX
        elif bad == "foreign":
            links[0].update(digest=runtime["digest"], size=runtime["size"])
        data = json.dumps(obj).encode()
        aux.update(digest="sha256:" + hashlib.sha256(data).hexdigest(), size=len(data))
        path(aux).write_bytes(data)

    root.write_text(json.dumps(outer))
    with pytest.raises(ValueError, match=reason):
        verify(tmp_path, digest, "b" * 40 if bad == "revision" else REV, tmp_path / "proof",
               "frontend", registry=True)
    assert not (tmp_path / "proof").exists()


@pytest.mark.parametrize("defect,reason", [
    ("att_platform", "platforms"), ("ref_type", "reference"), ("ref_digest", "reference"),
    ("empty_sbom", "Empty SBOM"), ("empty_provenance", "Empty build provenance"),
    ("manifest_type", "OCI document"), ("wrong_subject", "subject"), ("missing_provenance", "Incomplete"),
])
def test_registry_checks_inner_graph(tmp_path, defect, reason):
    digest = fixture(tmp_path, registry=True, defect=defect,
                     wrong_subject=defect == "wrong_subject", missing=defect == "missing_provenance")
    with pytest.raises(ValueError, match=reason):
        verify(tmp_path, digest, REV, tmp_path / "proof", "frontend", registry=True)
    assert not (tmp_path / "proof").exists()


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
                                    "digest", "incomplete", "revision", "second_root", "config_type", "ok"])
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
        digest = fixture(layout, name=name, defect=bad, registry=bad == "second_root")
        digests[name] = digest
        if bad in ("second_root", "config_type", "license", "notices", "missing", "archive",
                   "hidden", "package", "superseded"):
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
