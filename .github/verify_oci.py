"""Verify a single-platform BuildKit OCI export before retaining CI evidence."""

import argparse
import hashlib
import json
import re
import runpy
import tarfile
from pathlib import Path, PurePosixPath


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


ROOT = Path(__file__).resolve().parents[1]
CHECK = runpy.run_path(str(ROOT / "scripts/check_image_licenses.py"))
SOURCE_SHA = runpy.run_path(str(ROOT / ".github/source_archive.py"))["SOURCE_SHA"]
SOURCE_PATH = CHECK["PREFIX"] + "sources.zip"


def check_delivery(layout, manifest, config, image):
    bundle = CHECK["BUNDLE"]
    require(image in bundle["IMAGES"], "Unknown release image")
    require((config["os"], config["architecture"]) == ("linux", "amd64"), "Wrong platform")
    require(config["config"]["Labels"]["org.opendrp.image"] == image, "Wrong image")
    catalog, pool = bundle["verify_inputs"]()
    wanted, index = CHECK["expected"](image, catalog, pool)
    bundle["ready"](index)
    wanted[SOURCE_PATH] = SOURCE_SHA

    def path(desc):
        return layout / "blobs/sha256" / desc["digest"][7:]

    actual = CHECK["overlay"](None, manifest, wanted, index, layer_path=path)
    for key, value in wanted.items():
        require(actual.get(key) == value, f"{image}: missing or changed {key}")
    require(actual.keys() == wanted.keys(), "Unexpected delivery files")
    return dict(image=image, sources=SOURCE_SHA, kit=wanted[CHECK["PREFIX"] + "SHA256SUMS"],
                inventory=catalog["images"][image], paths=len(wanted))


def verify(layout, digest, revision, output, image):
    require(re.fullmatch("[a-f0-9]{40}", revision), "Expected a Git commit")

    def blob(desc):
        key = desc["digest"]
        require(re.fullmatch("sha256:[0-9a-f]{64}", key), "Invalid digest")
        path = layout / "blobs" / "sha256" / key[7:]
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(path.stat().st_size == desc["size"] and actual == key[7:], "Blob mismatch")
        return path

    def document(desc):
        return json.loads(blob(desc).read_bytes())

    top, = json.loads((layout / "index.json").read_bytes())["manifests"]
    require(top["digest"] == digest, "Build digest differs from OCI index")
    index = document(top)
    require(len(index["manifests"]) == 2, "Expected one image and one attestation manifest")
    runtime, = [m for m in index["manifests"] if m["platform"]["os"] == "linux"]
    require(runtime["platform"]["architecture"] == "amd64", "Unexpected architecture")
    ref, = [m for m in index["manifests"] if m != runtime]
    require(ref["annotations"]["vnd.docker.reference.digest"] == runtime["digest"],
            "Attestations do not reference this runtime")
    manifest = document(runtime)
    config = document(manifest["config"])
    require(config["config"]["Labels"]["org.opencontainers.image.revision"] == revision,
            "Wrong source revision")
    source_count = 0
    for pos, layer in enumerate(manifest["layers"]):
        with tarfile.open(blob(layer), mode="r|*") as archive:
            for entry in archive:
                path = PurePosixPath(entry.name.lower())
                if str(path) == SOURCE_PATH:
                    source_count += 1
                    require(pos == len(manifest["layers"]) - 1 and entry.isfile()
                            and entry.mode & 0o004, "Invalid source layer")
                elif pos == len(manifest["layers"]) - 1:
                    require(entry.isdir() and path in PurePosixPath(SOURCE_PATH).parents,
                            "Unexpected source layer contents")
                require(path.name not in {".env", "handoff.md", "execplan.md", "pilot.md", "stand.md"}
                        and not set(path.parts) & {".git", ".opendrp-addons"}
                        and not re.search(r"(^|/)docs/(internal|exec-plans)(/|$)", str(path)),
                        "Private files in image layer")

    require(source_count == 1, "Missing or duplicate source archive")
    delivery = check_delivery(layout, manifest, config, image)
    att = document(ref)
    blob(att["config"])
    evidence = {}
    for layer in att["layers"]:
        statement = document(layer)
        subject, = statement["subject"]
        require("sha256:" + subject["digest"]["sha256"] == runtime["digest"],
                "Wrong attestation subject")
        kind = statement["predicateType"]
        require(kind == layer["annotations"]["in-toto.io/predicate-type"], "Predicate mismatch")
        predicate = statement["predicate"]
        if kind == "https://spdx.dev/Document":
            require(predicate.get("spdxVersion") and predicate.get("packages"), "Empty SBOM")
            name = "sbom"
        elif kind in {"https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}:
            build = predicate.get("buildDefinition", predicate)
            require("buildkit" in build["buildType"] and
                    (build.get("resolvedDependencies") or predicate.get("materials")),
                    "Empty build provenance")
            name = "provenance"
        else:
            raise ValueError("Unexpected predicate")
        require(name not in evidence, "Duplicate predicate")
        evidence[name] = layer
    require(set(evidence) == {"sbom", "provenance"}, "Incomplete evidence")
    output.mkdir(parents=True, exist_ok=True)
    # Retain only digests in the CI report. Full attestations stay in the OCI graph.
    result = dict(**delivery, commit=revision, digest=digest, runtime=runtime["digest"],
                  config=manifest["config"]["digest"], attestations=ref["digest"],
                  **{k: v["digest"] for k, v in evidence.items()})
    (output / "verified.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("layout", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("revision")
    parser.add_argument("output", type=Path)
    parser.add_argument("image")
    args = parser.parse_args()
    meta = json.loads(args.metadata.read_bytes())
    print(json.dumps(verify(args.layout, meta["containerimage.digest"], args.revision, args.output, args.image)))
