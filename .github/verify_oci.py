"""Verify a BuildKit export or a registry copy of its pinned OCI graph."""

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


INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
EMPTY = "application/vnd.oci.empty.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
REF_NAME = "org.opencontainers.image.ref.name"
ATTESTATION = "application/vnd.docker.attestation.manifest.v1+json"


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def document(path, media=None):
    obj = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
    require(isinstance(obj, dict), "Expected JSON object")
    if media:
        require(type(obj.get("schemaVersion")) is int and obj["schemaVersion"] == 2
                and obj.get("mediaType") == media, "Invalid OCI document")
        annotations(obj)
    return obj


def annotations(obj):
    values = obj.get("annotations", {})
    require(isinstance(values, dict) and all(isinstance(v, str) for v in values.values()),
            "Invalid annotations")
    return values


def descriptor(desc, media):
    require(isinstance(desc, dict) and desc.get("mediaType") == media, "Invalid descriptor type")
    require(type(desc.get("size")) is int and desc["size"] >= 0, "Invalid descriptor size")
    key = desc.get("digest")
    require(isinstance(key, str) and re.fullmatch("sha256:[0-9a-f]{64}", key), "Invalid digest")
    annotations(desc)
    return desc


def descriptors(obj, field, media):
    items = obj.get(field)
    require(isinstance(items, list), f"Invalid {field} list")
    return [descriptor(item, media) for item in items]


def select_root(outer, registry):
    entries = descriptors(outer, "manifests", INDEX)
    if not registry:
        require(len(entries) == 1, "Expected a single export root")
        return entries[0], None

    # regctl may also write a referrers index named for the runtime digest.
    checked = [d for d in entries if annotations(d).get(REF_NAME) == "check"]
    require(len(checked) == 1, "Expected exactly one check reference")
    require(len(entries) <= 2, "Unexpected extra registry references")
    return checked[0], next((d for d in entries if d is not checked[0]), None)


def platform(desc):
    value = desc.get("platform")
    require(isinstance(value, dict), "Missing platform")
    return value.get("os"), value.get("architecture")


def verify_attestation_manifest(att, runtime, blob):
    require(att.get("artifactType") == ATTESTATION, "Unexpected attestation artifact type")
    subject = descriptor(att.get("subject"), MANIFEST)
    require(all(subject[key] == runtime[key] for key in ("digest", "size", "mediaType")),
            "Attestation manifest does not reference this runtime")

    # The OCI artifact has a two-byte empty config, distinct from the runtime config.
    config = descriptor(att.get("config"), EMPTY)
    require(config["size"] == 2 and blob(config).read_bytes() == b"{}", "Invalid empty config")
    if "data" in config:
        # Canonical base64 for the exact bytes checked above.
        require(config["data"] == "e30=", "Invalid inline empty config")


def verify_referrers(aux, runtime, attestation, blob):
    require(annotations(aux).get(REF_NAME) == runtime["digest"].replace(":", "-"),
            "Unexpected referrers name")
    links = descriptors(document(blob(aux), INDEX), "manifests", MANIFEST)
    require(len(links) == 1, "Expected one referrer")
    link = links[0]
    require(link.get("artifactType") == ATTESTATION, "Unexpected referrer artifact type")
    require(all(link[field] == attestation[field] for field in ("digest", "size", "mediaType")),
            "Referrer does not match verified attestation")


def verify(layout, digest, revision, output, image, *, registry=False):
    require(re.fullmatch("[a-f0-9]{40}", revision), "Expected a Git commit")

    def blob(desc):
        key = desc["digest"]
        path = layout / "blobs" / "sha256" / key[7:]
        require(path.is_file() and path.stat().st_size == desc["size"], "Blob mismatch")
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == key[7:], "Blob mismatch")
        return path

    top, aux = select_root(document(layout / "index.json", INDEX), registry)
    require(top["digest"] == digest, "Expected digest differs from OCI index")
    index = document(blob(top), INDEX)
    pair = descriptors(index, "manifests", MANIFEST)
    require(len(pair) == 2, "Expected one image and one attestation manifest")
    runtime, ref = pair
    if platform(runtime) == ("unknown", "unknown"):
        runtime, ref = ref, runtime
    require(platform(runtime) == ("linux", "amd64") and platform(ref) == ("unknown", "unknown"),
            "Unexpected manifest platforms")
    require(annotations(ref).get("vnd.docker.reference.type") == "attestation-manifest"
            and annotations(ref).get("vnd.docker.reference.digest") == runtime["digest"],
            "Attestations do not reference this runtime")
    manifest = document(blob(runtime), MANIFEST)
    config = document(blob(descriptor(manifest.get("config"), CONFIG)))
    require(isinstance(config.get("config"), dict) and isinstance(config["config"].get("Labels"), dict)
            and config["config"]["Labels"].get("org.opencontainers.image.revision") == revision,
            "Wrong source revision")
    layers = descriptors(manifest, "layers", LAYER)
    source_count = 0
    for pos, layer in enumerate(layers):
        with tarfile.open(blob(layer), mode="r|*") as archive:
            for entry in archive:
                path = PurePosixPath(entry.name.lower())
                if str(path) == SOURCE_PATH:
                    source_count += 1
                    require(pos == len(layers) - 1 and entry.isfile()
                            and entry.mode & 0o004, "Invalid source layer")
                elif pos == len(layers) - 1:
                    require(entry.isdir() and path in PurePosixPath(SOURCE_PATH).parents,
                            "Unexpected source layer contents")
                require(path.name not in {".env", "handoff.md", "execplan.md", "pilot.md", "stand.md"}
                        and not set(path.parts) & {".git", ".opendrp-addons"}
                        and not re.search(r"(^|/)docs/(internal|exec-plans)(/|$)", str(path)),
                        "Private files in image layer")

    require(source_count == 1, "Missing or duplicate source archive")
    delivery = check_delivery(layout, manifest, config, image)
    att = document(blob(ref), MANIFEST)
    verify_attestation_manifest(att, runtime, blob)
    evidence = {}
    for layer in descriptors(att, "layers", "application/vnd.in-toto+json"):
        statement = document(blob(layer))
        subjects = statement.get("subject")
        require(isinstance(subjects, list) and len(subjects) == 1 and isinstance(subjects[0], dict)
                and isinstance(subjects[0].get("digest"), dict)
                and subjects[0]["digest"].get("sha256") == runtime["digest"][7:],
                "Wrong attestation subject")
        kind = statement.get("predicateType")
        require(isinstance(kind, str) and kind == annotations(layer).get("in-toto.io/predicate-type"),
                "Predicate mismatch")
        predicate = statement.get("predicate")
        require(isinstance(predicate, dict), "Invalid predicate")
        if kind == "https://spdx.dev/Document":
            require(isinstance(predicate.get("spdxVersion"), str) and predicate["spdxVersion"]
                    and isinstance(predicate.get("packages"), list) and predicate["packages"]
                    and all(isinstance(item, dict) and item.get("name") for item in predicate["packages"]),
                    "Empty SBOM")
            name = "sbom"
        elif kind in {"https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}:
            build = predicate.get("buildDefinition", predicate)
            require(isinstance(build, dict) and isinstance(build.get("buildType"), str)
                    and "buildkit" in build["buildType"], "Invalid build provenance")
            materials = build.get("resolvedDependencies") or predicate.get("materials")
            require(isinstance(materials, list) and materials, "Empty build provenance")
            name = "provenance"
        else:
            raise ValueError("Unexpected predicate")
        require(name not in evidence, "Duplicate predicate")
        evidence[name] = layer
    require(set(evidence) == {"sbom", "provenance"}, "Incomplete evidence")
    if aux is not None:
        verify_referrers(aux, runtime, ref, blob)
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
