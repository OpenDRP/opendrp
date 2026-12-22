"""Transfer the exact verified OCI set and inspect the receiver's copies."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
OCI = runpy.run_path(str(HERE / "verify_oci.py"))
IMAGES = OCI["CHECK"]["BUNDLE"]["IMAGES"]
require = OCI["require"]


def checked_set(digests):
    require(isinstance(digests, dict) and set(digests) == set(IMAGES), "Incomplete image set")
    require(all(re.fullmatch(r"sha256:[a-f0-9]{64}", d) for d in digests.values()), "Invalid digest")
    require(len(set(digests.values())) == len(IMAGES), "Duplicate image digest")


def validate(root, revision):
    require({p.name for p in root.iterdir()} == {"oci-" + n for n in IMAGES}, "Incomplete OCI set")
    digests = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name in IMAGES:
            folder = root / ("oci-" + name)
            record = json.loads((folder / "verified.json").read_bytes())
            digest = record["digest"]
            actual = OCI["verify"](folder / "layout", digest, revision, Path(tmp) / name, name)
            require(actual == record, f"Changed build report for {name}")
            digests[name] = digest
    checked_set(digests)
    return digests


def copy(source, target):
    subprocess.run(["regctl", "image", "copy", "--force-recursive", source, target], check=True)


def publish(root, revision, prefix, version):
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Invalid release version")
    digests = validate(root, revision)
    # No registry write is reachable until every graph has passed locally.
    for name, digest in digests.items():
        layout = root / ("oci-" + name) / "layout"
        dest = f"{prefix}/{name}:{version}-candidate"
        copy(f"ocidir://{layout}@{digest}", dest)
        actual = subprocess.check_output(["regctl", "image", "digest", dest], text=True).strip()
        require(actual == digest, f"Registry digest mismatch for {name}")
    return digests


def read_back(digests, revision, prefix):
    checked_set(digests)
    for name, digest in digests.items():
        with tempfile.TemporaryDirectory() as tmp:
            layout = Path(tmp) / "layout"
            copy(f"{prefix}/{name}@{digest}", f"ocidir://{layout}:check")
            OCI["verify"](layout, digest, revision, Path(tmp) / "proof", name, registry=True)


def manifest(digests, revision, prefix, version):
    checked_set(digests)
    require(re.fullmatch("[0-9a-f]{40}", revision), "Invalid revision")
    return {
        "revision": revision, "version": version, "platform": "linux/amd64",
        "images": {f"{prefix}/{name}": digest for name, digest in digests.items()},
        "licenses": "/" + OCI["CHECK"]["PREFIX"],
        "sources": "/" + OCI["SOURCE_PATH"], "sources_sha256": OCI["SOURCE_SHA"],
        "verification": "Extract sources.zip into an empty directory and run python bundle.py --delivery --sources DIR from the licenses directory.",
    }


def main(task):
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(revision == os.environ["VERIFIED_SHA"], "Moved release tag")
    prefix = "ghcr.io/" + os.environ["GITHUB_REPOSITORY_OWNER"].lower() + "/opendrp"
    version = os.environ["OPENDRP_VERSION"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Invalid version")
    for name in IMAGES:
        index = OCI["CHECK"]["ROOT"] / (name + ".json")
        require(json.loads(index.read_bytes())["version"] == version, "Wrong inventory version")
    if task == "publish":
        digests = publish(Path(os.environ["RUNNER_TEMP"]) / "sets", revision, prefix, version)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf8") as out:
            print("digests=" + json.dumps(digests, sort_keys=True), file=out)
            print("prefix=" + prefix, file=out)
        return
    digests = json.loads(os.environ["SCANNED_DIGESTS"])
    require(digests == json.loads(os.environ["PUBLISHED_DIGESTS"]), "Scanned set changed")
    if task == "smoke":
        read_back(digests, revision, prefix)
    elif task == "manifest":
        data = manifest(digests, revision, prefix, version)
        path = Path("image-delivery.json")
        path.write_bytes((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())
        Path("SHA256SUMS").write_text(hashlib.sha256(path.read_bytes()).hexdigest()
                                     + "  image-delivery.json\n", encoding="ascii")
    else:
        raise ValueError("Unknown release operation")


if __name__ == "__main__":
    main(sys.argv[1])
