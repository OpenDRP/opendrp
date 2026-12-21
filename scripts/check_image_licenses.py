"""Verify a single-platform docker image save archive against the reviewed kit.

Run with Python 3.12. Pass --sources DIR --delivery before external transfer.
Only inspect local Linux amd64 archives. Never execute or unpack image code.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import runpy
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1] / "backend" / "distribution"
BUNDLE = runpy.run_path(str(ROOT / "bundle.py"))
PREFIX = "usr/share/doc/opendrp/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(archive, descriptor):
    digest = descriptor["digest"]
    data = archive.extractfile("blobs/" + digest.replace(":", "/")).read()
    if digest != "sha256:" + sha(data) or len(data) != descriptor["size"]:
        raise ValueError(f"Invalid OCI blob {digest}")
    return data


def check_history(index, seen):
    """Compare all distributed versions, even if later replaced or hidden."""
    for path, previous in index.get("lower", {}).items():
        if seen.get(path) != {index["files"][path], *previous}:
            raise ValueError(f"Unexpected layer history for {path}")
    removed = index.get("removed", {})
    for path, digest in removed.items():
        if seen.get(path) != {digest}:
            raise ValueError(f"Unexpected removed library: {path}")
    for path in seen.keys() - removed.keys():
        hashes = seen[path]
        if path not in index.get("lower", {}) and hashes != {index["files"][path]}:
            raise ValueError(f"Unreviewed lower-layer file: {path}")


def overlay(archive, manifest, wanted, index, *, layer_path=None):
    # Check superseded copies too, including metadata and notices outside
    # the native dependency groups. The final view alone can hide bad bytes.
    watched = set(index["files"]) | set(index.get("removed", {}))
    seen = {}
    live = {}
    for layer in manifest["layers"]:
        updates = {}
        stream = (tarfile.open(layer_path(layer), mode="r|*") if layer_path
                  else tarfile.open(fileobj=io.BytesIO(blob(archive, layer)), mode="r|*"))
        with stream as files:
            for item in files:
                name = PurePosixPath(item.name)
                if name.is_absolute() or ".." in name.parts:
                    raise ValueError(f"Invalid member {name}")
                if name.name.startswith(".wh."):
                    opaque = name.name == ".wh..wh..opq"
                    removed = name.parent if opaque else name.with_name(name.name[4:])
                    live = {k: v for k, v in live.items() if not PurePosixPath(k).is_relative_to(removed)}
                    continue
                key = name.as_posix()
                if (item.isfile() and "/site-packages/" in key and key.endswith(".dist-info/METADATA")
                        and key not in wanted):
                    raise ValueError(f"Unreviewed Python distribution: {key}")
                if item.isfile() and key not in watched and (
                    ".libs/" in key and ".so" in name.name
                    or key.startswith("usr/lib/nginx/modules/") and key.endswith(".so")
                    or "/site-packages/" in key and (key.endswith((".exe", ".so")) or ".so." in name.name)
                ):
                    raise ValueError(f"Unreviewed native object: {key}")
                if key in watched or key in wanted or key.startswith(PREFIX):
                    if item.isfile():
                        updates[key] = hashlib.file_digest(files.extractfile(item), "sha256").hexdigest()
                        if key.startswith(PREFIX) and updates[key] != wanted.get(key):
                            raise ValueError(f"Unexpected kit content in layer: {key}")
                        if key in watched:
                            seen.setdefault(key, set()).add(updates[key])
                    elif not item.isdir():
                        updates[key] = None
        live.update(updates)
    if set(index.get("removed", {})) & live.keys():
        raise ValueError("Removed library reappeared in the final filesystem")
    check_history(index, seen)
    return live


def expected(image, catalog, pool):
    index = json.loads((ROOT / f"{image}.json").read_bytes())
    hashes = dict(index["files"])
    kit = {}
    for name, digest in catalog["texts"].items():
        if not BUNDLE["applies"](name, image):
            continue
        kit[name] = digest
    kit["bundle.py"] = sha((ROOT / "bundle.py").read_bytes())
    kit["image.json"] = catalog["images"][image]
    subset = {key: pool[key] for key in index["sources"]}
    kit["sources.json"] = sha((json.dumps(subset, sort_keys=True, indent=2) + "\n").encode())
    sums = "".join(f"{kit[key]}  {key}\n" for key in sorted(kit, key=PurePosixPath))
    kit["SHA256SUMS"] = sha(sums.encode())
    hashes.update({PREFIX + name: value for name, value in kit.items()})
    return hashes, index


def check(image, path, sources, delivery):
    catalog, pool = BUNDLE["verify_inputs"]()
    wanted, index = expected(image, catalog, pool)
    with tarfile.open(path) as archive:
        entries = json.load(archive.extractfile("index.json"))["manifests"]
        if len(entries) != 1:
            raise ValueError("Save exactly one platform and one image")
        manifest = json.loads(blob(archive, entries[0]))
        config = json.loads(blob(archive, manifest["config"]))
        if (config["os"], config["architecture"]) != ("linux", "amd64"):
            raise ValueError("Expected linux/amd64")
        live = overlay(archive, manifest, wanted, index)
        for name, digest in wanted.items():
            if live.get(name) != digest:
                raise ValueError(f"{image} missing or changed: {name}")
        if live.keys() - wanted.keys():
            raise ValueError(f"{image} has unexpected kit files")
    if sources:
        BUNDLE["verify_sources"](index, pool, sources, False)
    print(image, entries[0]["digest"], len(wanted), "verified paths,", len(index["blocked"]), "open groups")
    if delivery:
        BUNDLE["ready"](index)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", choices=BUNDLE["IMAGES"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sources", type=Path)
    parser.add_argument("--delivery", action="store_true")
    args = parser.parse_args()
    if args.delivery and not args.sources:
        parser.error("--delivery requires --sources DIR")
    try:
        check(args.image, args.archive, args.sources, args.delivery)
    except (KeyError, ValueError, OSError, tarfile.TarError) as exc:
        sys.exit(f"Image check failed: {exc}")
