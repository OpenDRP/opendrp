"""Build and verify the offline OpenDRP image kit with Python 3.12."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import urllib.request

HERE = Path(__file__).resolve().parent
IMAGES = ("backend", "frontend", "connector-core", "connector-dnstwist")
PUBLIC = ("LICENSE", "LICENSING.md", "THIRD_PARTY_NOTICES.md")


# These sets describe the reviewed runtime families in each Linux image.
# A changed package set requires an explicit review of the affected image.
REQUIRED = {
    "backend": {"database", "codecs", "pycares", "cffi", "launchers", "rust"},
    "frontend": {"nginx", "trust", "gcc", "rust"},
    "connector-core": {"launchers"},
    "connector-dnstwist": {"launchers", "pycares", "cffi"},
}


def applies(name, image):
    if name.startswith("alpine/"):
        return image == "frontend"
    if name.startswith("python/"):
        return image != "frontend"
    if name.startswith("extensions/"):
        return image in ("backend", "connector-dnstwist")
    if name.startswith("backend/"):
        return image == "backend"
    return True


def verify_evidence(index, pool, texts):
    """Bind each reviewed family to live files, actual notices and source groups."""
    image = index["image"]
    proofs = index.get("evidence", {})
    if set(proofs) != REQUIRED[image]:
        raise ValueError(f"{image}: unexpected evidence groups {set(proofs) ^ REQUIRED[image]}")
    for name, proof in proofs.items():
        notice = proof["notice"]
        if not proof["coverage"] or not texts.get(notice) or not applies(notice, image):
            raise ValueError(f"{image}/{name}: missing notice or scope")
        if not proof["paths"] or any(not index["files"].get(k) for k in proof["paths"]):
            raise ValueError(f"{image}/{name}: missing runtime file")
        if not proof["sources"] or any(
            key not in index["sources"] or not pool.get(key) for key in proof["sources"]
        ):
            raise ValueError(f"{image}/{name}: missing sources")
    if image == "frontend" and not index.get("lower", {}).get("etc/ssl/certs/ca-certificates.crt"):
        raise ValueError("frontend: missing lower-layer CA bundle")
    removed = index.get("removed", {})
    if image == "frontend" and not removed:
        raise ValueError("frontend: missing removed library inventory")
    if any(k in index["files"] or not h for k, h in removed.items()):
        raise ValueError(f"{image}: invalid removed file")
    for path, previous in index.get("lower", {}).items():
        if not previous or not index["files"].get(path) or index["files"][path] in previous:
            raise ValueError(f"{image}: invalid layer history for {path}")


def digest(path):
    with path.open("rb") as stream:
        value = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
        return value.hexdigest()


def checked(root, name, expected):
    path = root / name
    if (not name or Path(name).is_absolute() or ".." in Path(name).parts
            or not path.resolve().is_relative_to(root.resolve()) or path.is_symlink()
            or not path.is_file() or not path.stat().st_size or digest(path) != expected):
        raise ValueError(f"Missing, unsafe or changed file: {name}")
    return path


def ready(index):
    if index.get("blocked") != []:
        raise ValueError(f"Delivery blocked by unresolved components: {index.get('blocked')}")
    if not index.get("sources") or not index.get("packages") or not index.get("files"):
        raise ValueError("Empty inventory")


def read(path):
    return json.loads(path.read_bytes())


def source_files(index, pool):
    files = {}
    for key in index["sources"]:
        if not pool.get(key):
            raise ValueError(f"Missing source group: {key}")
        for name, url, sha in pool[key]:
            if (Path(name).name != name or "/" in name or "\\" in name or ":" in name
                    or name in ("", ".", "..") or not url.startswith("https://")
                    or files.setdefault(name, (url, sha)) != (url, sha)):
                raise ValueError(f"Invalid source reference: {key}/{name}")
    return files


def write_libyuv(response, output):
    """Gitiles assigns fresh mtimes on every download. Pin a stable USTAR instead."""
    # Bound both representations before parsing. Never extract a remote path.
    limit = 8 * 1024 * 1024
    compressed = response.read(limit + 1)
    if len(compressed) > limit:
        raise ValueError("Oversized libyuv download")
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Oversized libyuv archive")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as source, tarfile.open(
        fileobj=output, mode="w", format=tarfile.USTAR_FORMAT
    ) as target:
        seen = set()
        for member in sorted(source, key=lambda item: item.name):
            name = member.name
            if (member.type not in (tarfile.REGTYPE, tarfile.DIRTYPE)
                    or member.linkname or member.issparse() or (member.isdir() and member.size)
                    or not name or "\\" in name or ":" in name or name in seen
                    or any(part in ("", ".", "..") for part in name.split("/"))
                    or set(member.pax_headers) - {"mtime"}):
                raise ValueError(f"Unexpected libyuv member: {name}")
            seen.add(name)
            member.mtime = 0
            member.pax_headers.clear()
            target.addfile(member, source.extractfile(member) if member.isfile() else None)


def verify_sources(index, pool, folder, fetch):
    for name, (url, sha) in sorted(source_files(index, pool).items()):
        target = folder / name
        if fetch and not target.exists():
            folder.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(target.suffix + ".partial")
            with urllib.request.urlopen(url, timeout=120) as response, tmp.open("xb") as out:
                if name == "libyuv-644251f25.tar":
                    write_libyuv(response, out)
                else:
                    shutil.copyfileobj(response, out)
            checked(folder, tmp.name, sha).rename(target)
        checked(folder, name, sha)


def verify_inputs():
    catalog = read(HERE / "catalog.json")
    if set(catalog["images"]) != set(IMAGES):
        raise ValueError("Image set changed")
    for name, sha in catalog["texts"].items():
        checked(HERE, name, sha)
    for name in PUBLIC:
        checked(HERE.parents[1], name, catalog["texts"][name])
    pool = read(checked(HERE, "sources.json", catalog["pool"]))
    for image in IMAGES:
        index = read(checked(HERE, f"{image}.json", catalog["images"][image]))
        if index["image"] != image or index["version"] != "0.12.2":
            raise ValueError(f"Image version mismatch: {image}")
        verify_evidence(index, pool, catalog["texts"])
        source_files(index, pool)
    return catalog, pool


def install(image, root, output):
    catalog = read(HERE / "catalog.json")
    index_path = checked(HERE, f"{image}.json", catalog["images"][image])
    index = read(index_path)
    pool = read(checked(HERE, "sources.json", catalog["pool"]))
    if index["image"] != image or index["version"] != "0.12.2":
        raise ValueError("Wrong image or release")
    verify_evidence(index, pool, catalog["texts"])
    for path, sha in index["files"].items():
        checked(root, path, sha)
    output.mkdir(parents=True, exist_ok=False)
    for name, sha in catalog["texts"].items():
        if not applies(name, image):
            continue
        dest = output / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(checked(HERE, name, sha), dest)
    shutil.copyfile(index_path, output / "image.json")
    shutil.copyfile(HERE / "bundle.py", output / "bundle.py")
    subset = {name: pool[name] for name in index["sources"]}
    (output / "sources.json").write_text(json.dumps(subset, sort_keys=True, indent=2) + "\n", encoding="utf8")
    sums = [f"{digest(p)}  {p.relative_to(output).as_posix()}\n"
            for p in sorted(output.rglob("*")) if p.is_file()]
    (output / "SHA256SUMS").write_text("".join(sums), encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", choices=IMAGES)
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--sources", type=Path)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--delivery", action="store_true")
    args = parser.parse_args()
    if args.install:
        if not args.output or args.sources or args.fetch or args.delivery:
            parser.error("Installation requires only --install, --root and --output")
        install(args.install, args.root, args.output)
        return
    if (args.fetch or args.delivery) and not args.sources:
        parser.error("--sources DIR required")
    if (HERE / "image.json").exists():
        texts = {}
        for line in (HERE / "SHA256SUMS").read_text("ascii").splitlines():
            sha, name = line.split("  ", 1)
            checked(HERE, name, sha)
            texts[name] = sha
        indexes = [read(HERE / "image.json")]
        pool = read(HERE / "sources.json")
        verify_evidence(indexes[0], pool, texts)
    else:
        _, pool = verify_inputs()
        indexes = [read(HERE / f"{image}.json") for image in IMAGES]
    for index in indexes:
        if args.sources:
            verify_sources(index, pool, args.sources, args.fetch)
        print(index["image"], len(index["packages"]), "records,", len(index["blocked"]), "open groups")
    if args.delivery:
        for index in indexes:
            ready(index)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError) as exc:
        sys.exit(f"Image licensing check failed: {exc}")
