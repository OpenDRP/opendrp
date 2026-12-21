"""Pack or verify the exact source set for all four local Linux images."""
import argparse
import hashlib
from pathlib import Path
import runpy
import shutil
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1] / "backend" / "distribution"
BUNDLE = runpy.run_path(str(ROOT / "bundle.py"))


def inventory():
    _, pool = BUNDLE["verify_inputs"]()
    groups = set()
    for name in BUNDLE["IMAGES"]:
        index = BUNDLE["read"](ROOT / f"{name}.json")
        BUNDLE["ready"](index)
        groups.update(index["sources"])
    if groups != set(pool):
        raise ValueError("Image and source groups differ")
    return BUNDLE["source_files"]({"sources": sorted(groups)}, pool)


def verify(path, files):
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != sorted(files):
            raise ValueError("Wrong, duplicate or missing source files")
        for entry in archive.infolist():
            name = entry.filename
            if entry.external_attr >> 16 != 0o100644 or not entry.file_size:
                raise ValueError(f"Unexpected source entry: {name}")
            with archive.open(entry) as src:
                if hashlib.file_digest(src, "sha256").hexdigest() != files[name][1]:
                    raise ValueError(f"Changed source: {name}")


def pack(path, folder, files):
    inputs = [BUNDLE["checked"](folder, n, files[n][1]) for n in sorted(files)]
    with path.open("xb") as dest, zipfile.ZipFile(dest, "w") as archive:
        for item in inputs:
            entry = zipfile.ZipInfo(item.name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            entry.file_size = item.stat().st_size
            with item.open("rb") as src, archive.open(entry, "w") as out:
                shutil.copyfileobj(src, out, 1024 * 1024)
    verify(path, files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sources", type=Path)
    mode.add_argument("--verify", action="store_true")
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    files = inventory()
    if args.verify:
        verify(args.archive, files)
    else:
        pack(args.archive, args.sources, files)
    print(BUNDLE["digest"](args.archive), args.archive.name, len(files), "verified files")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, zipfile.BadZipFile) as exc:
        sys.exit(f"Source archive check failed: {exc}")
