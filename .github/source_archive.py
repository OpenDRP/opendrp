"""Assemble or verify the common source layer outside all Docker contexts."""
import argparse
import concurrent.futures
import hashlib
import http.client
from pathlib import Path
import runpy
import sys
import tempfile
import time
import urllib.error
from urllib.parse import urlsplit

PACK = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/pack_image_sources.py"))
# Update only after reviewing the new source groups and reproducing the ZIP.
SOURCE_SHA = "c53d28eedd66ba903bf64f99e969623a638a223a0a1768a63cce88eb24b1487d"
ATTEMPTS = 5


def fetch(name, url, digest, folder):
    host = urlsplit(url).hostname
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with tempfile.TemporaryDirectory(dir=folder) as scratch:
                PACK["BUNDLE"]["verify_sources"](
                    {"sources": ["file"]}, {"file": [[name, url, digest]]}, Path(scratch), True
                )
                (Path(scratch) / name).rename(folder / name)
            return
        except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead) as exc:
            code = getattr(exc, "code", None)
            reason = type(getattr(exc, "reason", exc)).__name__
            message = f"{name} ({host}) attempt {attempt}/{ATTEMPTS}: {reason}"
            if code is not None:
                message += f" HTTP {code}"
            print(message, file=sys.stderr, flush=True)
            if attempt == ATTEMPTS or (code is not None and code not in (408, 429) and code < 500):
                raise RuntimeError(f"Source unavailable: {name} ({host})") from None
            time.sleep(2 ** attempt)


def prepare(dest, *, verify=False):
    files = PACK["inventory"]()
    if not verify:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as workers:
                futures = [workers.submit(fetch, name, url, digest, folder)
                           for name, (url, digest) in files.items()]
                for future in concurrent.futures.as_completed(futures):
                    future.result()
            PACK["pack"](dest, folder, files)
    with dest.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != SOURCE_SHA:
            raise ValueError("Unreviewed source archive")
    if verify:
        PACK["verify"](dest, files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    prepare(args.archive, verify=args.verify)
