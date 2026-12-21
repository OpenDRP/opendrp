"""Assemble the reviewed common source layer outside all Docker contexts."""
import concurrent.futures
import hashlib
from pathlib import Path
import runpy
import sys
import tempfile
import time
import urllib.error

PACK = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/pack_image_sources.py"))
# Update only after reviewing the new source groups and reproducing the ZIP.
SOURCE_SHA = "e61add01c1eb718477f341d00280b6424a0c3acf21f9a130445537407bae84cf"


def prepare(dest):
    files = PACK["inventory"]()
    with tempfile.TemporaryDirectory() as tmp:
        def fetch(name):
            for attempt in range(3):
                try:
                    with tempfile.TemporaryDirectory(dir=tmp) as scratch:
                        url, digest = files[name]
                        PACK["BUNDLE"]["verify_sources"](
                            {"sources": ["file"]}, {"file": [[name, url, digest]]}, Path(scratch), True
                        )
                        (Path(scratch) / name).rename(Path(tmp) / name)
                    return
                except (urllib.error.URLError, TimeoutError):
                    if attempt == 2:
                        raise
                    time.sleep(2 ** attempt)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as workers:
            list(workers.map(fetch, files))
        PACK["pack"](dest, Path(tmp), files)
    with dest.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != SOURCE_SHA:
            raise ValueError("Unreviewed source archive")


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
