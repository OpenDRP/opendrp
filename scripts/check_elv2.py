#!/usr/bin/env python3
"""Verify the canonical ELv2 file and any staged copies without Git or network access.

Reviewed against https://www.elastic.co/licensing/elastic-license and
https://spdx.org/licenses/Elastic-2.0.html. The generic text comes from
https://github.com/elastic/elasticsearch/blob/a92a647b9f17d1bddf5c707490a19482c273eda3/licenses/ELASTIC-LICENSE-2.0.txt
Keep the original UTF-8 bytes, LF line endings and final newline.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

SPDX_ID = "Elastic-2.0"
SHA256 = "48255018b41fc0e965b1115af7e6779bc218bb8a6747d561da800d5022622aa2"
LICENCE = Path(__file__).resolve().parents[1] / "LICENSE"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("copies", nargs="*", type=Path, help="additional files to compare")
    args = parser.parse_args()
    for path in (LICENCE, *args.copies):
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            print(f"{SPDX_ID}: {path}: {exc}", file=sys.stderr)
            return 1
        if digest != SHA256:
            print(f"{SPDX_ID}: {path}: expected SHA-256 {SHA256}, got {digest}", file=sys.stderr)
            return 1
    print(f"{SPDX_ID} verified (SHA-256 {SHA256}, {len(args.copies)} additional copies)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
