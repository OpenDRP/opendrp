"""Compare built browser notices with the reviewed nginx inventory."""
import hashlib
import json
from pathlib import Path
import sys


def check(root):
    repo = Path(__file__).resolve().parents[1]
    files = json.loads((repo / "backend/distribution/frontend.json").read_bytes())["files"]
    for name in ("index.html", "LICENSE.txt", "THIRD_PARTY_NOTICES.txt"):
        path = root / "licenses" / name
        data = path.read_bytes()
        if not data.strip() or hashlib.sha256(data).hexdigest() != files["usr/share/nginx/html/licenses/" + name]:
            raise ValueError(f"Missing or changed frontend notices: {name}")
        if name == "LICENSE.txt" and data != (repo / "LICENSE").read_bytes():
            raise ValueError("Frontend LICENSE differs from the root")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
