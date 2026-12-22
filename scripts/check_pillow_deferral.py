"""Fail closed on the temporary OpenDRP 0.12.1 runtime audit exception."""

import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import urlopen

BACKEND = Path(__file__).resolve().parents[1] / "backend"
CVE = "CVE-2026-137940"
GHSA = "GHSA-rr9w-vmjp-9cg9"
DEADLINE = datetime(2027, 1, 3, tzinfo=UTC)


def eligible(lock, raw, filtered=None):
    if lock.resolve() != BACKEND / "requirements.txt":
        return False
    app = (BACKEND / "app/__init__.py").read_text(encoding="utf-8")
    versions = re.findall(r"(?m)^[ \t]*__version__\b[^\n]*", app)
    if versions != ['__version__ = "0.12.1"']:
        return False
    pins = [s.strip() for s in lock.read_text().splitlines() if re.match(r"(?i)^\s*pillow\b", s)]
    if pins != ["pillow==13.0.0 \\"]:
        return False

    deps = raw["dependencies"]
    matches = [dep for dep in deps if dep["name"] == "pillow"]
    if any("skip_reason" in dep for dep in deps):
        return False
    if len(matches) != 1 or matches[0]["version"] != "13.0.0":
        return False
    findings = matches[0]["vulns"]
    if len(findings) != 1 or any(d["vulns"] != [] for d in deps if d is not matches[0]):
        return False
    finding = findings[0]
    if finding["id"] != CVE or finding["aliases"] != [GHSA] or finding["fix_versions"] != []:
        return False
    if filtered is not None:
        expected = [dict(dep, vulns=[]) for dep in deps]
        if filtered["dependencies"] != expected:
            return False

    # A new PyPI release or changed advisory requires review even if pip-audit is cached.
    if datetime.now(UTC) >= DEADLINE:
        return False
    with urlopen("https://pypi.org/pypi/pillow/json", timeout=15) as response:
        data = json.load(response)
    advisories = data["vulnerabilities"]
    return (
        data["info"]["name"].lower() == "pillow"
        and data["info"]["version"] == "13.0.0"
        and bool(data["releases"]["13.0.0"])
        and "13.1.0" not in data["releases"]
        and len(advisories) == 1
        and advisories[0]["id"] == GHSA
        and advisories[0]["aliases"] == [CVE]
        and advisories[0]["fixed_in"] == []
        and advisories[0]["withdrawn"] is None
        and datetime.now(UTC) < DEADLINE
    )


if __name__ == "__main__":
    reports = [json.loads(Path(p).read_text()) for p in sys.argv[2:]]
    if not all(isinstance(r, dict) for r in reports):
        sys.exit(1)
    sys.exit(0 if eligible(Path(sys.argv[1]), *reports) else 1)
