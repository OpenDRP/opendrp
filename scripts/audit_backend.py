"""Run every backend audit and reject missing or incomplete pip-audit results."""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
LOCKS = ("requirements.txt", "requirements-dev.txt", "requirements-build.txt")


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(lock: Path) -> dict[str, str]:
    """Read the project's hash-locked format, including the dev runtime import."""
    expected: dict[str, str] = {}
    for line in lock.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "--hash=")):
            continue
        if line == "-r requirements.txt" and lock.name == "requirements-dev.txt":
            expected.update(pins(lock.with_name("requirements.txt")))
            continue
        match = re.fullmatch(r"([\w.-]+)==([\w.+!-]+)(?:\s+\\)?", line)
        if not match or canonical(match[1]) in expected:
            raise ValueError(f"Unexpected or duplicate pin in {lock.name}")
        expected[canonical(match[1])] = match[2]
    if not expected:
        raise ValueError(f"No dependencies in {lock.name}")
    return expected


def verify(lock: Path, raw: str) -> None:
    remaining = pins(lock)
    report = json.loads(raw)
    if not isinstance(report, dict) or not isinstance(report.get("dependencies"), list):
        raise ValueError("Invalid pip-audit report")
    for dep in report["dependencies"]:
        if not isinstance(dep, dict) or not isinstance(dep.get("name"), str):
            raise ValueError("Malformed dependency")
        name = canonical(dep["name"])
        if "skip_reason" in dep or dep.get("vulns") != []:
            raise ValueError(f"Skipped, incomplete or vulnerable dependency: {name}")
        if name not in remaining or remaining.pop(name) != dep.get("version"):
            raise ValueError(f"Unexpected dependency or version: {name}")
    if remaining:
        raise ValueError(f"Missing audit results: {', '.join(sorted(remaining))}")


def main() -> int:
    failed = False
    with tempfile.TemporaryDirectory() as directory:
        for name in LOCKS:
            lock = BACKEND / name
            report = Path(directory) / f"{name}.json"
            print(f"Auditing backend/{name}", flush=True)
            try:
                # pip can omit preinstalled packages from its resolution report.
                # Check resolution independently and audit every hashed pin.
                resolution = subprocess.run([
                    sys.executable, "-m", "pip", "install", "--dry-run",
                    "--ignore-installed", "--require-hashes", "-r", str(lock),
                ], check=False)
                if resolution.returncode:
                    failed = True
                    print(f"{name}: resolution exited {resolution.returncode}", file=sys.stderr)
                # Direct audit mode reads only top-level pins from each input.
                included = ["-r", str(BACKEND / "requirements.txt")] if name == "requirements-dev.txt" else []
                result = subprocess.run([
                    "pip-audit", "--strict", "--require-hashes", "--disable-pip",
                    "--requirement", str(lock), *included,
                    "--format", "json", "--output", str(report),
                ], check=False)
                if result.returncode:
                    failed = True
                    print(f"{name}: pip-audit exited {result.returncode}", file=sys.stderr)
                raw = report.read_text(encoding="utf-8")
                print(raw, flush=True)
                verify(lock, raw)
            except (OSError, ValueError) as exc:
                failed = True
                print(f"{name}: {exc}", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
