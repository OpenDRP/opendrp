"""Enforce per-module coverage thresholds for critical backend boundaries.

pytest-cov's ``--cov-fail-under`` applies to the combined report. This small
CI gate closes that loophole by reading the JSON report and checking every
required source file independently.

The runs measure the whole ``app`` package: ``--cov-args`` prints the one
``--cov=app`` flag CI and the Makefile substitute, instead of each carrying a
second copy of the flag list. It used to print one dotted ``--cov=app.<module>``
per gated module — the spelling `pytest-cov` documents — but resolving such a name
imports the module chain before ``conftest`` loads, and on the Windows development
venv that aborts the run inside ``bcrypt``
(``PyO3 modules … may only be initialized once per interpreter process``) before a
single test executes. Measuring the package costs nothing here and is stronger:
the report holds every file, so a module cannot be gated without being measured.
That missing-measurement failure — a job reporting a module absent while the
coverage it asked about was fine — is what the dotted list existed to prevent, and
the package flag prevents it by construction.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


# Keep thresholds explicit, reviewable, and focused on real security boundaries.
# The aggregate gate (70%) remains in CI; these 12 per-module gates ensure a
# strong aggregate score cannot hide a weak authentication, SSRF, crypto,
# ingestion, or alert-delivery boundary.
THRESHOLDS: dict[str, float] = {
    "app/core/security.py": 75.0,
    "app/core/crypto.py": 75.0,
    "app/core/outbound.py": 85.0,
    "app/core/artifact_path.py": 85.0,
    "app/core/request_rate_limit.py": 80.0,
    "app/api/deps.py": 85.0,
    "app/api/v1/routers/auth.py": 85.0,
    "app/api/v1/routers/auth_common.py": 80.0,
    "app/api/v1/routers/auth_mfa.py": 80.0,
    "app/api/v1/routers/auth_oidc.py": 75.0,
    "app/api/v1/routers/auth_sessions.py": 80.0,
    "app/services/oidc_service.py": 75.0,
    "app/services/connector_credentials.py": 80.0,
    "app/services/ingestion_service.py": 85.0,
    "app/services/alert_service.py": 85.0,
    "app/services/alert_delivery_service.py": 85.0,
}


def _normalized_files(report: dict) -> dict[str, dict]:
    files = report.get("files")
    if not isinstance(files, dict):
        raise ValueError("coverage report does not contain a 'files' object")
    return {
        str(Path(name).as_posix()).lstrip("./"): data
        for name, data in files.items()
        if isinstance(data, dict)
    }


def check_report(report_path: Path) -> list[str]:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    files = _normalized_files(report)
    failures: list[str] = []
    for module, threshold in THRESHOLDS.items():
        data = files.get(module)
        if data is None:
            failures.append(f"{module}: missing from coverage report")
            continue
        summary = data.get("summary")
        percent = summary.get("percent_covered") if isinstance(summary, dict) else None
        if not isinstance(percent, (int, float)):
            failures.append(f"{module}: missing percent_covered")
            continue
        if percent < threshold:
            failures.append(f"{module}: {percent:.2f}% < required {threshold:.2f}%")
    return failures


def main(argv: list[str]) -> int:
    if argv == ["--cov-args"]:
        # What a run needs to measure every module this gate checks: the package
        # they all live in. Printed for a shell to substitute, so the runs and this
        # gate cannot drift, and kept to one flag because a dotted
        # `--cov=app.<module>` resolves by import — on the Windows development venv
        # that import aborts inside `bcrypt`'s PyO3 init before `conftest` loads.
        # The report measured over `app` holds the same files, and every threshold
        # below is still read per file.
        print("--cov=app")
        return 0
    if len(argv) != 1:
        print(
            "usage: python scripts/check_critical_coverage.py [--cov-args] "
            "COVERAGE_JSON"
        )
        return 2
    report_path = Path(argv[0])
    if not report_path.is_file():
        print(f"critical coverage gate: FAILED — report not found: {report_path}")
        return 2
    try:
        failures = check_report(report_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"critical coverage gate: FAILED — cannot read report: {exc}")
        return 2
    if failures:
        print("critical coverage gate: FAILED")
        for failure in failures:
            print(f"  {failure}")
        return 1
    print("critical coverage gate: OK — all required modules meet thresholds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
