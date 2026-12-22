#!/usr/bin/env python3
"""Reject changes that break the single export, scan and promotion chain."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

_RELEASE = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
_SCAN = "${{ fromJSON(needs.publish-candidates.outputs.digests)[matrix.image] }}"
_PUBLISHED = "PUBLISHED_DIGESTS: ${{ needs.publish-candidates.outputs.digests }}"
_SCANNED = "SCANNED_DIGESTS: ${{ needs.smoke-published-images.outputs.digests }}"
_CI = "python scripts/release_set.py ci"
_ROLLBACK = 'REQUIRE_MIGRATION_PROOF: "1"'
_JOBS = {
    "verify-version": None,
    "build-and-push": "verify-version",
    "publish-candidates": "[verify-version, build-and-push]",
    "scan": "publish-candidates",
    "smoke-published-images": "[verify-version, build-and-push, publish-candidates, scan]",
    "promote": "[verify-version, publish-candidates, smoke-published-images]",
    "release": "[verify-version, publish-candidates, smoke-published-images, promote]",
}


def validate_release_order(source: str) -> list[str]:
    """Require the reviewed job graph and exact digest handoffs in block YAML."""
    failures = []
    text = "\n".join(line.rstrip() for line in source.splitlines()
                     if line.strip() and not line.lstrip().startswith("#"))
    if text.count("\njobs:\n") != 1:
        return ["Expected one release jobs map"]
    header, jobs = text.split("\njobs:\n")
    if "pull_request" in header or "packages:" in header or "contents: write" in header:
        failures.append("Unexpected release trigger or default permissions")
    names = re.findall(r"^  ([\w-]+):$", jobs, re.M)
    if sorted(names) != sorted(_JOBS):
        return ["Unexpected or missing release jobs"]
    blocks = dict(zip(names, re.split(r"^  [\w-]+:$", jobs, flags=re.M)[1:]))
    forbidden = (r"docker/(?:build-push|bake)-action|docker\s+(?:image\s+)?push\b|imagetools\s+create"
                 r"|regctl\s+image\s+copy|(?:--push|type=registry)\b|:latest\b|docker\s+build"
                 r"|\|\||--build\b|continue-on-error:|push:\s*true|: +(?:false|true) *&&")
    for job, needs in _JOBS.items():
        block = blocks[job]
        if re.findall(r"^    needs: (.*)$", block, re.M) != ([needs] if needs else []):
            failures.append(f"{job}: wrong prerequisites")
        if re.search(forbidden, re.sub(r"^ +ref: .*", "", block, flags=re.M)):
            failures.append(f"{job}: unexpected build, direct publication or bypass")
        if block.count("packages: write") != int(job in {"publish-candidates", "promote"}):
            failures.append(f"{job}: wrong registry permissions")
        if block.count("contents: write") != int(job == "release"):
            failures.append(f"{job}: wrong release permissions")
        conditions = re.findall(r"^\s*(?:- )?if: (.*)$", block, re.M)
        if conditions != (["failure()", "always()"] if job == "smoke-published-images" else []):
            failures.append(f"{job}: conditional gate")
        if job != "scan" and job != "verify-version" and 'test "$(git rev-parse HEAD)"' not in block:
            failures.append(f"{job}: missing checkout identity check")
        if job in ("verify-version", "publish-candidates") and block.count(_ROLLBACK) != 1:
            failures.append(f"{job}: missing migration proof")
    if blocks["smoke-published-images"].count("--no-build --pull never") != 2:
        failures.append("Both smoke launches must use only the scanned images")
    if blocks["build-and-push"].count("uses: actions/upload-artifact@") != 1:
        failures.append("Expected exactly one verified artifact per matrix entry")
    for job, count in (("build-and-push", 2), ("publish-candidates", 3), ("scan", 1), ("promote", 2)):
        block = blocks[job]
        if len(re.findall(r"^\s+(?:- )?run:", block, re.M)) != count:
            failures.append(f"{job}: unexpected shell step")
    for job, command in (
        ("publish-candidates", "python .github/delivery.py publish"),
        ("promote", "python scripts/release_set.py promote"),
        ("smoke-published-images", "run: python .github/delivery.py smoke"),
        ("release", "python .github/delivery.py manifest"),
    ):
        if [line.strip() for line in blocks[job].splitlines() if command in line] != [command]:
            failures.append(f"{job}: missing or modified gate command")
    requirements = {
        "verify-version": [
            _CI, "python scripts/check_version_consistency.py",
            'python .github/source_archive.py "$RUNNER_TEMP/sources.zip"',
            "name: image-sources", "path: ${{ runner.temp }}/sources.zip",
        ],
        "build-and-push": [
            "name: image-sources", "path: ${{ runner.temp }}/input",
            "OPENDRP_SOURCE_ARCHIVE: ${{ runner.temp }}/input/sources.zip",
            'run: bash .github/build_candidate.sh "${{ matrix.context }}" "${{ matrix.dockerfile }}" '
            '"$RUNNER_TEMP/export" "${{ matrix.image }}" retain',
            "name: oci-${{ matrix.image }}", "path: ${{ runner.temp }}/export/",
        ],
        "publish-candidates": [
            "pattern: oci-*", "path: ${{ runner.temp }}/sets", "bash .github/install_regctl.sh",
            _ROLLBACK, _CI + "\n          python .github/delivery.py publish",
        ],
        "scan": [
            "image: [backend, frontend, connector-core, connector-dnstwist]",
            "uses: aquasecurity/trivy-action@", "image-ref: ${{ needs.publish-candidates.outputs.prefix }}/"
            "${{ matrix.image }}@" + _SCAN, 'exit-code: "1"', "severity: HIGH,CRITICAL",
            "DIGEST: " + _SCAN, '''"$DIGEST" > "${{ matrix.image }}.digest"''',
            "name: scanned-${{ matrix.image }}", "path: ${{ matrix.image }}.digest",
        ],
        "smoke-published-images": [
            "pattern: scanned-*", _PUBLISHED, "python scripts/release_set.py prepare",
            "docker-compose.yml:scanned.json", "SCANNED_DIGESTS: ${{ steps.prepare.outputs.digests }}",
            "run: python .github/delivery.py smoke", "docker pull", "docker compose up",
            "--no-build --pull never", "connector-core connector-phishing-dnstwist",
        ],
        "promote": [_PUBLISHED, _SCANNED, "REQUIRE_MIGRATION_PROOF=1 " + _CI,
                    "python scripts/release_set.py promote"],
        "release": [_SCANNED, _PUBLISHED, "python .github/delivery.py manifest",
                    "sha256sum --check SHA256SUMS", "gh release create", "--verify-tag image-delivery.json SHA256SUMS"],
    }
    for job, fragments in requirements.items():
        remaining = blocks[job]
        for fragment in fragments:
            if fragment not in remaining:
                failures.append(f"{job}: missing or out of order: {fragment}")
                break
            remaining = remaining.split(fragment, 1)[1]
    for marker in (".github/build_candidate.sh", "aquasecurity/trivy-action@", "image-ref:",
                   "delivery.py publish", "delivery.py smoke", "release_set.py prepare",
                   "release_set.py promote", "gh release create"):
        if jobs.count(marker) != 1:
            failures.append(f"Expected exactly one {marker}")
    if "docker/login-action" in blocks["build-and-push"]:
        failures.append("Local export must not log in to the registry")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail when a release tag is created before the image scan."
    )
    parser.add_argument(
        "workflow",
        nargs="?",
        default=str(_RELEASE),
        help="workflow file to check (defaults to the release workflow)",
    )
    args = parser.parse_args(argv)

    path = Path(args.workflow)
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return 2

    failures = validate_release_order(source)
    if failures:
        for failure in failures:
            print(f"{path}: {failure}", file=sys.stderr)
        return 1

    print(f"{path}: the release tags are created from the scanned digest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
