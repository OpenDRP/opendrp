"""Mutations of the shipped release workflow must fail before publication."""
from pathlib import Path
import runpy

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check_release_publish_order.py"
if not SCRIPT.is_file():
    pytest.skip("Requires the full release checkout", allow_module_level=True)
gate = runpy.run_path(str(SCRIPT))["validate_release_order"]
source = (ROOT / ".github/workflows/release.yml").read_text("utf8")


def test_shipped_release_workflow_publishes_only_after_the_scan():
    assert gate(source) == []


@pytest.mark.parametrize(("before", "after"), [
    ("build-and-push:", "other-job:"),
    ("needs: verify-version", "needs: []"),
    ("needs: [verify-version, build-and-push]", "needs: verify-version"),
    ('REQUIRE_MIGRATION_PROOF: "1"', 'REQUIRE_MIGRATION_PROOF: "0"'),
    ("bash .github/build_candidate.sh", "docker/build-push-action@bad"),
    (" retain", ""),
    ("OPENDRP_SOURCE_ARCHIVE:", "SKIP_ARCHIVE:"),
    ("python .github/source_archive.py", "echo"),

    ("pattern: oci-*", "pattern: *"),
    ("python .github/delivery.py publish", "docker push image:latest"),
    ("python .github/delivery.py publish", "python .github/delivery.py publish || true"),
    ("python .github/delivery.py smoke", "echo skipped"),
    ("--no-build --pull never", "--build"),
    ("aquasecurity/trivy-action@", "other/scan@"),
    ("@${{ fromJSON", ":latest # ${{ fromJSON"),
    ("@${{ fromJSON(needs.publish-candidates.outputs.digests)[matrix.image] }}", ":0.12.0-candidate"),
    ('exit-code: "1"', 'exit-code: "0"'),
    ("severity: HIGH,CRITICAL", "severity: CRITICAL"),
    ("name: scanned-", "name: not-scanned-"),
    ("pattern: scanned-*", "pattern: *"),
    ("python scripts/release_set.py prepare", "true"),
    ("python scripts/release_set.py promote", "docker buildx imagetools create --tag example:latest"),
    ("publish-candidates, smoke-published-images]", "publish-candidates]"),
    ("smoke-published-images, promote]", "smoke-published-images]"),
    ("python .github/delivery.py manifest", "true"),
    ("--verify-tag image-delivery.json SHA256SUMS", "--verify-tag"),
    ("packages: read", "packages: write"),
    ("id: transfer", "id: transfer\n        if: false"),
    ("id: transfer", "id: transfer\n        continue-on-error: true"),
    ("PUBLISHED_DIGESTS:", "OTHER:"),
    ("REQUIRE_MIGRATION_PROOF=1", "IGNORE=1"),
])
def test_release_order_mutation(before, after):
    assert before in source
    assert gate(source.replace(before, after, 1))


@pytest.mark.parametrize("extra", [
    "run: docker push ghcr.io/opendrp/opendrp/backend:latest",
    "run: docker buildx build --push .",
    "run: bash .github/build_candidate.sh . Dockerfile tmp backend",
    "run: python scripts/release_set.py promote",
    "run: regctl image copy foo bar",
    "uses: docker/build-push-action@bad",
    "uses: aquasecurity/trivy-action@bad",
])
def test_no_second_build_or_alternate_publication(extra):
    assert gate(source.replace("    steps:", f"    steps:\n      - {extra}", 1))


def test_scan_must_precede_handoff():
    parts = source.split("      - name: Scan the candidate digest")
    assert len(parts) == 2
    scan, handoff = parts[1].split("      - name: Record only the digest that passed Trivy")
    assert gate(parts[0] + handoff + scan)
