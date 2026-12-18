"""Release conditions and registry operations, isolated from GitHub and Docker."""
import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("release_set", ROOT / "scripts/release_set.py")
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
SHA = "a" * 40
DIGESTS = {"backend": "sha256:" + "1" * 64, "frontend": "sha256:" + "2" * 64}


@pytest.mark.parametrize("defect", ["stale", "pr", "missing", "pending", "failed", "skipped", "old", None])
def test_main_gate(monkeypatch, defect):
    ci = {"event": "push", "head_sha": SHA, "head_branch": "main", "status": "completed", "conclusion": "success", "id": 7}
    if defect == "pr":
        ci["event"] = "pull_request"
    if defect == "pending":
        ci["status"] = "in_progress"
    if defect == "failed":
        ci["conclusion"] = "failure"
    jobs = [{"name": "ci-required", "conclusion": "skipped" if defect == "skipped" else "success"}]

    def api(path):
        if path == "commits/main":
            return {"sha": "b" * 40 if defect == "stale" else SHA}
        if path.startswith("actions/workflows/ci.yml/runs?"):
            assert f"head_sha={SHA}" in path
            return {"workflow_runs": [] if defect == "missing" else [ci]}
        assert path.startswith("actions/runs/7/jobs?")
        return {"jobs": [] if defect == "old" else jobs}

    monkeypatch.setattr(gate, "api", api)
    if defect is None:
        gate.require_ci(SHA)
        monkeypatch.setenv("REQUIRE_MIGRATION_PROOF", "1")
        for status in (None, "failure", "skipped"):
            if status:
                jobs.append({"name": "migration-rollback", "conclusion": status})
            with pytest.raises(ValueError, match="migration"):
                gate.require_ci(SHA)
            if status:
                jobs.pop()
        jobs.append({"name": "migration-rollback", "conclusion": "success"})
        gate.require_ci(SHA)
    else:
        with pytest.raises(ValueError):
            gate.require_ci(SHA)


def test_require_exact_set_and_version():
    gate.check_set(list(DIGESTS), DIGESTS)
    for invalid in [{}, {**DIGESTS, "backend": "latest"}, {**DIGESTS, "extra": DIGESTS["frontend"]}]:
        with pytest.raises(ValueError):
            gate.check_set(list(DIGESTS), invalid)
    services = {name: {"image": f"test/{name}:1"} for name in DIGESTS}
    services["worker"] = services["backend"]
    config = {"services": services}
    overlay = gate.overlay(config, "test", "1", DIGESTS)["services"]
    assert overlay["worker"] == overlay["backend"] == {"image": f"test/backend@{DIGESTS['backend']}"}
    with pytest.raises(ValueError):
        gate.overlay(config, "test", "2", DIGESTS)
    del services["frontend"]
    with pytest.raises(ValueError):
        gate.overlay(config, "test", "1", DIGESTS)


@pytest.mark.parametrize("broken", [True, False])
def test_promotion_verifies_version_before_latest(monkeypatch, broken):
    calls = []

    def docker(*args):
        assert args[:3] == ("docker", "buildx", "imagetools")
        if args[3] == "create":
            calls.append(args[5])
            name = args[5].split("/")[1].split(":")[0]
            assert args[6] == f"test/{name}@{DIGESTS[name]}"
            return ""
        assert args[3] == "inspect"
        name = args[4].split("/")[1].split(":")[0]
        return "Digest:  " + DIGESTS["backend" if broken else name]

    monkeypatch.setattr(gate, "run", docker)
    if broken:
        with pytest.raises(ValueError, match="Unexpected digest"):
            gate.promote("test", "1", DIGESTS)
        assert not any("latest" in ref for ref in calls)
    else:
        gate.promote("test", "1", DIGESTS)
        assert calls == ["test/backend:1", "test/frontend:1", "test/backend:latest", "test/frontend:latest"]


def test_required_ci_covers_all_jobs():
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    required = ci.pop("ci-required")
    assert required["if"] == "always()"
    assert set(required["needs"]) == set(ci)
    assert "upgrade" in ci
    assert any(step.get("env", {}).get("E2E_MAILPIT_URL") for step in ci["e2e"]["steps"])


def test_registry_writes_wait_for_ci_scan_and_smoke():
    release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    jobs = release["jobs"]
    assert release["concurrency"]["group"] == "release-opendrp"
    assert jobs["build-and-push"]["needs"] == "verify-version"
    check, = [s for s in jobs["verify-version"]["steps"] if s.get("run") == "python scripts/release_set.py ci"]
    assert check["env"]["REQUIRE_MIGRATION_PROOF"] == "1"
    assert "build-and-push" in jobs["smoke-published-images"]["needs"]
    assert "smoke-published-images" in jobs["promote"]["needs"]
    assert "promote" in jobs["release"]["needs"]
    for job in jobs.values():
        assert "if" not in job
        assert not job.get("continue-on-error")
        assert all(not s.get("continue-on-error") for s in job["steps"])


def test_demo_checks_out_the_selected_release():
    steps = yaml.safe_load((ROOT / ".github/workflows/deploy-demo.yml").read_text())["jobs"]["deploy"]["steps"]
    refs = [s["with"]["ref"] for s in steps if s.get("uses", "").startswith("actions/checkout@")]
    assert refs == ["refs/tags/v${{ steps.target.outputs.version }}", "${{ github.sha }}"]
    launch = (ROOT / "scripts/demo/deploy.sh").read_text()
    assert "down -v" not in launch and "prune" not in launch
    assert launch.index("next pull") < launch.index("pg_dump") < launch.index("old down")
    assert launch.index('python3 "$dir/verify.py"') < launch.index('mv -Tf')
