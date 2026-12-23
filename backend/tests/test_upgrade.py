"""Exercise the maintenance sequence without Docker or a live database."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

scripts = Path(__file__).resolve().parents[2] / "scripts"
if not (scripts / "upgrade.py").is_file():
    pytest.skip("upgrade script not mounted", allow_module_level=True)
sys.path.insert(0, str(scripts))
try:
    import upgrade
finally:
    sys.path.pop(0)


class Stack:
    def __init__(self):
        self.calls = []
        self.running = "postgres redis backend frontend celery-beat celery-worker connector-core connector-phishing-dnstwist backup caddy"
        self.configured = self.running
        self.ready = "ok"
        self.previous = "0.11.0"
        self.target = "0.11.1"
        self.version = "0.11.1"
        self.pending = "0"
        self.selections = "0"

    def __call__(self, *args):
        self.calls.append(args)
        if "inspect" in args:
            return self.live_image
        if "ps" in args and "-q" in args:
            return "a" * 64
        if "BACKUP_ONCE=1" in args:
            return "[backup] done: /backups/pre-upgrade/opendrp-20261216T183000Z-v1.dump"
        if "ps" in args:
            return self.running
        if "config" in args:
            services = {s: {"image": f"local/{s}:{self.target}"} for s in self.configured.split()}
            for name in services:
                if name.startswith("addon-"):
                    services[name]["image"] = self.image
            return json.dumps({"services": services})
        if args[-1].endswith("/health"):
            target = any("up" in c for c in self.calls)
            return json.dumps({"version": self.version if target else self.previous, "status": "ok"})
        if args[-1].endswith("/ready"):
            return json.dumps({"status": "ready", "audit_degraded": False,
                               "checks": {"database": "ok", "redis": "ok", "audit": self.ready}})
        if "postgres" in args and "exec" in args:
            if "addon->>'entry'" in args[-1]:
                return self.selections
            if "alert_deliveries" in args[-1]:
                return "0"
            return self.pending if "last_seen_at" in args[-1] else "1700000000"
        return ""


def test_profiles_tls_and_verified_snapshot_before_start():
    stack = Stack()
    upgrade.upgrade(stack, build=True)
    calls = [" ".join(c) for c in stack.calls]
    steps = [" build ", " stop ", "BACKUP_ONCE=1", "verify_restore.sh", " up ", "/ready", "last_seen_at"]
    indices = [next(i for i, c in enumerate(calls) if step in c) for step in steps]
    assert indices == sorted(indices)
    assert "OPENDRP_VERSION=0.11.0" in calls[indices[2]]
    assert "docker-compose.tls.yml" in calls[indices[4]]
    assert any(" up " in c and "connector-phishing-dnstwist" in c and "celery-beat" in c for c in calls)
    assert not any("prune" in c or " down " in c for c in calls)


@pytest.mark.parametrize("field,value", [("version", "0.11.0"), ("ready", "degraded"), ("pending", "2")])
def test_failure_keeps_writers_stopped(field, value):
    stack = Stack()
    setattr(stack, field, value)
    with pytest.raises(upgrade.UpgradeError):
        upgrade.upgrade(stack, wait=0)
    assert "stop" in stack.calls[-1]
    assert "postgres" not in stack.calls[-1]
    if field == "ready":
        assert not any("up" in c and "celery-worker" in c for c in stack.calls)


def test_profile_drift_aborts_before_downtime():
    stack = Stack()
    stack.configured = stack.running.replace("backup", "")
    with pytest.raises(upgrade.UpgradeError):
        upgrade.upgrade(stack)
    assert not any("stop" in c for c in stack.calls)


def test_failed_verification_never_migrates():
    stack = Stack()

    def fail(*args):
        if "/backup-scripts/verify_restore.sh" in args:
            raise upgrade.UpgradeError("verification")
        return stack(*args)

    with pytest.raises(upgrade.UpgradeError):
        upgrade.upgrade(fail)
    assert not any("up" in c for c in stack.calls)


def test_upgrade_verifies_the_exact_snapshot_and_checks_readiness_again():
    stack = Stack()
    upgrade.upgrade(stack)
    snapshot = next(c for c in stack.calls if "BACKUP_ONCE=1" in c)
    assert "BACKUP_DIR=/backups/pre-upgrade" in snapshot
    verify = next(c for c in stack.calls if "/backup-scripts/verify_restore.sh" in c)
    assert verify[-1] == "/backups/pre-upgrade/opendrp-20261216T183000Z-v1.dump"
    assert stack.calls[-1][-1].endswith("/ready")


def test_unfinished_work_blocks_snapshot_and_restart():
    stack = Stack()

    def active(*args):
        if "alert_deliveries" in args[-1]:
            return "1"
        return stack(*args)

    with pytest.raises(upgrade.UpgradeError, match="drain"):
        upgrade.upgrade(active)
    assert not any("BACKUP_ONCE=1" in c or "up" in c for c in stack.calls)


def test_late_readiness_failure_stops_all_writers():
    stack = Stack()

    def late(*args):
        if args[-1].endswith("/ready") and any("up" in c and "celery-worker" in c for c in stack.calls):
            stack.ready = "failed"
        return stack(*args)

    with pytest.raises(upgrade.UpgradeError):
        upgrade.upgrade(late)
    assert "stop" in stack.calls[-1] and "celery-worker" in stack.calls[-1]


def test_backup_permissions_checked_before_downtime():
    stack = Stack()

    def denied(*args):
        if "mktemp /backups/pre-upgrade" in args[-1]:
            raise upgrade.UpgradeError("read-only directory")
        return stack(*args)

    with pytest.raises(upgrade.UpgradeError, match="Cannot write"):
        upgrade.upgrade(denied)
    assert not any("stop" in call or "pull" in call for call in stack.calls)


def test_crossing_the_data_migration_boundary_never_stops_services():
    stack = Stack()

    def before(*args):
        if args[-1].endswith("/health"):
            return json.dumps({"version": "0.10.0", "status": "ok"})
        return stack(*args)

    with pytest.raises(upgrade.UpgradeError, match="one-time data migration"):
        upgrade.upgrade(before)
    assert not any("stop" in args or "pull" in args or "build" in args for args in stack.calls)


def assert_no_changes(stack):
    assert not any(set(call) & {"run", "stop", "build", "pull", "up"} for call in stack.calls)


@pytest.mark.parametrize("previous,target", [
    ("0.10.0", "0.12.0"), ("0.11.1", "0.11.1"), ("0.11.1", "0.11.0"),
    ("0.11.1", "0.12.3"), ("0.11.1", "0.13.0"), ("0.11.1", "0.12.00"),
    ("0.11.1", "latest"),
])
def test_invalid_transition_has_no_side_effects(previous, target):
    stack = Stack()
    stack.previous = previous
    stack.version = stack.target = target
    with pytest.raises(upgrade.UpgradeError):
        upgrade.upgrade(stack)
    assert_no_changes(stack)


@pytest.mark.parametrize("target", ["0.12.0", "0.12.1", "0.12.2"])
@pytest.mark.parametrize("previous", ["0.11.0", "0.11.1"])
def test_platform_only_upgrade(previous, target):
    stack = Stack()
    stack.previous = previous
    stack.version = stack.target = target
    upgrade.upgrade(stack)
    assert any(f"OPENDRP_VERSION={previous}" in call for call in stack.calls)


@pytest.mark.parametrize("previous", ["0.11.0", "0.11.1"])
def test_database_only_selection_blocks_before_backup(previous, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    stack = Stack()
    stack.previous = previous
    stack.version = stack.target = "0.12.0"
    stack.selections = "1"
    with pytest.raises(upgrade.UpgradeError, match="disable.*remove"):
        upgrade.upgrade(stack)
    assert_no_changes(stack)
    assert not (tmp_path / ".opendrp-addons").exists()


@pytest.mark.parametrize("subdir", ["", "urlhaus"])
def test_interrupted_package_precedes_any_compose_call(monkeypatch, tmp_path, subdir):
    monkeypatch.chdir(tmp_path)
    pending = tmp_path / ".opendrp-addons" / subdir / "pending.json"
    (tmp_path / ".opendrp-addons").mkdir(mode=0o700)
    pending.parent.mkdir(mode=0o700, exist_ok=True)
    pending.write_text("{}")
    stack = Stack()
    with pytest.raises(upgrade.UpgradeError, match="interrupted"):
        upgrade.upgrade(stack)
    assert not stack.calls and pending.read_text() == "{}"


@pytest.fixture
def active_package(tmp_path, monkeypatch, request):
    from tests.test_addons import cli, feed_release, policy, release

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(policy, "today", lambda: policy.date(2026, 12, 18))
    slug = getattr(request, "param", "hibp")
    root = tmp_path / cli.PRIVATE
    root.mkdir(mode=0o700)
    directory = tmp_path / cli.private_folder(slug)
    directory.mkdir(mode=0o700, exist_ok=True)
    entry = release() if slug == "hibp" else feed_release(slug)
    record = policy.validate(entry)
    fp = policy.fingerprint(record)
    status = {"fingerprint": fp, "record": record, "enabled": True, "state": "running", "approved": True}

    def bridge(self, action):
        assert action == "status" and self.slug == slug
        return status

    monkeypatch.setattr(upgrade.addons.Host, "bridge", bridge)
    cli.write(directory / "selection.json", {"entry": entry})
    cli.write(root / "compose.json", cli.compose_file(entry))
    approval = {
        "approved_digest": fp, "image_digest": record["image_digest"], "account_ready": True,
        "consent": fp, "entitlement": fp, "platform": policy.CATALOG_PLATFORM,
    }
    if slug in policy.FEEDS:
        (directory / "snapshot").write_bytes(b"sample")
        approval["snapshot_sha256"] = hashlib.sha256(b"sample").hexdigest()
    cli.write(directory / "approval.json", approval)
    cli.write(directory / "runtime.json", {"token": "fixture"})
    stack = Stack()
    stack.image = stack.live_image = entry["image"]
    stack.running += " addon-" + slug
    stack.configured = stack.running
    return stack, directory, status


@pytest.mark.parametrize("active_package", ["hibp", "urlhaus", "openphish", "ransomware-live"], indirect=True)
@pytest.mark.parametrize("running", [True, False])
def test_old_selection_blocks_upgrade_even_without_container(active_package, running):
    stack, directory, _ = active_package
    stack.previous = "0.11.1"
    stack.target = stack.version = "0.12.2"
    selection = directory / "selection.json"
    saved = json.loads(selection.read_bytes())
    entry = saved["entry"]
    entry.update(platform="0.11.0", version="0.1.1" if entry["package"] == "hibp" else "0.1.0")
    next(iter(entry["records"].values())).update(sdk="0.11.1", version=entry["version"])
    selection.write_text(json.dumps(saved))
    root = Path(".opendrp-addons")
    if not running:
        (root / "compose.json").unlink()
        stack.running = stack.configured = stack.running.split(" addon-")[0]
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    with pytest.raises(upgrade.UpgradeError, match="disable.*remove"):
        upgrade.upgrade(stack, build=True)
    assert not stack.calls
    assert all(p.read_bytes() == data for p, data in before.items())
    assert stack("exec", "backend", "/health") == json.dumps({"version": "0.11.1", "status": "ok"})
    if not running:
        selection.write_text(json.dumps({"entry": None, "previous": entry}))
        upgrade.upgrade(stack)
        assert any("up" in call for call in stack.calls)


def test_current_looking_worker_cannot_carry_approval_from_old_platform(active_package):
    stack, directory, _ = active_package
    stack.previous = "0.11.1"
    stack.target = stack.version = "0.12.2"
    saved = {p: p.read_bytes() for p in directory.glob("*.json")}
    with pytest.raises(upgrade.UpgradeError, match="remove"):
        upgrade.upgrade(stack)
    assert_no_changes(stack)
    assert all(p.read_bytes() == data for p, data in saved.items())


@pytest.mark.parametrize("defect", [
    "image", "live_image", "approved", "enabled", "fingerprint", "state", "selection.json",
    "runtime.json", "approval.json", "compose.json", "sdk", "protocol", "consent", "overlay",
])
def test_unverified_package_stops_before_backup(active_package, defect):
    stack, directory, status = active_package
    stack.previous = "0.11.1"
    stack.version = stack.target = "0.12.0"
    if defect.endswith(".json"):
        (directory / defect).unlink()
    elif defect == "consent":
        path = directory / "approval.json"
        path.write_text(json.dumps({**json.loads(path.read_bytes()), "consent": "wrong"}))
    elif defect == "overlay":
        path = directory / "compose.json"
        data = json.loads(path.read_bytes())
        data["services"]["addon-hibp"]["read_only"] = False
        path.write_text(json.dumps(data))
    elif defect in {"image", "live_image"}:
        setattr(stack, defect, "unexpected:latest")
    elif defect in {"sdk", "protocol"}:
        status["record"][defect] = "0.11.1" if defect == "sdk" else 3
    else:
        status[defect] = False
    with pytest.raises(upgrade.UpgradeError, match="disable"):
        upgrade.upgrade(stack)
    assert_no_changes(stack)
    if defect not in {"image", "live_image", "compose.json"}:
        assert not stack.calls


@pytest.mark.parametrize("active_package", ["urlhaus", "openphish", "ransomware-live"], indirect=True)
def test_only_approved_feed_snapshot_passes_overlay_check(active_package):
    stack, directory, _ = active_package
    stack.previous = "0.11.1"
    stack.version = stack.target = "0.12.0"
    assert "addon-" + directory.name in upgrade.checked_overlay(Path(".opendrp-addons"))
    assert not stack.calls
    (directory / "snapshot").write_bytes(b"changed")
    with pytest.raises(upgrade.UpgradeError, match="disable"):
        upgrade.upgrade(stack)
    assert_no_changes(stack)


def test_unsupported_target_with_active_package(active_package):
    stack, _, _ = active_package
    stack.target = "0.12.3"
    with pytest.raises(upgrade.UpgradeError, match="Unsupported"):
        upgrade.upgrade(stack)
    assert_no_changes(stack)
