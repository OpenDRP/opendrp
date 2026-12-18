"""Exercise the maintenance sequence without Docker or a live database."""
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
        self.target = "0.11.1"
        self.version = "0.11.1"
        self.pending = "0"

    def __call__(self, *args):
        self.calls.append(args)
        if "BACKUP_ONCE=1" in args:
            return "[backup] done: /backups/pre-upgrade/opendrp-20261216T183000Z-v1.dump"
        if "ps" in args:
            return self.running
        if "config" in args:
            services = {s: {"image": f"local/{s}:{self.target}"} for s in self.configured.split()}
            return json.dumps({"services": services})
        if args[-1].endswith("/health"):
            target = any("up" in c for c in self.calls)
            return json.dumps({"version": self.version if target else "0.11.0", "status": "ok"})
        if args[-1].endswith("/ready"):
            return json.dumps({"status": "ready", "audit_degraded": False,
                               "checks": {"database": "ok", "redis": "ok", "audit": self.ready}})
        if "postgres" in args and "exec" in args:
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


def test_addon_preflight_precedes_downtime(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    directory = tmp_path / ".opendrp-addons"
    directory.mkdir()
    (directory / "compose.json").write_text("{}")
    stack = Stack()
    stack.running += " addon-hibp"
    stack.configured = stack.running
    upgrade.upgrade(stack)
    assert any("up" in call and "addon-hibp" in call for call in stack.calls)
    stack.calls.clear()
    stack.target = "0.12.0"
    with pytest.raises(upgrade.UpgradeError, match="unsupported platform version"):
        upgrade.upgrade(stack)
    assert all(".opendrp-addons/compose.json" in call for call in stack.calls)
    assert not any("stop" in call for call in stack.calls)
    (directory / "pending.json").write_text("{}")
    with pytest.raises(upgrade.UpgradeError, match="interrupted"):
        upgrade.upgrade(stack)
