"""Bounded, single-host Compose upgrade. Rollback remains an operator decision."""
import argparse
from contextlib import ExitStack
import json
import re
import subprocess
import sys
import time
from pathlib import Path

if __package__:
    from . import addons
else:
    import addons


SUPPORTED = {"0.11.0", "0.11.1", "0.12.0", "0.12.1", "0.12.2"}
PACKAGE_HELP = (
    "Check python setup.py connectors status <package> on the previous installation. "
    "Run python setup.py connectors disable <package> and python setup.py connectors remove <package> "
    "before upgrading. Install a reviewed 0.2.0 package separately afterwards."
)


class UpgradeError(RuntimeError):
    pass


def run(*args):
    try:
        # Neither rendered config nor Docker's stderr belongs in the upgrade log.
        return subprocess.run(args, check=True, capture_output=True, text=True, encoding="utf-8",
                              timeout=1800).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise UpgradeError(f"Compose {args[2 + 2 * args.count('-f')]} failed or timed out") from None


def checked_overlay(home):
    if any((home / slug).is_symlink() for slug in addons.policy.FEEDS):
        raise UpgradeError(PACKAGE_HELP)
    if any(home.rglob("pending.json")):
        raise UpgradeError("Recover the interrupted operation on the previous installation with "
                           "python setup.py connectors recover <package>")
    path = Path(addons.OVERLAY)
    overlay = addons.read(path) if path.exists() or path.is_symlink() else {"services": {}}
    if not isinstance(overlay, dict) or set(overlay) != {"services"} or not isinstance(overlay["services"], dict):
        raise UpgradeError(PACKAGE_HELP)
    # A disabled package can still have a selection and grants without a worker.
    # Removal leaves a null entry and may retain the previous record for history.
    for selection in home.rglob("selection.json"):
        entry = addons.read(selection)["entry"]
        if entry is not None:
            slug = entry["package"]
            if (slug not in addons.policy.INSTALLABLE
                    or selection.parent != home.parent / addons.private_folder(slug)
                    or "addon-" + slug not in overlay["services"]):
                raise UpgradeError(PACKAGE_HELP)
    for name, service in overlay["services"].items():
        if not name.startswith("addon-"):
            raise UpgradeError(PACKAGE_HELP)
        addons.Host(Path.cwd(), name.removeprefix("addon-")).check_upgrade(service)
    return overlay["services"]


def upgrade(command=run, *, build=False, wait=300):
    home = Path(addons.PRIVATE)
    with ExitStack() as locks:
        overlay = {}
        if home.exists() or home.is_symlink():
            try:
                locks.enter_context(addons.exclusive(home))
                overlay = checked_overlay(home)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
                raise UpgradeError(PACKAGE_HELP) from None
        return _upgrade(command, build, wait, overlay)


def _upgrade(command, build, wait, overlay):
    base = ["docker", "compose", "-f", "docker-compose.yml"]
    if overlay:
        base.extend(["-f", addons.OVERLAY])
    running = set(command(*base, "ps", "--orphans", "--status", "running", "--services").split())
    workers = {name for name in running if name.startswith("addon-")}
    if workers != overlay.keys():
        raise UpgradeError(PACKAGE_HELP)
    if "caddy" in running:
        base.extend(["-f", "docker-compose.tls.yml"])

    def compose(*args):
        return command(*base, *args)

    def probe(endpoint):
        return json.loads(compose("exec", "-T", "backend", "curl", "-fsS", "--max-time", "10",
                                  "http://localhost:8000/api/v1/" + endpoint))

    def query(sql):
        result = compose("exec", "-T", "postgres", "sh", "-ec",
                         'exec psql -XAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"',
                         "query", sql)
        if not result.isdecimal():
            raise UpgradeError("Unexpected database response")
        return int(result)

    def check_api():
        health, ready = probe("health"), probe("ready")
        if health.get("version") != target or health.get("status") != "ok":
            raise UpgradeError("Running version differs from target")
        if (ready.get("status") != "ready" or ready.get("audit_degraded") is not False
                or any(ready.get("checks", {}).get(key) != "ok" for key in ("database", "redis", "audit"))):
            raise UpgradeError("Readiness failed")

    services = json.loads(compose("config", "--format", "json"))["services"]
    required = {"backend", "celery-beat", "celery-worker", "frontend", "postgres", "redis"}
    missing = set(services) - running
    # An unprovisioned standalone host exits by design. Never enable it here.
    if not required <= running or running - services.keys() or missing - {"connector-phishing-dnstwist"}:
        raise UpgradeError("Check running services, TLS and COMPOSE_PROFILES before upgrading")
    target = services["backend"]["image"].rsplit(":", 1)[-1]
    previous = probe("health")["version"]
    if not all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in (previous, target)):
        raise UpgradeError("Pin a numeric release in OPENDRP_VERSION")
    before = tuple(map(int, previous.split(".")))
    after = tuple(map(int, target.split(".")))
    if before < (0, 11, 0) <= after:
        raise UpgradeError("This release requires a one-time data migration into a clean installation")
    if after <= before:
        raise UpgradeError("Target must be newer than the running release")
    if previous not in SUPPORTED or target not in SUPPORTED:
        raise UpgradeError("Unsupported platform version. Check docs/upgrading.md")
    for name in sorted(workers):
        try:
            cid = compose("ps", "-q", name)
            if not re.fullmatch("[a-f0-9]{64}", cid):
                raise UpgradeError(PACKAGE_HELP)
            image = command("docker", "inspect", "--format", "{{.Config.Image}}", cid)
            if image != services[name]["image"] or image != overlay[name]["image"]:
                raise UpgradeError(PACKAGE_HELP)
        except (UpgradeError, KeyError, TypeError):
            raise UpgradeError(PACKAGE_HELP) from None
    # A restored database can retain a selection without any local package files.
    # A removed package only retains history and usage, with no active entry.
    if before < (0, 12, 0) <= after:
        if workers or query("SELECT count(*) FROM drp_connectors WHERE addon->>'entry' IS NOT NULL"):
            raise UpgradeError(PACKAGE_HELP)
    apps = sorted(running - {"postgres", "redis", "backup", "caddy"})
    stopped = sorted(running - {"postgres", "redis"})
    print(f"Preparing {previous} -> {target}. Active services: {', '.join(sorted(running))}")
    # Verify bind permissions as the actual backup user while the old stack
    # can still serve requests. Docker may have created this directory as root.
    try:
        compose("run", "--rm", "--no-deps", "backup", "sh", "-ec",
                'umask 077; mkdir -p /backups/pre-upgrade; '
                'probe=$(mktemp /backups/pre-upgrade/.write-test.XXXXXX); rm "$probe"')
    except UpgradeError as exc:
        raise UpgradeError("Cannot write the pre-upgrade backup. Check backups/ and OPENDRP_UID/GID before retrying.") from exc
    compose("build" if build else "pull", *(name for name in apps if name not in workers))
    up = ["up", "-d", "--no-deps", "--no-build", "--pull", "never", "--wait", "--wait-timeout", str(wait)]
    phase = "stopping services"
    try:
        compose("stop", *stopped)
        # Work admitted during the build must not flow into a rollback copy.
        phase = "checking the queue drain"
        if query("SELECT (SELECT count(*) FROM jobs WHERE status IN ('pending','running')) + "
                 "(SELECT count(*) FROM alert_deliveries WHERE status IN ('pending','delivering')) + "
                 "(SELECT count(*) FROM reports WHERE status IN ('pending','generating'))"):
            raise UpgradeError("Unfinished work")
        phase = "taking the pre-upgrade snapshot"
        once = ["run", "--rm", "--no-deps", "-e", "BACKUP_DIR=/backups/pre-upgrade"]
        output = compose(*once, "-e", "BACKUP_ONCE=1", "-e", f"OPENDRP_VERSION={previous}", "backup")
        saved = re.search(r"(?m)^\[backup\] done: (/backups/pre-upgrade/opendrp-\d{8}T\d{6}Z-v1\.dump)$", output)
        if not saved:
            raise UpgradeError("Missing snapshot identifier")
        phase = "verifying the snapshot"
        compose(*once, "-e", "REQUIRE_REPORT_ARCHIVE=1", "backup", "sh",
                "/backup-scripts/verify_restore.sh", saved[1])
        print(f"Verified rollback copy {saved[1]}", flush=True)
        phase = "migrating and checking the API"
        compose(*up, "backend")
        check_api()
        phase = "starting workers and checking fresh heartbeats"
        start = query("SELECT floor(extract(epoch FROM now()))::bigint")
        compose(*up, *(s for s in apps if s != "backend"))
        deadline = time.monotonic() + wait
        while query("SELECT count(*) FROM drp_connectors WHERE status='enabled' AND token_hash IS NOT NULL "
                    f"AND (last_seen_at IS NULL OR last_seen_at < to_timestamp({start}))"):
            if time.monotonic() >= deadline:
                raise UpgradeError("Missing connector heartbeats")
            time.sleep(2)
        phase = "resuming backups and HTTPS"
        if "backup" in running:
            compose(*up, "backup")
        if "caddy" in running:
            compose(*up, "caddy")
        phase = "checking final API readiness"
        check_api()
    except (Exception, KeyboardInterrupt) as exc:
        try:
            compose("stop", *stopped)
        except UpgradeError:
            raise UpgradeError(f"Failed while {phase}. Check and stop writers immediately.") from None
        raise UpgradeError(f"Failed while {phase}. Services stopped. Follow docs/upgrading.md before restart.") from exc
    print("Automated checks passed. Verify sign-in, preserved settings and test delivery before reopening.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", action="store_true", help="Build application images from this checkout")
    options = parser.parse_args()
    try:
        upgrade(build=options.build)
    except UpgradeError as error:
        sys.exit(str(error))
    except (ValueError, TypeError, KeyError, AttributeError):
        sys.exit("Invalid Compose configuration or API response")
