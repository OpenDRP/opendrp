"""Bounded, single-host Compose upgrade. Rollback remains an operator decision."""
import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path


class UpgradeError(RuntimeError):
    pass


def run(*args):
    try:
        # Neither rendered config nor Docker's stderr belongs in the upgrade log.
        return subprocess.run(args, check=True, capture_output=True, text=True, encoding="utf-8",
                              timeout=1800).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise UpgradeError(f"Compose {args[2 + 2 * args.count('-f')]} failed or timed out") from None


def upgrade(command=run, *, build=False, wait=300):
    base = ["docker", "compose", "-f", "docker-compose.yml"]
    if any(Path(".opendrp-addons").rglob("pending.json")):
        raise UpgradeError("Recover the interrupted package operation before upgrading")
    if Path(".opendrp-addons/compose.json").is_file():
        base.extend(["-f", ".opendrp-addons/compose.json"])
    running = set(command(*base, "ps", "--orphans", "--status", "running", "--services").split())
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
    if any(s.startswith("addon-") for s in running) and target not in {"0.11.0", "0.11.1"}:
        raise UpgradeError("Disable add-ons before upgrading to an unsupported platform version")
    if after <= before:
        raise UpgradeError("Target must be newer than the running release")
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
    compose("build" if build else "pull", *apps)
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
