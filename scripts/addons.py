"""Manage approved provider packages on the local Compose host."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

# setup.py is intentionally usable without installing the backend or SDK.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
try:
    from app import addons as policy
finally:
    sys.path.pop(0)

Refused = policy.Refused
SERVICE = policy.SERVICE
PRIVATE = ".opendrp-addons"
OVERLAY = PRIVATE + "/compose.json"
# A fixed launcher reads the two secrets after startup. Neither value is in
# Compose config, CLI arguments, image layers or the container environment spec.
LAUNCH = (
    "import json,os,sys;"
    "data=json.load(open('/run/opendrp/runtime.json'));"
    "os.environ.update(HIBP_API_KEY=data['key'],CONNECTOR_TOKEN=data['token']);"
    "os.execv(sys.executable,[sys.executable,'/app/main.py'])"
)


def unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise Refused("Duplicate field")
        result[name] = value
    return result


def read(path, checksum=None):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
        raise Refused("Missing or invalid input file")
    data = path.read_bytes()
    if checksum and hashlib.sha256(data).hexdigest() != checksum:
        raise Refused("Catalog checksum mismatch")
    return json.loads(data, object_pairs_hook=unique)


def write(path, value, *, mounted=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf8") as f:
        temp = Path(f.name)
        try:
            json.dump(value, f, sort_keys=True, allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            f.close()
            temp.unlink(missing_ok=True)
            raise
    try:
        if mounted and os.name != "nt":
            # Non-root worker can read the mounted file. Its parent is host-private.
            temp.chmod(0o444)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


@contextmanager
def exclusive(home):
    if home.is_symlink() or home.resolve() != home.absolute():
        raise Refused("Unsafe package directory")
    home.mkdir(mode=0o700, exist_ok=True)
    if os.name != "nt" and home.stat().st_mode & 0o077:
        raise Refused("Restrict the package directory to its owner")
    with (home / "lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def fragment(path, checksum):
    if not path or not checksum or not re.fullmatch("[0-9a-f]{64}", checksum):
        raise Refused("Supply --catalog and its independently verified --sha256")
    entry = read(path, checksum)
    record = policy.validate(entry)
    if reason := policy.policy_error(record):
        raise Refused(reason)
    return entry


def private_folder(slug):
    return PRIVATE if slug == policy.PACKAGE else PRIVATE + "/" + slug


def compose_file(entry):
    if not entry:
        return {"services": {}}
    policy.validate(entry)
    slug = entry["package"]
    files = ["approval.json", "runtime.json"]
    launcher = LAUNCH
    if slug in policy.FEEDS:
        files.append("snapshot")
        launcher = (
            "import os,json,sys;"
            "os.environ['CONNECTOR_TOKEN']=json.load(open('/run/opendrp/runtime.json'))['token'];"
            "os.execv(sys.executable,[sys.executable,'/app/main.py'])"
        )
    service = {
        "image": entry["image"], "command": ["python", "-c", launcher],
        "environment": {"CORE_URL": "http://backend:8000"},
        "networks": ["opendrp-connectors"], "restart": "unless-stopped",
        "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=8m"], "pids_limit": 64, "mem_limit": "256m",
        "cpus": 0.5, "logging": {"driver": "json-file", "options": {"max-size": "5m", "max-file": "2"}},
        "depends_on": {"backend": {"condition": "service_healthy"}},
        "volumes": [{"type": "bind", "source": "./" + private_folder(slug) + "/" + name,
                     "target": "/run/opendrp/" + name, "read_only": True,
                     "bind": {"create_host_path": False}} for name in files],
    }
    return {"services": {"addon-" + slug: service}}


def check_review(path, key_path, status):
    if not path or not key_path:
        raise Refused("Provide --key-file and a separate --review file")
    if key_path.is_symlink() or key_path.stat().st_size > 1024:
        raise Refused("Invalid key file")
    key = key_path.read_text("ascii").strip()
    if not re.fullmatch("[a-fA-F0-9]{32}", key) or len(set(key)) == 1:
        raise Refused("Expected a verified HIBP subscription key")
    review = read(path)
    required = {"record", "account", "key_sha256", "verified_on", "expires", "reference"}
    if (not isinstance(review, dict) or set(review) != required or not status.get("account")
            or review["account"] != status["account"] or review["record"] != status["fingerprint"]
            or review["key_sha256"] != hashlib.sha256(key.encode()).hexdigest()
            or not isinstance(review["reference"], str) or not review["reference"].strip()
            or not policy.date.fromisoformat(status["record"]["reviewed"])
            <= policy.date.fromisoformat(review["verified_on"]) <= policy.today()
            < policy.date.fromisoformat(review["expires"]) <= policy.date.fromisoformat(status["record"]["expires"])):
        raise Refused("No current operator verification for this account, record and key")
    return {"key": key, "key_sha256": review["key_sha256"], "grant": {k: review[k] for k in ("record", "account", "expires")}}


def check_export(review_path, source, status):
    if not review_path or not source or source.is_symlink() or not source.is_file():
        raise Refused("Supply a licensed --snapshot and independent --review")
    review = read(review_path)
    with source.open("rb") as stream:
        data = stream.read(4 * 1024 * 1024 + 1)
    if not data.strip() or len(data) > 4 * 1024 * 1024:
        raise Refused("Expected a non-empty snapshot up to 4 MiB")
    grant = {k: review[k] for k in ("account","record","expires","daily_budget")}
    if (grant["record"] != status["fingerprint"] or grant["account"] != status["record"]["package"]
            or not isinstance(review.get("reference"),str) or not review["reference"].strip()
            or not policy.date.fromisoformat(status["record"]["reviewed"])
            <= policy.date.fromisoformat(review["verified_on"]) <= policy.today()
            < policy.date.fromisoformat(grant["expires"]) <= policy.date.fromisoformat(status["record"]["expires"])
            or type(grant["daily_budget"]) is not int or not 1 <= grant["daily_budget"] <= 1440
            or review["snapshot_sha256"] != hashlib.sha256(data).hexdigest()):
        raise Refused("No matching license, budget or verified snapshot")
    return {"grant":grant,"snapshot_sha256":review["snapshot_sha256"]}, data


def save_export(home, data):
    with tempfile.NamedTemporaryFile(dir=home, delete=False) as stream:
        tmp = Path(stream.name)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    try:
        if os.name != "nt":
            tmp.chmod(0o444)
        os.replace(tmp, home / "snapshot")
    finally:
        tmp.unlink(missing_ok=True)


def approval_for(record, snapshot_sha256=None):
    fp = policy.fingerprint(record)
    approval = {
        "account_ready": True, "image_digest": record["image_digest"],
        "approved_digest": fp, "platform": policy.CATALOG_PLATFORM, "consent": fp, "entitlement": fp,
    }
    if record["package"] in policy.FEEDS:
        approval["snapshot_sha256"] = snapshot_sha256
    return approval


class Host:
    def __init__(self, root, slug=policy.PACKAGE):
        if slug not in policy.CATALOG:
            raise Refused("Unknown package")
        self.root = root
        self.slug = slug
        self.service = "addon-" + slug
        self.home = root / private_folder(slug)

    def check_upgrade(self, service):
        """Check an existing worker without selecting, renewing or activating it."""
        if self.home.is_symlink() or self.home.resolve() != self.home.absolute():
            raise Refused("Unsafe package directory")
        entry = read(self.home / "selection.json")["entry"]
        record = policy.validate(entry)
        contract = (entry["platform"], record["sdk"], record["schema"], record["protocol"])
        if (entry["package"] != self.slug or contract != (policy.CATALOG_PLATFORM, "0.12.0", 1, 2)
                or policy.policy_error(record) or compose_file(entry)["services"][self.service] != service):
            raise Refused("Unverified package or overlay")
        fp = policy.fingerprint(record)
        runtime = self.home / "runtime.json"
        if runtime.is_symlink() or not runtime.is_file() or not runtime.stat().st_size:
            raise Refused("Missing package runtime")
        snapshot_hash = None
        if self.slug in policy.FEEDS:
            source = self.home / "snapshot"
            if source.is_symlink() or not source.is_file() or not 0 < source.stat().st_size <= 4 * 1024**2:
                raise Refused("Invalid snapshot")
            snapshot_hash = hashlib.sha256(source.read_bytes()).hexdigest()
        expected = approval_for(record, snapshot_hash)
        if policy.fingerprint(read(self.home / "approval.json")) != policy.fingerprint(expected):
            raise Refused("Package approvals changed")
        status = self.bridge("status")
        if (status["state"] != "running" or status["enabled"] is not True or status["approved"] is not True
                or status.get("reason") or status["fingerprint"] != fp or policy.fingerprint(status["record"]) != fp):
            raise Refused("Package state differs from the approved selection")

    def update_overlay(self, entry):
        path = self.root / OVERLAY
        overlay = read(path) if path.exists() else {"services": {}}
        overlay["services"].pop(self.service, None)
        overlay["services"].update(compose_file(entry)["services"])
        write(path, overlay)

    def docker(self, *args, payload=None, optional=False):
        proc = subprocess.run(["docker", *args], cwd=self.root, capture_output=True,
                              input=payload, text=True, encoding="utf8", timeout=300)
        if proc.returncode:
            if optional:
                return ""
            raise Refused("Docker operation failed. Check the local stack and registry access")
        return proc.stdout.strip()

    def bridge(self, action, **fields):
        output = self.docker("compose", "-f", "docker-compose.yml", "exec", "-T", "backend",
                             "python", "-m", "scripts.addons", payload=json.dumps({"action": action, "package": self.slug, **fields}))
        lines = [line[7:] for line in output.splitlines() if line.startswith("ADDONS ")]
        if len(lines) != 1:
            raise Refused("Invalid host response")
        result = json.loads(lines[0])
        if "error" in result:
            raise Refused(result["error"])
        return result

    def compose(self, *args):
        return self.docker("compose", "-f", "docker-compose.yml", "-f", OVERLAY, *args)

    def prepare(self, entry):
        image = entry["image"]
        if not self.docker("image", "inspect", "--format", "{{.Id}}", image, optional=True):
            self.docker("pull", image)

    def stop(self):
        overlay = self.root / OVERLAY
        if overlay.exists() and self.service in read(overlay)["services"]:
            self.compose("rm", "--stop", "--force", self.service)
        self.update_overlay(None)
        for name in ("approval.json", "runtime.json"):
            (self.home / name).unlink(missing_ok=True)

    def start(self, entry, status):
        record = policy.validate(entry)
        fp = policy.fingerprint(record)
        cfg = read(self.home / "verified.json")
        if self.slug in policy.FEEDS:
            source = self.home / "snapshot"
            if source.is_symlink() or source.stat().st_size > 4*1024*1024 or hashlib.sha256(source.read_bytes()).hexdigest() != cfg["snapshot_sha256"]:
                raise Refused("Snapshot changed. Repeat verification")
        elif hashlib.sha256(cfg["key"].encode()).hexdigest() != cfg["key_sha256"]:
            raise Refused("Provider key changed. Repeat verification")
        if not status["can_activate"] or status["fingerprint"] != fp:
            raise Refused(status["reason"] or "Review the installed release")
        response = self.bridge("activate", fingerprint=fp, grant=cfg["grant"])
        write(self.home / "approval.json", approval_for(record, cfg.get("snapshot_sha256")), mounted=True)
        write(self.home / "runtime.json", {"key": cfg.get("key"), "token": response["token"]}, mounted=True)
        self.update_overlay(entry)
        self.compose("up", "-d", "--no-deps", "--no-build", "--pull", "never", "--wait",
                     "--wait-timeout", "100", self.service)
        for _ in range(15):
            if self.bridge("status")["state"] == "running":
                return
            time.sleep(1)
        raise Refused("Worker did not report fresh readiness")

    def recover(self, saved):
        if saved.get("entry") and policy.validate(saved["entry"])["package"] != self.slug:
            raise Refused("Recovery belongs to another package")
        # A previous process may have stopped between DB commit and Compose.
        # Restore the exact selection, never replay an old secret or consent.
        self.bridge("disable")
        self.stop()
        if saved.get("entry"):
            self.bridge("select", entry=saved["entry"])
        else:
            self.bridge("remove")
        write(self.home / "selection.json", saved)
        (self.home / "pending.json").unlink(missing_ok=True)

    def execute(self, args):
        action = args.action
        selection = self.home / "selection.json"
        pending = self.home / "pending.json"
        if action == "list":
            return {slug: {"functions": meta["functions"], "plans": meta.get("plans", []),
                           "available": slug in policy.INSTALLABLE and not policy.policy_error(meta["functions"][0])}
                    for slug, meta in policy.CATALOG.items() if not args.package or args.package == slug}
        if self.slug not in policy.INSTALLABLE:
            raise Refused(policy.preview(self.slug)["basis"])
        if pending.is_symlink():
            raise Refused("Invalid pending operation file")
        if action == "recover":
            if not pending.exists():
                return {"recovery": "No interrupted action"}
            if not args.dry_run:
                self.recover(read(pending))
            return {"recovery": "Restore previous selection disabled. Review before activation"}
        saved = read(selection) if selection.exists() else {}
        old = saved.get("entry")
        if old and old["package"] != self.slug:
            raise Refused("Wrong local selection")
        try:
            identity = policy.fingerprint(policy.validate(old)) if old else None
        except Refused as exc:
            raise Refused(
                "Unsupported selection. Use connectors disable and connectors remove "
                "on the previous installation before upgrading"
            ) from exc
        if action == "status":
            return {**self.bridge("status"), "selected": identity, "recovery_required": pending.exists()}
        if pending.exists():
            raise Refused("Run connectors recover before making changes")
        status = self.bridge("status")
        if status.get("fingerprint") != identity and action not in ("disable", "remove"):
            raise Refused("Platform and local selection differ. Remove before reinstalling")
        new = old
        if action in ("install", "update"):
            new = fragment(args.catalog, args.sha256)
            if new["package"] != self.slug:
                raise Refused("The catalog belongs to another package")
            if new == old:
                return {"changed": False, "state": status["state"]}
            if action == "install" and old:
                raise Refused("Use update for an installed package")
            if action == "update":
                if not old or tuple(map(int, new["version"].split("."))) <= tuple(map(int, old["version"].split("."))):
                    raise Refused("Update requires a newer version")
        elif action == "rollback":
            new = saved.get("previous")
            if not new or new["package"] != self.slug:
                raise Refused("No previous release")
            if reason := policy.policy_error(policy.validate(new)):
                raise Refused(reason)
        elif action == "remove":
            new = None
        elif not old:
            raise Refused("Install the package first")
        if action == "activate" and not status["can_activate"]:
            if status["state"] == "running":
                return {"changed": False, "state": "running"}
            raise Refused(status["reason"] or "Disable and review the worker first")
        if action in ("consent", "withdraw") and args.record != identity:
            raise Refused("Use --record with the reviewed fingerprint from status")
        if action in ("verify", "withdraw", "consent") and status.get("enabled"):
            raise Refused("Disable the package first")
        if action == "verify":
            if self.slug in policy.FEEDS:
                verified, snapshot = check_export(args.review, args.snapshot, status)
            else:
                verified = check_review(args.review, args.key_file, status)
        if args.dry_run:
            return {"action": action, "before": old and old["image"], "after": new and new["image"],
                    "record": new and policy.validate(new), "will_run": action == "activate",
                    "history": "Preserved", "settings": "Retained locally on removal"}
        if action in ("consent", "withdraw"):
            return self.bridge(action, fingerprint=identity)
        if action == "verify":
            self.bridge("verify", fingerprint=identity, grant=verified["grant"])
            if self.slug in policy.FEEDS:
                save_export(self.home, snapshot)
            write(self.home / "verified.json", verified)
            return {"verified": True}
        if new and (new != old or action == "activate"):
            self.prepare(new)
        write(pending, saved)
        try:
            if action == "activate":
                self.start(new, status)
            else:
                self.bridge("disable")
                self.stop()
                if action == "remove":
                    self.bridge("remove")
                elif action != "disable":
                    self.bridge("select", entry=new)
                if action != "disable":
                    write(selection, {"entry": new, "previous": old})
            pending.unlink()
        except (Exception, KeyboardInterrupt):
            self.recover(saved)
            raise
        return {"action": action, "image": new and new["image"], "running": action == "activate",
                "history": "Preserved", "settings": "Retained locally. Remove private key files separately"}


def main(argv, root):
    parser = argparse.ArgumentParser(prog="python setup.py connectors")
    parser.add_argument("action", choices=["list", "install", "status", "verify", "consent", "withdraw",
                                          "activate", "disable", "update", "rollback", "remove", "recover"])
    parser.add_argument("package", nargs="?", choices=sorted(policy.CATALOG))
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--review", type=Path)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--record")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.action not in ("list", "status", "recover") and not args.package:
        parser.error("Specify the package")
    host = Host(root, args.package or policy.PACKAGE)
    try:
        if args.action in ("list", "status") or args.dry_run or host.slug not in policy.INSTALLABLE:
            result = host.execute(args)
        else:
            with exclusive(root / PRIVATE):
                if host.slug in policy.FEEDS:
                    if host.home.is_symlink() or host.home.resolve() != host.home.absolute():
                        raise Refused("Unsafe package directory")
                    host.home.mkdir(mode=0o700, exist_ok=True)
                result = host.execute(args)
        print(json.dumps(result, indent=2))
        return 0
    except Refused as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        print("Check local package files, lock, Docker and backend availability", file=sys.stderr)
    return 2
