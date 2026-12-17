"""Single-command connector token bootstrap for Docker Compose deployments.

Replaces copying five separate ``manage_connector_tokens issue ...`` commands by
issuing (or rotating) connector credentials against the running ``backend``
container and updating ``.env`` in place.

Usage:
    python scripts/bootstrap_connectors.py
    python scripts/bootstrap_connectors.py --connectors phishing-dnstwist,breaches-hibp
    python scripts/bootstrap_connectors.py --dry-run
    python scripts/bootstrap_connectors.py --apply
"""

from __future__ import annotations

import argparse
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys
from typing import Callable, Iterable, Sequence


@dataclass(frozen=True)
class ConnectorSpec:
    name: str
    connector_type: str
    env_var: str
    service: str


#: Always-on keyless connectors included in the default Compose stack.
DEFAULT_CONNECTORS: tuple[ConnectorSpec, ...] = (
    ConnectorSpec(
        name="phishing-dnstwist",
        connector_type="phishing",
        env_var="CONNECTOR_TOKEN_DNSTWIST",
        service="connector-phishing-dnstwist",
    ),
    ConnectorSpec(
        name="threat-feeds-open",
        connector_type="threat_feeds",
        env_var="CONNECTOR_TOKEN_OPEN_FEEDS",
        service="connector-core",
    ),
    ConnectorSpec(
        name="phishing-ctlogs",
        connector_type="phishing",
        env_var="CONNECTOR_TOKEN_PHISHING_CTLOGS",
        service="connector-core",
    ),
    ConnectorSpec(
        name="brand-appstore",
        connector_type="brand_abuse",
        env_var="CONNECTOR_TOKEN_BRAND_APPSTORE",
        service="connector-core",
    ),
    ConnectorSpec(
        name="dns-rdap",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_DNS_RDAP",
        service="connector-core",
    ),
    ConnectorSpec(
        name="dns-resolver",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_DNS_RESOLVER",
        service="connector-core",
    ),
    ConnectorSpec(
        name="dns-tlsprobe",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_DNS_TLSPROBE",
        service="connector-core",
    ),
)

#: Optional / keyed / opt-in connectors supported by Docker Compose profiles or settings.
OPTIONAL_CONNECTORS: tuple[ConnectorSpec, ...] = (
    ConnectorSpec(
        name="breaches-hudsonrock",
        connector_type="breaches",
        env_var="CONNECTOR_TOKEN_HUDSONROCK",
        service="connector-core",
    ),
    ConnectorSpec(
        name="breaches-hibp",
        connector_type="breaches",
        env_var="CONNECTOR_TOKEN_HIBP",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="phishing-shodan",
        connector_type="phishing",
        env_var="CONNECTOR_TOKEN_SHODAN",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="dns-shodan",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_DNS_SHODAN",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="dns-virustotal",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_DNS_VIRUSTOTAL",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="dns-ctlogs",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_DNS_CTLOGS",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="phishing-netlas",
        connector_type="phishing",
        env_var="CONNECTOR_TOKEN_NETLAS_PHISHING",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="dns-netlas",
        connector_type="dns",
        env_var="CONNECTOR_TOKEN_NETLAS_DNS_SECURITY",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="exposure-netlas",
        connector_type="exposure",
        env_var="CONNECTOR_TOKEN_NETLAS_EXPOSURE",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="exposure-netlas-endpoints",
        connector_type="exposure",
        env_var="CONNECTOR_TOKEN_EXPOSURE_NETLAS_ENDPOINTS",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="exposure-shodan-endpoints",
        connector_type="exposure",
        env_var="CONNECTOR_TOKEN_EXPOSURE_SHODAN_ENDPOINTS",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="leaks-github",
        connector_type="leaks",
        env_var="CONNECTOR_TOKEN_GITHUB_LEAKS",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="brand-youtube",
        connector_type="brand_abuse",
        env_var="CONNECTOR_TOKEN_BRAND_YOUTUBE",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="brand-search",
        connector_type="brand_abuse",
        env_var="CONNECTOR_TOKEN_BRAND_SEARCH",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="brand-apify",
        connector_type="brand_abuse",
        env_var="CONNECTOR_TOKEN_BRAND_APIFY",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="intel-opencti",
        connector_type="threat_feeds",
        env_var="CONNECTOR_TOKEN_OPENCTI",
        service="connector-pro",
    ),
    ConnectorSpec(
        name="leaks-telegram",
        connector_type="leaks",
        env_var="CONNECTOR_TOKEN_TELEGRAM_INTEL",
        service="connector-telegram-intel",
    ),
)

ALL_CONNECTORS: dict[str, ConnectorSpec] = {
    spec.name: spec for spec in (*DEFAULT_CONNECTORS, *OPTIONAL_CONNECTORS)
}


def disclosure(spec: ConnectorSpec) -> str:
    """Describe outbound data without reading the installation or its secrets."""
    public = {
        "phishing-dnstwist": "DNS resolvers receive domain variations",
        "threat-feeds-open": "public feed downloads, local matching",
        "phishing-ctlogs": "crt.sh receives domain or brand queries",
        "brand-appstore": "Apple receives brand queries",
        "breaches-hudsonrock": "Hudson Rock receives domains",
        "dns-ctlogs": "certificate transparency services receive domains",
        "dns-rdap": "registration services receive domains",
        "dns-resolver": "DNS resolvers receive domain queries",
        "dns-tlsprobe": "monitored hosts receive TLS handshakes",
    }
    if spec.name in public:
        return public[spec.name] + " (no API key, provider limits apply)"
    destinations = {
        "breaches-hibp": "HIBP receives domains and email addresses",
        "phishing-shodan": "Shodan receives domain and brand queries",
        "dns-shodan": "Shodan receives domain queries",
        "dns-virustotal": "VirusTotal receives domain queries",
        "phishing-netlas": "Netlas receives domain and brand queries",
        "dns-netlas": "Netlas receives domain queries",
        "exposure-netlas": "Netlas receives host and IP queries",
        "exposure-netlas-endpoints": "Netlas receives endpoint queries",
        "exposure-shodan-endpoints": "Shodan receives endpoint queries",
    }
    if spec.name in destinations:
        return destinations[spec.name] + " (API key and explicit account approval required; review per-minute and daily budgets in Settings)"
    return {
        "leaks-github": "GitHub receives domain and keyword queries (check access token and API limits)",
        "leaks-telegram": "Telegram receives channel requests (session credentials and service limits apply)",
        "brand-youtube": "YouTube receives brand searches (API key and provider quota)",
        "brand-search": "Search service receives brand searches (check API credentials and plan limits)",
        "brand-apify": "Apify receives brand searches (token and paid usage limits)",
        "intel-opencti": "OpenCTI receives feed requests (token and configured service limits)",
    }[spec.name]


def select_connectors(names: Sequence[str] | None) -> list[ConnectorSpec]:
    """Return the connectors requested by ``names``, or the default keyless ones."""
    if not names:
        return list(DEFAULT_CONNECTORS)

    selected: list[ConnectorSpec] = []
    seen: set[str] = set()
    for raw in names:
        for part in str(raw).split(","):
            key = part.strip()
            if not key:
                continue
            spec = ALL_CONNECTORS.get(key)
            if spec is None:
                known = ", ".join(sorted(ALL_CONNECTORS))
                raise ValueError(f"Unknown connector '{key}'. Known connectors: {known}")
            if key not in seen:
                seen.add(key)
                selected.append(spec)
    if not selected:
        raise ValueError("Select at least one connector")
    return selected


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse ``KEY=VALUE`` pairs from an env file without executing shell syntax."""
    if not path.exists():
        return {}
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        values[key.strip()] = value.strip()
    return values


def extract_token_from_output(output: str, env_var: str) -> str:
    """Extract ``ENV_VAR=<token>`` printed by ``manage_connector_tokens``."""
    pattern = re.compile(rf"^\s*{re.escape(env_var)}=([^\s]+)\s*$", re.MULTILINE)
    match = pattern.search(output)
    if not match:
        raise RuntimeError(
            f"Could not locate {env_var}=<token> in manage_connector_tokens output"
        )
    return match.group(1)


def upsert_env_values(path: Path, updates: dict[str, str]) -> None:
    """Update ``KEY=VALUE`` entries in place while preserving comments and order."""
    if not updates:
        return
    existing_lines = (
        path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    )
    remaining = dict(updates)
    rendered: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.partition("=")[0].strip()
            if key in updates:
                if key in remaining:
                    rendered.append(f"{key}={remaining.pop(key)}")
                continue
        rendered.append(line)
    for key, value in remaining.items():
        rendered.append(f"{key}={value}")
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".env.bootstrap-")
    temp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write("\n".join(rendered) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def _run_command(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, text=True, capture_output=True)


def _is_placeholder_token(value: str | None) -> bool:
    """True for empty values or `.env.example` placeholder strings."""
    cleaned = (value or "").strip()
    if not cleaned:
        return True
    upper = cleaned.upper()
    return upper.startswith("REPLACE_WITH_") or upper.startswith("CHANGE_ME")


def bootstrap_connectors(
    *,
    env_file: Path,
    connectors: Iterable[ConnectorSpec],
    rotate: bool = False,
    dry_run: bool = False,
    apply: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] = _run_command,
) -> dict[str, list[str]]:
    """Issue or rotate connector tokens and write them to ``env_file``."""
    specs = list(connectors)
    existing = parse_env_file(env_file)
    issued: list[str] = []
    skipped: list[str] = []
    services = list(dict.fromkeys(spec.service for spec in specs))
    current = existing.get("COMPOSE_PROFILES", "").strip("\"'")
    profiles = [p.strip() for p in current.split(",") if p.strip()]
    added = [profile for profile in ("pro", "telegram-intel")
             if f"connector-{profile}" in services and profile not in profiles]
    if not dry_run and added:
        upsert_env_values(env_file, {"COMPOSE_PROFILES": ",".join(profiles + added)})

    compose = ["docker", "compose", "--env-file", str(env_file)]
    for spec in specs:
        if not _is_placeholder_token(existing.get(spec.env_var)) and not rotate:
            skipped.append(spec.name)
            continue
        if not dry_run:
            prefix = [*compose, "exec", "-T", "backend", "python", "-m",
                      "scripts.manage_connector_tokens"]
            issue = [*prefix, "issue", spec.name, "--type", spec.connector_type, "--env", spec.env_var]
            try:
                try:
                    proc = runner([*prefix, "rotate", spec.name, "--env", spec.env_var] if rotate else issue)
                except subprocess.CalledProcessError as exc:
                    if not rotate or "is not registered" not in f"{exc.stdout} {exc.stderr}":
                        raise
                    proc = runner(issue)
                token = extract_token_from_output(f"{proc.stdout}\n{proc.stderr}", spec.env_var)
                upsert_env_values(env_file, {spec.env_var: token})
            except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
                raise RuntimeError(
                    f"Could not confirm the saved credential for {spec.name}. "
                    "Check backend availability and token status. If issued but lost, "
                    f"recover only this worker with --connectors {spec.name} --rotate --apply."
                ) from exc
        issued.append(spec.name)

    # Apply the full selection even after a failed up or an interrupted run.
    unique_services = services if apply else list(dict.fromkeys(s.service for s in specs if s.name in issued))
    if apply and not dry_run and unique_services:
        try:
            runner([*compose, "up", "-d", "--wait", "--wait-timeout", "180", *unique_services])
        except (OSError, subprocess.CalledProcessError) as exc:
            raise RuntimeError("Credentials saved. Retry --apply with the same selection without --rotate.") from exc

    return {
        "issued": issued,
        "skipped": skipped,
        "services": unique_services,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Issue or rotate OpenDRP connector tokens and write them into .env."
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path(".env"),
        help="Path to the .env file to read and update (default: .env).",
    )
    parser.add_argument(
        "--connectors",
        action="append",
        help=(
            "Comma-separated or repeated connector names "
            f"(default: {','.join(spec.name for spec in DEFAULT_CONNECTORS)})."
        ),
    )
    parser.add_argument(
        "--rotate",
        action="store_true",
        help="Rotate credentials even when the token variable is already set in .env.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show which connectors would be updated without modifying DB or .env.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Recreate updated connector containers automatically via `docker compose up -d`.",
    )
    parser.add_argument("--include-defaults", action="store_true", help="Add the default keyless workers to the selection.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        names = args.connectors or []
        if args.include_defaults:
            names = [*(spec.name for spec in DEFAULT_CONNECTORS), *names]
        connectors = select_connectors(names)
        print("Review selected services before applying. Disable individual workers in Settings.")
        for spec in connectors:
            print(f"  {spec.name} ({spec.service}) - {disclosure(spec)}")
        summary = bootstrap_connectors(
            env_file=args.env_file,
            connectors=connectors,
            rotate=args.rotate,
            dry_run=args.dry_run,
            apply=args.apply,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("[ERROR] Cannot read or update the installation file.", file=sys.stderr)
        return 2

    mode = "DRY-RUN" if args.dry_run else "OK"
    print(f"[{mode}] issued={summary['issued']} skipped={summary['skipped']}")
    if args.dry_run:
        print("After review, replace --dry-run with --apply to provision and check the selected services.")
    elif summary["services"] and not args.apply:
        print("Next step: docker compose up -d " + " ".join(summary["services"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
