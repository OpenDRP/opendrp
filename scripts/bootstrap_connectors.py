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
        name="breaches-hudsonrock",
        connector_type="breaches",
        env_var="CONNECTOR_TOKEN_HUDSONROCK",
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


def select_connectors(names: Sequence[str] | None) -> list[ConnectorSpec]:
    """Return the connectors requested by ``names``, or the 4 default keyless ones."""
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
    return selected or list(DEFAULT_CONNECTORS)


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
            if key in remaining:
                rendered.append(f"{key}={remaining.pop(key)}")
                continue
        rendered.append(line)
    for key, value in remaining.items():
        rendered.append(f"{key}={value}")
    path.write_text("\n".join(rendered) + "\n", encoding="utf-8")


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
    updates: dict[str, str] = {}
    issued: list[str] = []
    skipped: list[str] = []
    services_to_recreate: list[str] = []

    for spec in specs:
        already_set = not _is_placeholder_token(existing.get(spec.env_var))
        if already_set and not rotate:
            skipped.append(spec.name)
            continue

        action = "rotate" if (rotate or already_set) else "issue"
        cmd = [
            "docker",
            "compose",
            "exec",
            "-T",
            "backend",
            "python",
            "-m",
            "scripts.manage_connector_tokens",
            action,
            spec.name,
        ]
        if action == "issue":
            cmd.extend(["--type", spec.connector_type])
        cmd.extend(["--env", spec.env_var])

        if dry_run:
            issued.append(spec.name)
            services_to_recreate.append(spec.service)
            continue

        try:
            proc = runner(cmd)
        except subprocess.CalledProcessError as exc:
            err_text = f"{exc.stdout or ''}\n{exc.stderr or ''}"
            if action == "rotate" and "is not registered" in err_text:
                issue_cmd = [
                    "docker",
                    "compose",
                    "exec",
                    "-T",
                    "backend",
                    "python",
                    "-m",
                    "scripts.manage_connector_tokens",
                    "issue",
                    spec.name,
                    "--type",
                    spec.connector_type,
                    "--env",
                    spec.env_var,
                ]
                proc = runner(issue_cmd)
            else:
                raise
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        updates[spec.env_var] = extract_token_from_output(combined, spec.env_var)
        issued.append(spec.name)
        services_to_recreate.append(spec.service)

    if not dry_run and updates:
        upsert_env_values(env_file, updates)

    unique_services = list(dict.fromkeys(services_to_recreate))
    if apply and not dry_run and unique_services:
        runner(["docker", "compose", "up", "-d", *unique_services])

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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        connectors = select_connectors(args.connectors)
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
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        print(f"[ERROR] Command failed ({' '.join(exc.cmd)}): {detail}", file=sys.stderr)
        return exc.returncode or 1

    mode = "DRY-RUN" if args.dry_run else "OK"
    print(f"[{mode}] issued={summary['issued']} skipped={summary['skipped']}")
    if summary["services"] and not (args.apply and not args.dry_run):
        print("Next step: docker compose up -d " + " ".join(summary["services"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
