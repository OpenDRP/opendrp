"""Unified optional keyed/extended connector host (``connector-pro``).

Supervises all 15 optional HTTP/API connectors in one container image under
``COMPOSE_PROFILES=pro``. Only workers whose ``CONNECTOR_TOKEN_*`` variable is
configured (non-empty and not a ``REPLACE_WITH_*`` placeholder) are spawned.

Each active worker runs as an isolated child process with its own environment,
heartbeat, and exponential-backoff restart loop, so one misconfigured token or
provider error never takes down the other configured connectors.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import os
from pathlib import Path
import signal
import sys
import tempfile
from typing import Mapping

import structlog

from opendrp_connector.base import configure_connector_logging

log = structlog.get_logger()

_SHODAN_CONFIG_SCHEMA = (
    '{"scan_ssl_text": {"type": "bool", "label": "Certificate text search", "default": true}, '
    '"scan_http_title": {"type": "bool", "label": "Page title search", "default": true}, '
    '"scan_favicon": {"type": "bool", "label": "Favicon hash search", "default": true}}'
)


@dataclass(frozen=True)
class ProWorkerSpec:
    name: str
    connector_type: str
    job_type: str
    finding_kind: str | None
    asset_types: str
    token_env: str
    script_relpath: str
    extra_env: tuple[tuple[str, str], ...] = field(default_factory=tuple)


PRO_WORKERS: tuple[ProWorkerSpec, ...] = (
    ProWorkerSpec(
        name="breaches-hibp",
        connector_type="breaches",
        job_type="breaches.hibp",
        finding_kind="breach",
        asset_types="email_account,domain",
        token_env="CONNECTOR_TOKEN_HIBP",
        script_relpath="hibp/main.py",
    ),
    ProWorkerSpec(
        name="phishing-shodan",
        connector_type="phishing",
        job_type="phishing.shodan",
        finding_kind="phishing",
        asset_types="domain,keyword_domain,keyword_title,ip_address",
        token_env="CONNECTOR_TOKEN_SHODAN",
        script_relpath="shodan/main.py",
        extra_env=(("CONNECTOR_CONFIG_SCHEMA", _SHODAN_CONFIG_SCHEMA),),
    ),
    ProWorkerSpec(
        name="dns-shodan",
        connector_type="dns",
        job_type="dns.shodan",
        finding_kind="dns_observation",
        asset_types="domain,ip_address",
        token_env="CONNECTOR_TOKEN_DNS_SHODAN",
        script_relpath="dns_security/main.py",
    ),
    ProWorkerSpec(
        name="dns-ctlogs",
        connector_type="dns",
        job_type="dns.ctlogs",
        finding_kind="dns_observation",
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_DNS_CTLOGS",
        script_relpath="dns_security/main.py",
    ),
    ProWorkerSpec(
        name="dns-virustotal",
        connector_type="dns",
        job_type="dns.virustotal",
        finding_kind="dns_observation",
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_DNS_VIRUSTOTAL",
        script_relpath="dns_security/main.py",
    ),
    ProWorkerSpec(
        name="phishing-netlas",
        connector_type="phishing",
        job_type="phishing.netlas",
        finding_kind=None,
        asset_types="domain,keyword_domain,keyword_title",
        token_env="CONNECTOR_TOKEN_NETLAS_PHISHING",
        script_relpath="intelligence/main.py",
        extra_env=(("INTELLIGENCE_PROVIDER", "netlas"),),
    ),
    ProWorkerSpec(
        name="dns-netlas",
        connector_type="dns",
        job_type="dns.netlas",
        finding_kind=None,
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_NETLAS_DNS_SECURITY",
        script_relpath="intelligence/main.py",
        extra_env=(("INTELLIGENCE_PROVIDER", "netlas"),),
    ),
    ProWorkerSpec(
        name="exposure-netlas",
        connector_type="exposure",
        job_type="exposure.netlas",
        finding_kind=None,
        asset_types="domain,ip_address",
        token_env="CONNECTOR_TOKEN_NETLAS_EXPOSURE",
        script_relpath="intelligence/main.py",
        extra_env=(("INTELLIGENCE_PROVIDER", "netlas"),),
    ),
    ProWorkerSpec(
        name="exposure-netlas-endpoints",
        connector_type="exposure",
        job_type="exposure.netlas-endpoints",
        finding_kind="exposure",
        asset_types="domain,ip_address",
        token_env="CONNECTOR_TOKEN_EXPOSURE_NETLAS_ENDPOINTS",
        script_relpath="exposure_endpoints/main.py",
        extra_env=(("EXPOSURE_PROVIDER", "netlas"),),
    ),
    ProWorkerSpec(
        name="exposure-shodan-endpoints",
        connector_type="exposure",
        job_type="exposure.shodan-endpoints",
        finding_kind="exposure",
        asset_types="domain,ip_address",
        token_env="CONNECTOR_TOKEN_EXPOSURE_SHODAN_ENDPOINTS",
        script_relpath="exposure_endpoints/main.py",
        extra_env=(("EXPOSURE_PROVIDER", "shodan"),),
    ),
    ProWorkerSpec(
        name="leaks-github",
        connector_type="leaks",
        job_type="leaks.github",
        finding_kind="secret_leak",
        asset_types="domain,keyword_domain",
        token_env="CONNECTOR_TOKEN_GITHUB_LEAKS",
        script_relpath="github_leaks/main.py",
    ),
    ProWorkerSpec(
        name="brand-search",
        connector_type="brand_abuse",
        job_type="brand_abuse.search",
        finding_kind="brand_abuse",
        asset_types="brand_name,keyword_title",
        token_env="CONNECTOR_TOKEN_BRAND_SEARCH",
        script_relpath="brand_search/main.py",
    ),
    ProWorkerSpec(
        name="brand-youtube",
        connector_type="brand_abuse",
        job_type="brand_abuse.youtube",
        finding_kind="brand_abuse",
        asset_types="brand_name,keyword_title",
        token_env="CONNECTOR_TOKEN_BRAND_YOUTUBE",
        script_relpath="brand_youtube/main.py",
    ),
    ProWorkerSpec(
        name="brand-apify",
        connector_type="brand_abuse",
        job_type="brand_abuse.apify",
        finding_kind="brand_abuse",
        asset_types="brand_name,keyword_title",
        token_env="CONNECTOR_TOKEN_BRAND_APIFY",
        script_relpath="brand_apify/main.py",
    ),
    ProWorkerSpec(
        name="intel-opencti",
        connector_type="threat_feeds",
        job_type="threat_feeds.opencti",
        finding_kind="threat_feed_match",
        asset_types="domain,ip_address,email_account,brand_name",
        token_env="CONNECTOR_TOKEN_OPENCTI",
        script_relpath="opencti/main.py",
    ),
)

_TOKEN_ENV_KEYS = frozenset(spec.token_env for spec in PRO_WORKERS)


def _is_configured_token(value: str | None) -> bool:
    token = (value or "").strip()
    if not token:
        return False
    upper = token.upper()
    return not (upper.startswith("REPLACE_WITH_") or upper.startswith("CHANGE_ME"))


def select_active_specs(base_env: Mapping[str, str] | None = None) -> list[ProWorkerSpec]:
    """Return every ProWorkerSpec whose ``CONNECTOR_TOKEN_*`` is configured."""
    env = os.environ if base_env is None else base_env
    active: list[ProWorkerSpec] = []
    for spec in PRO_WORKERS:
        if _is_configured_token(env.get(spec.token_env)):
            active.append(spec)
    return active


def build_worker_env(spec: ProWorkerSpec, base_env: Mapping[str, str]) -> dict[str, str]:
    """Build an isolated environment dict for one supervised pro worker."""
    token = (base_env.get(spec.token_env) or "").strip()
    env = {k: v for k, v in base_env.items() if k not in _TOKEN_ENV_KEYS}
    env["CORE_URL"] = base_env.get("CORE_URL", "http://backend:8000")
    env["CONNECTOR_TOKEN"] = token
    env["CONNECTOR_NAME"] = spec.name
    env["CONNECTOR_TYPE"] = spec.connector_type
    env["CONNECTOR_JOB_TYPE"] = spec.job_type
    if spec.finding_kind is not None:
        env["CONNECTOR_FINDING_KIND"] = spec.finding_kind
    else:
        env.pop("CONNECTOR_FINDING_KIND", None)
    env["CONNECTOR_ASSET_TYPES"] = spec.asset_types
    env["CONNECTOR_LIVENESS_FILE"] = str(
        Path(tempfile.gettempdir()) / f"opendrp-worker-{spec.name}.alive"
    )
    env.setdefault("POLL_INTERVAL_SEC", base_env.get("POLL_INTERVAL_SEC", "5"))
    for k, v in spec.extra_env:
        env[k] = v
    return env


def _touch_liveness() -> None:
    path = os.environ.get("CONNECTOR_LIVENESS_FILE")
    if not path:
        return
    try:
        Path(path).write_text("ok\n", encoding="utf-8")
    except OSError:
        pass


async def _supervise_worker(
    spec: ProWorkerSpec,
    base_env: Mapping[str, str],
    stop_event: asyncio.Event,
    running_procs: dict[str, asyncio.subprocess.Process],
) -> None:
    script_path = Path(__file__).resolve().parent / spec.script_relpath
    worker_env = build_worker_env(spec, base_env)
    backoff = 2.0
    while not stop_event.is_set():
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            str(script_path),
            cwd=str(script_path.parent),
            env=worker_env,
        )
        running_procs[spec.name] = proc
        log.info("connector_pro_worker_started", worker=spec.name, pid=proc.pid)
        rc = await proc.wait()
        running_procs.pop(spec.name, None)
        if stop_event.is_set():
            break
        log.warning(
            "connector_pro_worker_exited",
            worker=spec.name,
            exit_code=rc,
            restart_in_sec=backoff,
        )
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=backoff)
        except asyncio.TimeoutError:
            backoff = min(backoff * 2.0, 60.0)


async def _heartbeat_loop(
    stop_event: asyncio.Event,
    running_procs: dict[str, asyncio.subprocess.Process],
) -> None:
    while not stop_event.is_set():
        if running_procs:
            _touch_liveness()
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=15.0)
        except asyncio.TimeoutError:
            pass


async def _run_all(specs: list[ProWorkerSpec], base_env: Mapping[str, str]) -> None:
    stop_event = asyncio.Event()
    running_procs: dict[str, asyncio.subprocess.Process] = {}
    loop = asyncio.get_running_loop()

    def _stop_all() -> None:
        stop_event.set()
        for proc in list(running_procs.values()):
            try:
                proc.terminate()
            except ProcessLookupError:
                pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _stop_all)
        except NotImplementedError:
            signal.signal(sig, lambda _s, _f: _stop_all())

    log.info("connector_pro_starting", workers=[s.name for s in specs])
    _touch_liveness()
    tasks = [
        asyncio.create_task(_supervise_worker(spec, base_env, stop_event, running_procs))
        for spec in specs
    ]
    tasks.append(asyncio.create_task(_heartbeat_loop(stop_event, running_procs)))
    await asyncio.gather(*tasks)


def main() -> None:
    configure_connector_logging()
    base_env = dict(os.environ)
    specs = select_active_specs(base_env)
    if not specs:
        print(
            "[FATAL] No CONNECTOR_TOKEN_* variables configured for connector-pro. "
            "Issue tokens with `python scripts/bootstrap_connectors.py --connectors <names> --apply`.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    asyncio.run(_run_all(specs, base_env))


if __name__ == "__main__":
    main()
