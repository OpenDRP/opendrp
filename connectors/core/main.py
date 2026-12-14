"""Unified zero-key SMB connector host (``connector-core``).

Runs OpenDRP's seven lightweight, zero-API-key connectors inside a single Python
process with per-worker fault isolation:

1. ``threat-feeds-open``   (URLhaus, OpenPhish, ransomware.live)
2. ``phishing-ctlogs``     (crt.sh combosquatting)
3. ``brand-appstore``      (Apple iTunes Search API)
4. ``breaches-hudsonrock`` (Hudson Rock Cavalier infostealers)
5. ``dns-rdap``            (RDAP domain expiry & registrar)
6. ``dns-resolver``        (DNS records & email spoofing posture)
7. ``dns-tlsprobe``        (Active TLS certificate probe)

Each connector keeps its own independent registration, token, heartbeat, and
Dashboard health card on the core, while sharing one slim container.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import importlib
import os
import signal
import sys
from typing import Any, Mapping

import structlog

from opendrp_connector.base import (
    ConnectorBase,
    ConnectorCredentialError,
    ConnectorPreflightError,
    configure_connector_logging,
)

log = structlog.get_logger()


@dataclass(frozen=True)
class WorkerSpec:
    name: str
    connector_type: str
    job_type: str
    finding_kind: str
    asset_types: str
    token_env: str
    module_name: str
    class_name: str


CORE_WORKERS: tuple[WorkerSpec, ...] = (
    WorkerSpec(
        name="threat-feeds-open",
        connector_type="threat_feeds",
        job_type="threat_feeds.open",
        finding_kind="threat_feed_match",
        asset_types="domain,ip_address,brand_name,keyword_domain",
        token_env="CONNECTOR_TOKEN_OPEN_FEEDS",
        module_name="open_feeds_worker",
        class_name="OpenFeedsConnector",
    ),
    WorkerSpec(
        name="phishing-ctlogs",
        connector_type="phishing",
        job_type="phishing.ctlogs",
        finding_kind="phishing",
        asset_types="domain,keyword_domain",
        token_env="CONNECTOR_TOKEN_PHISHING_CTLOGS",
        module_name="ctlogs_worker",
        class_name="CTLogsPhishingConnector",
    ),
    WorkerSpec(
        name="brand-appstore",
        connector_type="brand_abuse",
        job_type="brand_abuse.appstore",
        finding_kind="brand_abuse",
        asset_types="brand_name,keyword_title",
        token_env="CONNECTOR_TOKEN_BRAND_APPSTORE",
        module_name="brand_appstore_worker",
        class_name="BrandAppStoreConnector",
    ),
    WorkerSpec(
        name="breaches-hudsonrock",
        connector_type="breaches",
        job_type="breaches.hudsonrock",
        finding_kind="breach",
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_HUDSONROCK",
        module_name="hudsonrock_worker",
        class_name="HudsonRockConnector",
    ),
    WorkerSpec(
        name="dns-rdap",
        connector_type="dns",
        job_type="dns.rdap",
        finding_kind="dns_observation",
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_DNS_RDAP",
        module_name="dns_security_worker",
        class_name="RDAPConnector",
    ),
    WorkerSpec(
        name="dns-resolver",
        connector_type="dns",
        job_type="dns.resolver",
        finding_kind="dns_observation",
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_DNS_RESOLVER",
        module_name="dns_security_worker",
        class_name="ResolverConnector",
    ),
    WorkerSpec(
        name="dns-tlsprobe",
        connector_type="dns",
        job_type="dns.tlsprobe",
        finding_kind="dns_observation",
        asset_types="domain",
        token_env="CONNECTOR_TOKEN_DNS_TLSPROBE",
        module_name="dns_security_worker",
        class_name="TLSProbeConnector",
    ),
)

_TOKEN_ENV_KEYS = frozenset(spec.token_env for spec in CORE_WORKERS)


def build_worker_env(spec: WorkerSpec, base_env: Mapping[str, str]) -> dict[str, str]:
    """Build an isolated environment dict for one bundled connector worker."""
    token = (base_env.get(spec.token_env) or "").strip()
    env = {k: v for k, v in base_env.items() if k not in _TOKEN_ENV_KEYS}
    env["CORE_URL"] = base_env.get("CORE_URL", "http://backend:8000")
    env["CONNECTOR_TOKEN"] = token
    env["CONNECTOR_NAME"] = spec.name
    env["CONNECTOR_TYPE"] = spec.connector_type
    env["CONNECTOR_JOB_TYPE"] = spec.job_type
    env["CONNECTOR_FINDING_KIND"] = spec.finding_kind
    env["CONNECTOR_ASSET_TYPES"] = spec.asset_types
    env.setdefault("POLL_INTERVAL_SEC", base_env.get("POLL_INTERVAL_SEC", "5"))
    return env


def _load_worker_class(spec: WorkerSpec) -> type[ConnectorBase]:
    mod = importlib.import_module(spec.module_name)
    cls: Any = getattr(mod, spec.class_name)
    return cls


def instantiate_workers(base_env: Mapping[str, str] | None = None) -> list[ConnectorBase]:
    """Instantiate every bundled worker whose ``CONNECTOR_TOKEN_*`` is set."""
    env = os.environ if base_env is None else base_env
    active: list[ConnectorBase] = []
    for spec in CORE_WORKERS:
        token = (env.get(spec.token_env) or "").strip()
        if not token or token.upper().startswith("REPLACE_WITH_"):
            log.warning(
                "connector_core_worker_skipped",
                worker=spec.name,
                reason=f"{spec.token_env} is empty or still set to a placeholder",
            )
            continue
        cls = _load_worker_class(spec)
        active.append(cls(env=build_worker_env(spec, env)))
    return active


async def _supervise_worker(worker: ConnectorBase, stop_event: asyncio.Event) -> None:
    """Run one bundled worker in an isolated loop so one fault never kills siblings."""
    backoff = 2.0
    while not stop_event.is_set():
        try:
            await worker.run_forever()
            return
        except (ConnectorCredentialError, ConnectorPreflightError) as exc:
            log.error(
                "connector_core_worker_credential_error",
                worker=worker.name,
                err=str(exc)[:200],
                retry_in_sec=backoff,
            )
        except Exception as exc:
            log.exception(
                "connector_core_worker_crashed",
                worker=worker.name,
                err=type(exc).__name__,
                retry_in_sec=backoff,
            )
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=backoff)
        except asyncio.TimeoutError:
            backoff = min(backoff * 2.0, 60.0)


async def _run_all(workers: list[ConnectorBase]) -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _stop_all() -> None:
        stop_event.set()
        for worker in workers:
            worker.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _stop_all)
        except NotImplementedError:
            signal.signal(sig, lambda _s, _f: _stop_all())

    log.info("connector_core_starting", workers=[w.name for w in workers])
    await asyncio.gather(*(_supervise_worker(worker, stop_event) for worker in workers))


def main() -> None:
    configure_connector_logging()
    workers = instantiate_workers()
    if not workers:
        print(
            "[FATAL] No CONNECTOR_TOKEN_* variables configured for connector-core. "
            "Run `python scripts/bootstrap_connectors.py --apply` to issue tokens.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    try:
        asyncio.run(_run_all(workers))
    except (ConnectorCredentialError, ConnectorPreflightError) as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
