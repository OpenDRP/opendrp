"""Provider-independent DNS observation lifecycle."""

from __future__ import annotations

import ipaddress
import re

import httpx
import structlog
from opendrp_connector import ConnectorBase

log = structlog.get_logger()

MAX_DOMAINS = 1000
MAX_OBSERVATIONS = 500


def _env_int(env: dict, name: str, default: int, low: int, high: int) -> int:
    """A bounded integer setting; an unusable value falls back to the default."""
    try:
        value = int(str(env.get(name, "")).strip())
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def _text(raw: object, limit: int) -> str:
    if not isinstance(raw, str):
        return ""
    return re.sub(r"[\x00\r\n]", "", raw).strip()[:limit]


def _domain(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    value = raw.strip().rstrip(".")
    if not value or len(value) > 253 or "://" in value or "/" in value or "@" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
        return str(address)
    except ValueError:
        pass
    try:
        normalized = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = normalized.split(".")
    if (
        len(normalized) > 253
        or len(labels) < 2
        or any(
            not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
            for label in labels
        )
    ):
        return None
    if not all(re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
        return None
    return normalized


#: Findings are submitted while the scan progresses, so an operator watching a
#: long sweep sees it move; 50 is deliberately below the SDK default of 500 and
#: buys nothing else. See connectors/README.md.
SUBMIT_BATCH = 50


class DNSConnector(ConnectorBase):
    SOURCE = ""
    BASE_URL = ""
    JOB_TYPE = ""
    NAME = ""
    #: Whether this worker's target list may come from monitored ``ip_address`` assets
    #: as well as from domains. The core queues both sections to every job; a worker
    #: that only understands domains must not treat an address-only inventory as work
    #: it can do.
    TARGETS_ADDRESSES = False
    CAPABILITIES = ("hostname",)
    OPERATIONS = ()

    def __init__(self, env=None):
        super().__init__(env=env)
        self._errors: list[str] = []
        self._client_timeout = httpx.Timeout(15.0, connect=5.0)
        #: Counters a source adds to the job summary beyond the shared ones.
        self._scan_facts: dict = {}

    async def register(self):
        await super().register()
        # The payload is the SDK's: one shape for every worker, built from the
        # overrides below rather than spelled out again here. Every source declares,
        # including the compute-only ones, so "no key needed" and "key missing" are
        # not the same sentence in the row.
        await self.report_readiness()

    def _domains(self, work: dict) -> list[str]:
        raw = (work.get("params") or {}).get("domains") or []
        values = []
        for item in raw[:MAX_DOMAINS] if isinstance(raw, list) else []:
            candidate = _domain(item)
            if candidate and candidate not in values:
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    values.append(candidate)
        return values

    async def run_scan(self, work: dict) -> tuple[list[dict], dict]:
        self._errors = []
        self._scan_facts = {}
        domains = self._domains(work)
        addresses = self._addresses(work) if self.TARGETS_ADDRESSES else []
        if not domains and not addresses:
            return [], {
                "status": "skipped",
                "reason": "no_valid_domain_assets",
                "source": self.SOURCE,
            }
        try:
            observations = await self.collect(work, domains)
        except Exception as exc:
            # Source failure stays local. It cannot turn another provider's
            # previous data into a deletion or fail sibling jobs.
            self._errors.append(type(exc).__name__)
            observations = []
            log.warning(
                "dns_source_scan_failed", source=self.SOURCE, error=type(exc).__name__
            )
        if observations:
            await self.submit_observations(work["job_id"], observations)
        status = ("partial" if observations else "error") if self._errors else "success"
        summary = {
            "source": self.SOURCE,
            "domains_scanned": len(domains),
            "observations": len(observations),
            "provider_errors": sorted(set(self._errors)),
            "error_code": self._errors[0] if status == "error" else None,
            "status": status,
        }
        # A source's own counters are what makes a quiet scan readable: how many
        # addresses were asked about, how much of the paid budget was spent, and how
        # many candidates the budget could not cover.
        summary.update(self._scan_facts)
        return [], summary

    async def submit_observations(self, job_id: str, observations: list[dict]) -> None:
        for start in range(0, len(observations), SUBMIT_BATCH):
            batch = observations[start : start + SUBMIT_BATCH]
            result = await self.submit_findings(job_id, batch)
            if result.get("rejected", 0) or result.get("accepted") != len(batch):
                raise RuntimeError("core_rejected_dns_observations")
