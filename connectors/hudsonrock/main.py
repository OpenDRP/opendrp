"""Hudson Rock Cavalier Infostealer Companion connector (Plan 048 / Wave 2 / batch-10).

Queries the free Hudson Rock Cavalier domain summary API for monitored domains
and submits normalized ``breach`` findings with ``exposure_kind="stealer_log"``
whenever employee or user infostealer infections are reported. Zero API keys
required; all responses are streamed through SDK ``read_bounded``.
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any
from urllib.parse import quote

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.base import DEFAULT_SUBMIT_BATCH
from opendrp_connector.provider import read_bounded

log = structlog.get_logger()

_CAVALIER_DOMAIN_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
_MAX_BODY_BYTES = int(os.environ.get("HUDSONROCK_MAX_BYTES", str(1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("HUDSONROCK_TIMEOUT_SECONDS", "15.0"))
_PACE_SECONDS = float(os.environ.get("HUDSONROCK_PACE_SECONDS", "1.0"))


def parse_hudsonrock_domain_response(
    domain: str, payload: dict[str, Any]
) -> dict[str, Any] | None:
    """Convert a Hudson Rock Cavalier domain summary into a BreachFinding row."""
    if not isinstance(payload, dict):
        return None
    employees = int(payload.get("employees") or 0)
    users = int(payload.get("users") or 0)
    third_parties = int(payload.get("third_parties") or 0)
    total = employees + users
    if total <= 0:
        return None

    data_classes = ["Infostealer credentials"]
    if employees > 0:
        data_classes.append(f"Corporate employees ({employees})")
    if users > 0:
        data_classes.append(f"End users ({users})")

    return {
        "matched_asset": domain,
        "breach_name": f"hudsonrock-infostealer-{domain}"[:255],
        "title": f"Hudson Rock Infostealer Exposure: {domain}"[:255],
        "domain": domain[:255],
        "exposure_kind": "stealer_log",
        "pwn_count": total,
        "data_classes": data_classes,
        "description": (
            f"Hudson Rock Cavalier reported {employees} compromised employee(s), "
            f"{users} compromised user(s), and {third_parties} third-party exposure(s) for {domain}."
        ),
        "is_verified": True,
    }


async def _query_hudsonrock(client: httpx.AsyncClient, domain: str) -> dict[str, Any] | None:
    url = f"{_CAVALIER_DOMAIN_URL}?domain={quote(domain, safe='')}"
    try:
        async with client.stream("GET", url) as resp:
            if resp.status_code != 200:
                log.warning("hudsonrock_http_status", domain=domain, status=resp.status_code)
                return None
            raw = await read_bounded(resp, _MAX_BODY_BYTES)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning("hudsonrock_request_failed", domain=domain, err=type(exc).__name__)
        return None

    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


class HudsonRockConnector(ConnectorBase):
    connector_type = "breaches"
    default_job_type = "breaches.hudsonrock"
    finding_kind = "breach"
    asset_types = ["domain"]

    async def execute_job(self, job: dict) -> dict:
        job_id = str(job["id"])
        domains = [
            str(d).strip().lower().rstrip(".")
            for d in ((job.get("assets") or {}).get("domains") or [])
            if str(d).strip()
        ]
        if not domains:
            return {"status": "success", "domains_checked": 0, "findings_submitted": 0}

        findings: list[dict[str, Any]] = []
        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-HudsonRock/1.0", "Accept": "application/json"},
        ) as client:
            for idx, domain in enumerate(domains):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                payload = await _query_hudsonrock(client, domain)
                if payload is not None:
                    finding = parse_hudsonrock_domain_response(domain, payload)
                    if finding is not None:
                        findings.append(finding)

        submitted = 0
        for idx in range(0, len(findings), DEFAULT_SUBMIT_BATCH):
            batch = findings[idx : idx + DEFAULT_SUBMIT_BATCH]
            await self.submit_findings(job_id, batch)
            submitted += len(batch)

        return {
            "status": "success",
            "domains_checked": len(domains),
            "findings_submitted": submitted,
        }


def main() -> None:
    connector = HudsonRockConnector()
    asyncio.run(connector.run_forever())


if __name__ == "__main__":
    main()
