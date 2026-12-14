"""Brand CT-Logs Combosquatting connector (Plan 048 / Wave 2 / batch-08).

Queries public Certificate Transparency logs (``crt.sh``) for ``keyword_domain``
assets (minimum length >= 4 chars) to catch combosquatting look-alikes such as
``mybrand-login.com`` or ``pay-mybrand.xyz`` that permutation fuzzers like
``dnstwist`` miss.

Key safety & noise controls:
- Zero API keys required; bounded streaming read via SDK ``read_head`` (4 MiB).
- Strict per-keyword pacing (``CTLOGS_PACE_SECONDS``) and per-keyword hit cap.
- Excludes owned domains and their subdomains (``exclude`` list from Core).
- Core ingestion automatically filters hits through operator ``suppression_rules``.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any
from urllib.parse import quote

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.provider import read_head

log = structlog.get_logger()

_CRTSH_BASE = "https://crt.sh/"
_MAX_BODY_BYTES = int(os.environ.get("CTLOGS_MAX_BYTES", str(4 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("CTLOGS_TIMEOUT_SECONDS", "20.0"))
_PACE_SECONDS = float(os.environ.get("CTLOGS_PACE_SECONDS", "1.5"))
_MAX_PER_KEYWORD = int(os.environ.get("CTLOGS_MAX_PER_KEYWORD", "100"))
_MIN_KEYWORD_LEN = 4

_FQDN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _is_owned(domain: str, owned_domains: set[str]) -> bool:
    for owned in owned_domains:
        if domain == owned or domain.endswith("." + owned):
            return True
    return False


def extract_combosquat_findings(
    records: list[dict[str, Any]],
    *,
    keyword: str,
    owned_domains: set[str],
    limit: int = _MAX_PER_KEYWORD,
) -> list[dict[str, Any]]:
    """Extract normalized, deduplicated phishing findings from crt.sh JSON rows."""
    kw_lower = keyword.strip().lower()
    if len(kw_lower) < _MIN_KEYWORD_LEN:
        return []

    by_domain: dict[str, dict[str, Any]] = {}
    for row in records:
        if not isinstance(row, dict):
            continue
        raw_names = str(row.get("name_value") or row.get("common_name") or "")
        issuer = str(row.get("issuer_name") or "").strip()[:255] or None
        not_before = str(row.get("not_before") or "").strip()[:64] or None
        cert_id = row.get("id")

        for line in raw_names.splitlines():
            candidate = line.strip().lower().rstrip(".")
            if candidate.startswith("*."):
                candidate = candidate[2:]
            if not candidate or len(candidate) > 253:
                continue
            if not _FQDN_RE.match(candidate):
                continue
            if kw_lower not in candidate:
                continue
            if _is_owned(candidate, owned_domains):
                continue
            if candidate in by_domain:
                continue
            by_domain[candidate] = {
                "phishing_domain": candidate,
                "matched_asset": keyword.strip()[:512],
                "detection_source": "ctlogs",
                "metadata": {
                    "ct_source": "crt.sh",
                    "issuer": issuer,
                    "not_before": not_before,
                    "crtsh_id": str(cert_id) if cert_id is not None else None,
                },
            }
            if len(by_domain) >= limit:
                return list(by_domain.values())

    return list(by_domain.values())


async def _query_crtsh(
    client: httpx.AsyncClient,
    keyword: str,
) -> tuple[list[dict[str, Any]], str | None]:
    query = quote(f"%{keyword.strip()}%", safe="")
    url = f"{_CRTSH_BASE}?q={query}&output=json"
    try:
        async with client.stream("GET", url) as resp:
            if resp.status_code != 200:
                log.warning("ctlogs_crtsh_http_status", keyword=keyword, status=resp.status_code)
                return [], f"{keyword}: HTTP {resp.status_code}"
            raw = await read_head(resp, _MAX_BODY_BYTES)
    except (httpx.HTTPError, OSError) as exc:
        log.warning("ctlogs_crtsh_fetch_failed", keyword=keyword, err=type(exc).__name__)
        return [], f"{keyword}: {type(exc).__name__}"

    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return [], f"{keyword}: truncated_or_invalid_json"
    if not isinstance(parsed, list):
        return [], f"{keyword}: unexpected_payload"
    return parsed, None


class CTLogsPhishingConnector(ConnectorBase):
    connector_type = "phishing"
    default_job_type = "phishing.ctlogs"
    finding_kind = "phishing"
    asset_types = ["domain", "keyword_domain"]

    async def run_scan(self, work: dict[str, Any]) -> tuple[list[dict], dict]:
        assets = work.get("params") or work.get("assets") or {}
        owned_domains = {
            str(d).strip().lower().rstrip(".")
            for d in (assets.get("exclude") or [])
            if str(d).strip()
        }
        owned_domains.update(
            str(d).strip().lower().rstrip(".")
            for d in (assets.get("domains") or [])
            if str(d).strip()
        )

        keywords: list[str] = []
        seen_kw: set[str] = set()
        for item in assets.get("keyword_domains") or []:
            if not isinstance(item, dict) or item.get("type") != "keyword_domain":
                continue
            val = str(item.get("value") or "").strip()
            low = val.lower()
            if len(low) >= _MIN_KEYWORD_LEN and low not in seen_kw:
                seen_kw.add(low)
                keywords.append(val)

        if not keywords:
            return [], {
                "status": "success",
                "keywords_queried": 0,
                "findings_submitted": 0,
            }

        all_findings: list[dict[str, Any]] = []
        seen_domains: set[str] = set()
        errors: list[str] = []

        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-CTLogs/1.0", "Accept": "application/json"},
        ) as client:
            for idx, kw in enumerate(keywords):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                rows, err = await _query_crtsh(client, kw)
                if err is not None:
                    errors.append(err)
                    continue
                for finding in extract_combosquat_findings(
                    rows,
                    keyword=kw,
                    owned_domains=owned_domains,
                    limit=_MAX_PER_KEYWORD,
                ):
                    dom = finding["phishing_domain"]
                    if dom not in seen_domains:
                        seen_domains.add(dom)
                        all_findings.append(finding)

        if errors and len(errors) >= len(keywords):
            status = "error"
        elif errors:
            status = "partial"
        else:
            status = "success"

        summary: dict[str, Any] = {
            "status": status,
            "keywords_queried": len(keywords),
            "findings_submitted": len(all_findings),
        }
        if errors:
            summary["errors"] = errors[:20]
            summary["error_message"] = "; ".join(errors[:3])
        return all_findings, summary


def main() -> None:
    CTLogsPhishingConnector().main()


if __name__ == "__main__":
    main()
