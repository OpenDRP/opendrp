"""Apify Brand Protection adapter connector (Plan 048 / Wave 3 / batch-12).

Opt-in stateless connector (``profiles: ["apify"]``) invoking official Apify
Actors via ``POST /v2/acts/{actorId}/run-sync-get-dataset-items`` to detect
fresh scam accounts and short-lived Meta Ad Library phishing ads without
maintaining custom anti-bot scrapers in OpenDRP.

Cost & safety guards:
- Requires ``BRAND_APIFY_API_TOKEN`` and ``BRAND_APIFY_ACTORS``
  (comma-separated ``platform=actorId`` pairs); skips cleanly when unconfigured.
- Strictly bounded by ``BRAND_APIFY_MAX_ITEMS`` (default 20, hard cap 100)
  and ``BRAND_APIFY_MAX_RUNS`` (default 5, hard cap 20) per job so credits
  cannot run away.
- All HTTP responses are read through bounded streaming (``read_bounded``).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.provider import read_bounded

log = structlog.get_logger()

_APIFY_API_BASE = "https://api.apify.com/v2/acts"
_MAX_BODY_BYTES = int(os.environ.get("BRAND_APIFY_MAX_BYTES", str(4 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("BRAND_APIFY_TIMEOUT_SECONDS", "60.0"))
_PACE_SECONDS = float(os.environ.get("BRAND_APIFY_PACE_SECONDS", "1.0"))
_MAX_ITEMS = min(max(int(os.environ.get("BRAND_APIFY_MAX_ITEMS", "20")), 1), 100)
_MAX_RUNS = min(max(int(os.environ.get("BRAND_APIFY_MAX_RUNS", "5")), 1), 20)
_MIN_TERM_LEN = 3

_ACTOR_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{3,128}$")
_ALLOWED_PLATFORMS = frozenset(
    {"instagram", "facebook", "meta_ads", "tiktok", "google_play"}
)
_REPORT_URLS: dict[str, str] = {
    "instagram": "https://www.facebook.com/help/contact/1409697672616547",
    "facebook": "https://www.facebook.com/help/contact/1409697672616547",
    "meta_ads": "https://www.facebook.com/help/contact/1409697672616547",
    "tiktok": "https://www.tiktok.com/legal/report/Trademark",
    "google_play": "https://support.google.com/legal/troubleshooter/1114905",
}


def parse_actor_map(raw: str | None) -> list[tuple[str, str]]:
    """Parse ``platform=actorId,platform2=actorId2`` into validated pairs."""
    if not raw:
        return []
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item or "=" not in item:
            continue
        platform, _, actor_id = item.partition("=")
        plat = platform.strip().lower()
        aid = actor_id.strip()
        if plat not in _ALLOWED_PLATFORMS or not _ACTOR_ID_RE.fullmatch(aid):
            continue
        pair = (plat, aid)
        if pair not in seen:
            seen.add(pair)
            pairs.append(pair)
    return pairs


def normalize_apify_items(
    items: list[dict[str, Any]],
    *,
    platform: str,
    matched_asset: str,
) -> list[dict[str, Any]]:
    """Normalize heterogeneous Apify dataset items into brand_abuse findings."""
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    report_url = _REPORT_URLS.get(platform, "")

    for row in items:
        if not isinstance(row, dict):
            continue
        raw_id = (
            row.get("adArchiveID")
            or row.get("id")
            or row.get("appId")
            or row.get("username")
            or row.get("pageId")
            or row.get("url")
        )
        url = str(
            row.get("url")
            or row.get("adSnapshotUrl")
            or row.get("profileUrl")
            or row.get("link")
            or ""
        ).strip()
        handle = str(
            row.get("username")
            or row.get("appId")
            or row.get("pageName")
            or row.get("authorMeta", {}).get("name")
            if isinstance(row.get("authorMeta"), dict)
            else row.get("username") or row.get("appId") or row.get("pageName") or raw_id or ""
        ).strip()
        display_name = str(
            row.get("fullName")
            or row.get("title")
            or row.get("pageName")
            or row.get("name")
            or handle
        ).strip()
        publisher = str(
            row.get("developer")
            or row.get("pageName")
            or row.get("ownerUsername")
            or handle
            or "unknown"
        ).strip()
        summary_text = str(
            row.get("biography")
            or row.get("summary")
            or row.get("adCreativeBody")
            or row.get("text")
            or row.get("description")
            or f"Apify {platform} match for '{matched_asset}'"
        ).strip().replace("\n", " ")

        if not raw_id or not display_name:
            continue
        if not url:
            if platform == "instagram" and handle:
                url = f"https://www.instagram.com/{handle.lstrip('@')}/"
            elif platform == "tiktok" and handle:
                url = f"https://www.tiktok.com/@{handle.lstrip('@')}"
            elif platform == "google_play" and handle:
                url = f"https://play.google.com/store/apps/details?id={handle}"
            elif platform in ("facebook", "meta_ads"):
                url = f"https://www.facebook.com/ads/library/?id={raw_id}"
            else:
                continue

        external_id = f"{platform}:{str(raw_id).strip()}"[:255]
        if external_id in seen_ids:
            continue
        seen_ids.add(external_id)

        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": platform,
                "external_id": external_id,
                "handle_or_app_id": (handle or str(raw_id))[:255],
                "display_name": display_name[:255],
                "publisher_or_owner": publisher[:255],
                "url": url[:512],
                "report_url": report_url,
                "summary": summary_text[:1000],
            }
        )
    return findings


async def _run_apify_actor(
    client: httpx.AsyncClient,
    *,
    actor_id: str,
    token: str,
    search_term: str,
    max_items: int,
) -> tuple[list[dict[str, Any]], bool]:
    params = urlencode({"maxItems": max_items, "clean": "true"})
    url = f"{_APIFY_API_BASE}/{quote(actor_id, safe='~._-')}/run-sync-get-dataset-items?{params}"
    actor_input = {
        "search": search_term,
        "searchQueries": [search_term],
        "maxItems": max_items,
        "resultsLimit": max_items,
    }
    try:
        async with client.stream(
            "POST",
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json=actor_input,
        ) as resp:
            if resp.status_code in (402, 429):
                log.warning("brand_apify_quota_or_rate_limit", actor=actor_id, status=resp.status_code)
                return [], True
            if resp.status_code not in (200, 201):
                log.warning("brand_apify_http_status", actor=actor_id, status=resp.status_code)
                return [], False
            raw = await read_bounded(resp, _MAX_BODY_BYTES)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning("brand_apify_request_failed", actor=actor_id, err=type(exc).__name__)
        return [], False

    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return [], False
    return (parsed if isinstance(parsed, list) else []), False


class BrandApifyConnector(ConnectorBase):
    connector_type = "brand_abuse"
    default_job_type = "brand_abuse.apify"
    finding_kind = "brand_abuse"
    asset_types = ["brand_name", "keyword_title"]

    async def run_scan(self, work: dict[str, Any]) -> tuple[list[dict], dict]:
        token = (os.environ.get("BRAND_APIFY_API_TOKEN") or "").strip()
        actors = parse_actor_map(os.environ.get("BRAND_APIFY_ACTORS"))
        if not token or not actors:
            return [], {
                "status": "skipped",
                "reason": "BRAND_APIFY_API_TOKEN and BRAND_APIFY_ACTORS must be configured",
                "actor_runs": 0,
                "findings_submitted": 0,
            }

        assets = work.get("params") or work.get("assets") or {}
        terms: list[str] = []
        seen_terms: set[str] = set()
        for raw in (*(assets.get("brand_names") or []), *(assets.get("keyword_titles") or [])):
            cleaned = str(raw).strip()
            low = cleaned.lower()
            if len(low) >= _MIN_TERM_LEN and low not in seen_terms:
                seen_terms.add(low)
                terms.append(cleaned)

        if not terms:
            return [], {"status": "success", "actor_runs": 0, "findings_submitted": 0}

        plan: list[tuple[str, str, str]] = []
        for term in terms:
            for platform, actor_id in actors:
                plan.append((term, platform, actor_id))
        plan = plan[:_MAX_RUNS]

        all_findings: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        actor_runs = 0
        budget_stopped = False

        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-BrandApify/1.0"},
        ) as client:
            for idx, (term, platform, actor_id) in enumerate(plan):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                rows, limited = await _run_apify_actor(
                    client,
                    actor_id=actor_id,
                    token=token,
                    search_term=term,
                    max_items=_MAX_ITEMS,
                )
                actor_runs += 1
                if limited:
                    budget_stopped = True
                    break
                for finding in normalize_apify_items(
                    rows[:_MAX_ITEMS],
                    platform=platform,
                    matched_asset=term,
                ):
                    if finding["external_id"] not in seen_ids:
                        seen_ids.add(finding["external_id"])
                        all_findings.append(finding)

        return all_findings, {
            "status": "partial" if budget_stopped else "success",
            "actor_runs": actor_runs,
            "budget_stopped": budget_stopped,
            "findings_submitted": len(all_findings),
        }


def main() -> None:
    BrandApifyConnector().main()


if __name__ == "__main__":
    main()
