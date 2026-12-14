"""Search-API Brand Protection connector (Plan 048 / Wave 3 / batch-12).

Opt-in connector (``profiles: ["brand-search"]``) using an operator-supplied
official Search API (Brave Search, Serper.dev, or Google Custom Search JSON
API) to run targeted ``site:`` queries across closed social networks and app
stores without maintaining fragile HTML scrapers:

- ``play.google.com/store/apps/details`` (Google Play)
- ``galaxystore.samsung.com`` (Samsung Galaxy Store)
- ``instagram.com`` (Instagram)
- ``facebook.com`` (Facebook)
- ``tiktok.com`` (TikTok)
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.provider import read_bounded

log = structlog.get_logger()

_MAX_BODY_BYTES = int(os.environ.get("BRAND_SEARCH_MAX_BYTES", str(2 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("BRAND_SEARCH_TIMEOUT_SECONDS", "15.0"))
_PACE_SECONDS = float(os.environ.get("BRAND_SEARCH_PACE_SECONDS", "1.0"))
_MAX_QUERIES = min(max(int(os.environ.get("BRAND_SEARCH_MAX_QUERIES", "15")), 1), 50)
_MIN_TERM_LEN = 3

TARGET_SITES: tuple[tuple[str, str, str], ...] = (
    (
        "google_play",
        "play.google.com/store/apps/details",
        "https://support.google.com/legal/troubleshooter/1114905",
    ),
    (
        "samsung_store",
        "galaxystore.samsung.com",
        "https://seller.samsungapps.com/help/termsAndConditions.as",
    ),
    (
        "instagram",
        "instagram.com",
        "https://www.facebook.com/help/contact/1409697672616547",
    ),
    (
        "facebook",
        "facebook.com",
        "https://www.facebook.com/help/contact/1409697672616547",
    ),
    (
        "tiktok",
        "tiktok.com",
        "https://www.tiktok.com/legal/report/Trademark",
    ),
)

_BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
_SERPER_URL = "https://google.serper.dev/search"
_GOOGLE_CSE_URL = "https://www.googleapis.com/customsearch/v1"


def extract_handle_or_app_id(platform: str, url: str) -> str:
    """Extract a canonical handle or app package ID from a platform URL."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return url.strip()[:255]

    if platform == "google_play":
        app_id = (parse_qs(parsed.query).get("id") or [""])[0].strip()
        if app_id:
            return app_id[:255]

    parts = [p for p in parsed.path.split("/") if p]
    if platform == "tiktok" and parts:
        return parts[0].lstrip("@")[:255]
    if platform in ("instagram", "facebook") and parts:
        first = parts[0].lstrip("@")
        if first.lower() not in {"p", "reel", "reels", "stories", "watch", "share", "groups"}:
            return first[:255]
        if len(parts) > 1:
            return parts[1].lstrip("@")[:255]
    if platform == "samsung_store" and parts:
        return parts[-1][:255]

    return (parsed.path.strip("/") or parsed.netloc or url.strip())[:255]


def normalize_search_results(
    results: list[dict[str, str]],
    *,
    platform: str,
    report_url: str,
    matched_asset: str,
) -> list[dict[str, Any]]:
    """Normalize generic (title, url, snippet) search hits into brand_abuse findings."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for hit in results:
        url = str(hit.get("url") or "").strip()
        title = str(hit.get("title") or "").strip()
        snippet = str(hit.get("snippet") or "").strip()
        if not url or not url.lower().startswith(("http://", "https://")):
            continue
        handle = extract_handle_or_app_id(platform, url)
        external_id = f"{platform}:{handle.lower()}"[:255]
        if external_id in seen:
            continue
        seen.add(external_id)
        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": platform,
                "external_id": external_id,
                "handle_or_app_id": handle[:255],
                "display_name": (title or handle)[:255],
                "publisher_or_owner": handle[:255],
                "url": url[:512],
                "report_url": report_url,
                "summary": (snippet or f"Search hit on {platform} for '{matched_asset}'")[:1000],
            }
        )
    return findings


async def _run_search_query(
    client: httpx.AsyncClient,
    *,
    provider: str,
    api_key: str,
    cse_id: str,
    query: str,
) -> tuple[list[dict[str, str]], bool]:
    """Execute one search query against Brave, Serper, or Google CSE."""
    try:
        if provider == "brave":
            url = f"{_BRAVE_URL}?{urlencode({'q': query, 'count': 10})}"
            async with client.stream(
                "GET",
                url,
                headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
            ) as resp:
                if resp.status_code in (402, 429):
                    return [], True
                if resp.status_code != 200:
                    return [], False
                raw = await read_bounded(resp, _MAX_BODY_BYTES)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            web_rows = ((data.get("web") or {}).get("results") or []) if isinstance(data, dict) else []
            return [
                {
                    "title": str(r.get("title") or ""),
                    "url": str(r.get("url") or ""),
                    "snippet": str(r.get("description") or ""),
                }
                for r in web_rows
                if isinstance(r, dict)
            ], False

        if provider == "serper":
            async with client.stream(
                "POST",
                _SERPER_URL,
                headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
                json={"q": query, "num": 10},
            ) as resp:
                if resp.status_code in (402, 429):
                    return [], True
                if resp.status_code != 200:
                    return [], False
                raw = await read_bounded(resp, _MAX_BODY_BYTES)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            org_rows = (data.get("organic") or []) if isinstance(data, dict) else []
            return [
                {
                    "title": str(r.get("title") or ""),
                    "url": str(r.get("link") or ""),
                    "snippet": str(r.get("snippet") or ""),
                }
                for r in org_rows
                if isinstance(r, dict)
            ], False

        if provider == "google_cse":
            if not cse_id:
                return [], False
            url = f"{_GOOGLE_CSE_URL}?{urlencode({'key': api_key, 'cx': cse_id, 'q': query, 'num': 10})}"
            async with client.stream("GET", url) as resp:
                if resp.status_code in (403, 429):
                    return [], True
                if resp.status_code != 200:
                    return [], False
                raw = await read_bounded(resp, _MAX_BODY_BYTES)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            items = (data.get("items") or []) if isinstance(data, dict) else []
            return [
                {
                    "title": str(r.get("title") or ""),
                    "url": str(r.get("link") or ""),
                    "snippet": str(r.get("snippet") or ""),
                }
                for r in items
                if isinstance(r, dict)
            ], False
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning("brand_search_query_failed", provider=provider, err=type(exc).__name__)
    return [], False


class BrandSearchConnector(ConnectorBase):
    connector_type = "brand_abuse"
    default_job_type = "brand_abuse.search"
    finding_kind = "brand_abuse"
    asset_types = ["brand_name", "keyword_title"]

    async def run_scan(self, work: dict[str, Any]) -> tuple[list[dict], dict]:
        provider = (os.environ.get("BRAND_SEARCH_PROVIDER") or "brave").strip().lower()
        api_key = (os.environ.get("BRAND_SEARCH_API_KEY") or "").strip()
        cse_id = (os.environ.get("BRAND_SEARCH_CSE_ID") or "").strip()

        if provider not in {"brave", "serper", "google_cse"} or not api_key:
            return [], {
                "status": "skipped",
                "reason": "BRAND_SEARCH_PROVIDER (brave|serper|google_cse) and BRAND_SEARCH_API_KEY must be configured",
                "queries_run": 0,
                "findings_submitted": 0,
            }
        if provider == "google_cse" and not cse_id:
            return [], {
                "status": "skipped",
                "reason": "BRAND_SEARCH_CSE_ID is required when BRAND_SEARCH_PROVIDER=google_cse",
                "queries_run": 0,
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
            return [], {"status": "success", "queries_run": 0, "findings_submitted": 0}

        plan: list[tuple[str, str, str, str]] = []
        for term in terms:
            for platform, site_filter, report_url in TARGET_SITES:
                plan.append((term, platform, f'site:{site_filter} "{term}"', report_url))
        plan = plan[:_MAX_QUERIES]

        all_findings: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        queries_run = 0
        rate_limited = False

        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-BrandSearch/1.0"},
        ) as client:
            for idx, (term, platform, query, report_url) in enumerate(plan):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                hits, limited = await _run_search_query(
                    client,
                    provider=provider,
                    api_key=api_key,
                    cse_id=cse_id,
                    query=query,
                )
                queries_run += 1
                if limited:
                    rate_limited = True
                    break
                for finding in normalize_search_results(
                    hits,
                    platform=platform,
                    report_url=report_url,
                    matched_asset=term,
                ):
                    if finding["external_id"] not in seen_ids:
                        seen_ids.add(finding["external_id"])
                        all_findings.append(finding)

        return all_findings, {
            "status": "partial" if rate_limited else "success",
            "provider": provider,
            "queries_run": queries_run,
            "rate_limited": rate_limited,
            "findings_submitted": len(all_findings),
        }


def main() -> None:
    BrandSearchConnector().main()


if __name__ == "__main__":
    main()
