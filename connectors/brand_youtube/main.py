"""YouTube Data API v3 Brand Protection connector (Plan 048 / Wave 3 / batch-11).

Opt-in connector (``profiles: ["brand-youtube"]``) querying the official
YouTube Data API v3 (``search.list``) for impersonating channels and scam
videos matching monitored ``brand_name`` and ``keyword_title`` assets.

Safety & quota controls:
- Requires ``BRAND_YOUTUBE_API_KEY``; skips cleanly when unconfigured.
- Bounded streaming read via SDK ``read_bounded`` (2 MiB).
- Strict per-run query budget (``BRAND_YOUTUBE_MAX_QUERIES``, default 10) to
  stay well within the free 10,000 units/day YouTube quota (100 units/search).
- Excludes operator-configured ``BRAND_YOUTUBE_OFFICIAL_CHANNELS`` (channel IDs)
  plus Core ``suppression_rules`` (``official_handle``).
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any
from urllib.parse import urlencode

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.provider import read_bounded

log = structlog.get_logger()

_YOUTUBE_SEARCH_URL = "https://www.googleapis.com/youtube/v3/search"
_YOUTUBE_REPORT_URL = "https://support.google.com/youtube/answer/2801947"
_MAX_BODY_BYTES = int(os.environ.get("BRAND_YOUTUBE_MAX_BYTES", str(2 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("BRAND_YOUTUBE_TIMEOUT_SECONDS", "15.0"))
_PACE_SECONDS = float(os.environ.get("BRAND_YOUTUBE_PACE_SECONDS", "0.5"))
_MAX_RESULTS = min(max(int(os.environ.get("BRAND_YOUTUBE_MAX_RESULTS", "15")), 1), 25)
_MAX_QUERIES = min(max(int(os.environ.get("BRAND_YOUTUBE_MAX_QUERIES", "10")), 1), 50)
_MIN_TERM_LEN = 3


def _parse_csv_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def parse_youtube_search_items(
    items: list[dict[str, Any]],
    *,
    matched_asset: str,
    official_channels: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Normalize YouTube Data API v3 search.list items into brand_abuse findings."""
    excluded = official_channels or set()
    term_lower = matched_asset.strip().lower()
    if len(term_lower) < _MIN_TERM_LEN:
        return []

    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        id_block = item.get("id") or {}
        snippet = item.get("snippet") or {}
        if not isinstance(id_block, dict) or not isinstance(snippet, dict):
            continue

        kind = str(id_block.get("kind") or "")
        channel_id = str(id_block.get("channelId") or snippet.get("channelId") or "").strip()
        video_id = str(id_block.get("videoId") or "").strip()
        channel_title = str(snippet.get("channelTitle") or "").strip()
        title = str(snippet.get("title") or channel_title).strip()
        description = str(snippet.get("description") or "").strip().replace("\n", " ")

        if channel_id and channel_id.lower() in excluded:
            continue
        if channel_title and channel_title.lower() in excluded:
            continue
        if not title:
            continue
        if term_lower not in title.lower() and term_lower not in channel_title.lower():
            continue

        if kind == "youtube#channel" and channel_id:
            external_id = f"channel:{channel_id}"
            url = f"https://www.youtube.com/channel/{channel_id}"
            handle = channel_id
        elif video_id:
            external_id = f"video:{video_id}"
            url = f"https://www.youtube.com/watch?v={video_id}"
            handle = channel_id or video_id
        else:
            continue

        if external_id in seen_ids:
            continue
        seen_ids.add(external_id)

        summary = f"YouTube {kind.replace('youtube#', '') or 'item'} '{title}' by {channel_title or 'unknown'}"
        if description:
            summary = f"{summary}: {description[:220]}"

        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": "youtube",
                "external_id": external_id[:255],
                "handle_or_app_id": handle[:255],
                "display_name": title[:255],
                "publisher_or_owner": (channel_title or channel_id or "unknown")[:255],
                "url": url[:512],
                "report_url": _YOUTUBE_REPORT_URL,
                "summary": summary[:1000],
            }
        )
    return findings


async def _search_youtube(
    client: httpx.AsyncClient,
    *,
    query: str,
    api_key: str,
) -> tuple[list[dict[str, Any]], bool]:
    params = urlencode(
        {
            "part": "snippet",
            "q": query,
            "type": "channel,video",
            "maxResults": _MAX_RESULTS,
            "key": api_key,
        }
    )
    url = f"{_YOUTUBE_SEARCH_URL}?{params}"
    try:
        async with client.stream("GET", url) as resp:
            if resp.status_code in (403, 429):
                log.warning("brand_youtube_quota_or_rate_limit", status=resp.status_code)
                return [], True
            if resp.status_code != 200:
                log.warning("brand_youtube_http_status", status=resp.status_code)
                return [], False
            raw = await read_bounded(resp, _MAX_BODY_BYTES)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning("brand_youtube_request_failed", err=type(exc).__name__)
        return [], False

    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return [], False
    items = payload.get("items") if isinstance(payload, dict) else None
    return (items if isinstance(items, list) else []), False


class BrandYouTubeConnector(ConnectorBase):
    connector_type = "brand_abuse"
    default_job_type = "brand_abuse.youtube"
    finding_kind = "brand_abuse"
    asset_types = ["brand_name", "keyword_title"]

    async def run_scan(self, work: dict[str, Any]) -> tuple[list[dict], dict]:
        api_key = (os.environ.get("BRAND_YOUTUBE_API_KEY") or "").strip()
        if not api_key:
            return [], {
                "status": "skipped",
                "reason": "BRAND_YOUTUBE_API_KEY is not configured",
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
        terms = terms[:_MAX_QUERIES]

        if not terms:
            return [], {"status": "success", "queries_run": 0, "findings_submitted": 0}

        official_channels = _parse_csv_set(os.environ.get("BRAND_YOUTUBE_OFFICIAL_CHANNELS"))
        all_findings: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        queries_run = 0
        quota_exhausted = False

        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-BrandYouTube/1.0", "Accept": "application/json"},
        ) as client:
            for idx, term in enumerate(terms):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                items, limited = await _search_youtube(client, query=term, api_key=api_key)
                queries_run += 1
                if limited:
                    quota_exhausted = True
                    break
                for finding in parse_youtube_search_items(
                    items,
                    matched_asset=term,
                    official_channels=official_channels,
                ):
                    if finding["external_id"] not in seen_ids:
                        seen_ids.add(finding["external_id"])
                        all_findings.append(finding)

        return all_findings, {
            "status": "partial" if quota_exhausted else "success",
            "queries_run": queries_run,
            "quota_exhausted": quota_exhausted,
            "findings_submitted": len(all_findings),
        }


def main() -> None:
    BrandYouTubeConnector().main()


if __name__ == "__main__":
    main()
