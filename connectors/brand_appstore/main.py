"""Apple App Store Brand Protection connector (Plan 048 / Wave 3 / batch-11).

Queries the official, zero-key Apple iTunes Search API
(``https://itunes.apple.com/search``) for monitored ``brand_name`` and
``keyword_title`` assets to detect impersonating iOS/macOS applications.

Safety & noise controls:
- Zero API keys required; bounded streaming reads via SDK ``read_head``.
- Filters out operator-configured official bundle IDs
  (``BRAND_APPSTORE_OFFICIAL_BUNDLES``) and seller names
  (``BRAND_APPSTORE_OFFICIAL_SELLERS``), plus Core ``suppression_rules``
  (``official_app_id`` / ``official_handle``).
- Enforces minimum term length (>= 3 chars) and per-term pacing.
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
from opendrp_connector.provider import read_head

log = structlog.get_logger()

_ITUNES_SEARCH_URL = "https://itunes.apple.com/search"
_APPLE_REPORT_URL = "https://www.apple.com/legal/internet-services/itunes/appstorenotices/"
_MAX_BODY_BYTES = int(os.environ.get("BRAND_APPSTORE_MAX_BYTES", str(2 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("BRAND_APPSTORE_TIMEOUT_SECONDS", "15.0"))
_PACE_SECONDS = float(os.environ.get("BRAND_APPSTORE_PACE_SECONDS", "0.5"))
_LIMIT_PER_TERM = min(max(int(os.environ.get("BRAND_APPSTORE_LIMIT", "25")), 1), 50)
_COUNTRY = (os.environ.get("BRAND_APPSTORE_COUNTRY") or "us").strip().lower()[:2] or "us"
_MIN_TERM_LEN = 3


def _parse_csv_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def parse_itunes_results(
    results: list[dict[str, Any]],
    *,
    matched_asset: str,
    official_bundles: set[str] | None = None,
    official_sellers: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Normalize Apple iTunes Search API software items into brand_abuse findings."""
    bundles = official_bundles or set()
    sellers = official_sellers or set()
    term_lower = matched_asset.strip().lower()
    if len(term_lower) < _MIN_TERM_LEN:
        return []

    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for row in results:
        if not isinstance(row, dict):
            continue
        track_id = row.get("trackId")
        bundle_id = str(row.get("bundleId") or "").strip()
        track_name = str(row.get("trackName") or "").strip()
        seller = str(row.get("sellerName") or row.get("artistName") or "").strip()
        track_url = str(row.get("trackViewUrl") or "").strip()

        if not track_name or not (track_id or bundle_id):
            continue
        if bundle_id and bundle_id.lower() in bundles:
            continue
        if seller and seller.lower() in sellers:
            continue

        # Require the monitored brand term to appear in the app title or bundle ID.
        if term_lower not in track_name.lower() and term_lower not in bundle_id.lower():
            continue

        external_id = str(track_id or bundle_id)[:255]
        if external_id in seen_ids:
            continue
        seen_ids.add(external_id)

        handle_or_app_id = (bundle_id or external_id)[:255]
        url = track_url or f"https://apps.apple.com/app/id{external_id}"
        desc = str(row.get("description") or "").strip().replace("\n", " ")[:240]
        summary = f"iOS/macOS app '{track_name}' ({handle_or_app_id}) by {seller or 'unknown publisher'}"
        if desc:
            summary = f"{summary}: {desc}"

        findings.append(
            {
                "matched_asset": matched_asset.strip()[:512],
                "platform": "apple_appstore",
                "external_id": external_id,
                "handle_or_app_id": handle_or_app_id,
                "display_name": track_name[:255],
                "publisher_or_owner": (seller or "unknown")[:255],
                "url": url[:512],
                "report_url": _APPLE_REPORT_URL,
                "summary": summary[:1000],
            }
        )
    return findings


async def _search_itunes(
    client: httpx.AsyncClient, term: str
) -> tuple[list[dict[str, Any]], str | None]:
    params = urlencode(
        {
            "term": term.strip(),
            "entity": "software",
            "country": _COUNTRY,
            "limit": _LIMIT_PER_TERM,
        }
    )
    url = f"{_ITUNES_SEARCH_URL}?{params}"
    try:
        async with client.stream("GET", url) as resp:
            if resp.status_code != 200:
                log.warning("brand_appstore_http_status", term=term, status=resp.status_code)
                return [], f"{term}: HTTP {resp.status_code}"
            raw = await read_head(resp, _MAX_BODY_BYTES)
    except (httpx.HTTPError, OSError) as exc:
        log.warning("brand_appstore_fetch_failed", term=term, err=type(exc).__name__)
        return [], f"{term}: {type(exc).__name__}"

    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return [], f"{term}: invalid_json"
    results = payload.get("results") if isinstance(payload, dict) else None
    return (results if isinstance(results, list) else []), None


class BrandAppStoreConnector(ConnectorBase):
    connector_type = "brand_abuse"
    default_job_type = "brand_abuse.appstore"
    finding_kind = "brand_abuse"
    asset_types = ["brand_name", "keyword_title"]

    async def run_scan(self, work: dict[str, Any]) -> tuple[list[dict], dict]:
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
            return [], {"status": "success", "terms_queried": 0, "findings_submitted": 0}

        official_bundles = _parse_csv_set(os.environ.get("BRAND_APPSTORE_OFFICIAL_BUNDLES"))
        official_sellers = _parse_csv_set(os.environ.get("BRAND_APPSTORE_OFFICIAL_SELLERS"))

        all_findings: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        errors: list[str] = []
        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-BrandAppStore/1.0", "Accept": "application/json"},
        ) as client:
            for idx, term in enumerate(terms):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                rows, err = await _search_itunes(client, term)
                if err is not None:
                    errors.append(err)
                    continue
                for item in parse_itunes_results(
                    rows,
                    matched_asset=term,
                    official_bundles=official_bundles,
                    official_sellers=official_sellers,
                ):
                    if item["external_id"] not in seen_keys:
                        seen_keys.add(item["external_id"])
                        all_findings.append(item)

        if errors and len(errors) >= len(terms):
            status = "error"
        elif errors:
            status = "partial"
        else:
            status = "success"

        summary: dict[str, Any] = {
            "status": status,
            "terms_queried": len(terms),
            "findings_submitted": len(all_findings),
        }
        if errors:
            summary["errors"] = errors[:20]
            summary["error_message"] = "; ".join(errors[:3])
        return all_findings, summary


def main() -> None:
    BrandAppStoreConnector().main()


if __name__ == "__main__":
    main()
