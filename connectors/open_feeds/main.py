"""Zero-key Open Threat Feeds connector (Plan 048 / Wave 2 / batch-06).

Correlates monitored ``domain``, ``ip_address``, ``brand_name``, and
``keyword_domain`` assets against three community threat feeds requiring zero
API keys:

1. **URLhaus** (abuse.ch) — active malware/phishing distribution URLs matched
   against owned domains and IP addresses.
2. **OpenPhish** — active community phishing URLs matched against owned domains,
   domain keywords, and brand names.
3. **ransomware.live** — recent ransomware leak-site victim announcements
   matched against monitored brand names and domains (without Tor crawling).

Every third-party HTTP response is streamed through ``read_head`` with a strict
byte bound so memory stays predictable even on a 1 GB VPS.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.provider import read_head

log = structlog.get_logger()

_URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
_OPENPHISH_URL = "https://openphish.com/feed.txt"
_RANSOMWARE_URL = "https://api.ransomware.live/v2/recentvictims"

#: Strict per-feed read ceiling (4 MiB) so no feed can exhaust container memory.
_MAX_FEED_BYTES = int(os.environ.get("OPEN_FEEDS_MAX_BYTES", str(4 * 1024 * 1024)))
_FEED_TIMEOUT_SECONDS = float(os.environ.get("OPEN_FEEDS_TIMEOUT_SECONDS", "20.0"))
_MIN_KEYWORD_LEN = 4
_MIN_BRAND_LEN = 3


def _host_matches_domain(host: str, domain: str) -> bool:
    h = host.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    if not h or not d:
        return False
    return h == d or h.endswith("." + d)


def _extract_host(raw_url: str) -> str:
    try:
        parsed = urlsplit(raw_url.strip())
        return (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return ""


def _compile_word_pattern(term: str) -> re.Pattern[str]:
    return re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])")


def match_urlhaus_lines(
    raw_text: str,
    *,
    domains: list[str],
    ips: list[str],
) -> list[dict[str, Any]]:
    """Match URLhaus online URLs against owned domains and IP addresses."""
    norm_domains = [d.strip().lower().rstrip(".") for d in domains if d and d.strip()]
    norm_ips = {ip.strip().lower() for ip in ips if ip and ip.strip()}
    if not norm_domains and not norm_ips:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        host = _extract_host(url)
        if not host:
            continue

        matched_asset: str | None = None
        if host in norm_ips:
            matched_asset = host
        else:
            for dom in norm_domains:
                if _host_matches_domain(host, dom):
                    matched_asset = dom
                    break
        if not matched_asset:
            continue

        indicator = url[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        findings.append(
            {
                "matched_asset": matched_asset,
                "feed": "urlhaus",
                "indicator": indicator,
                "category": "malware_url",
                "reference_url": f"https://urlhaus.abuse.ch/browse.php?search={host}"[:512],
                "summary": f"Active URLhaus entry observed on monitored asset {matched_asset} (host={host}).",
            }
        )
    return findings


def match_openphish_lines(
    raw_text: str,
    *,
    domains: list[str],
    keywords: list[str],
    brand_names: list[str],
) -> list[dict[str, Any]]:
    """Match OpenPhish active URLs against owned domains, keywords, and brands."""
    norm_domains = [d.strip().lower().rstrip(".") for d in domains if d and d.strip()]
    search_terms: list[tuple[str, str]] = []
    for kw in keywords:
        cleaned = kw.strip().lower()
        if len(cleaned) >= _MIN_KEYWORD_LEN:
            search_terms.append((cleaned, kw.strip()))
    for brand in brand_names:
        cleaned = brand.strip().lower()
        if len(cleaned) >= _MIN_KEYWORD_LEN:
            search_terms.append((cleaned, brand.strip()))

    if not norm_domains and not search_terms:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        host = _extract_host(url)
        if not host:
            continue
        url_lower = url.lower()

        matched_asset: str | None = None
        for dom in norm_domains:
            if _host_matches_domain(host, dom) or dom in url_lower:
                matched_asset = dom
                break
        if not matched_asset:
            for term_lower, original_term in search_terms:
                if term_lower in host or term_lower in url_lower:
                    matched_asset = original_term
                    break
        if not matched_asset:
            continue

        indicator = url[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        findings.append(
            {
                "matched_asset": matched_asset,
                "feed": "openphish",
                "indicator": indicator,
                "category": "phishing_url",
                "reference_url": "https://openphish.com/"[:512],
                "summary": f"Active OpenPhish URL matched {matched_asset} (host={host}).",
            }
        )
    return findings


def match_ransomware_victims(
    victims: list[dict[str, Any]],
    *,
    brand_names: list[str],
    domains: list[str],
) -> list[dict[str, Any]]:
    """Match ransomware.live recent victim entries against brands and domains."""
    brand_patterns = [
        (b.strip(), _compile_word_pattern(b.strip()))
        for b in brand_names
        if b and len(b.strip()) >= _MIN_BRAND_LEN
    ]
    norm_domains = [d.strip().lower().rstrip(".") for d in domains if d and d.strip()]
    if not brand_patterns and not norm_domains:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in victims:
        if not isinstance(entry, dict):
            continue
        victim_name = str(entry.get("victim") or entry.get("post_title") or "").strip()
        group_name = str(entry.get("group") or entry.get("group_name") or "unknown").strip()
        website = str(entry.get("website") or "").strip().lower()
        description = str(entry.get("description") or "").strip()
        post_url = str(entry.get("post_url") or entry.get("permalink") or "").strip()
        discovered = str(entry.get("discovered") or entry.get("published") or "").strip()

        haystack = f"{victim_name} {website} {description}"
        matched_asset: str | None = None
        for dom in norm_domains:
            if dom in website or _compile_word_pattern(dom).search(haystack):
                matched_asset = dom
                break
        if not matched_asset:
            for brand_orig, pattern in brand_patterns:
                if pattern.search(haystack):
                    matched_asset = brand_orig
                    break
        if not matched_asset:
            continue

        indicator = f"{group_name}:{victim_name or matched_asset}"[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        summary_parts = [f"Ransomware group '{group_name}' listed '{victim_name or matched_asset}'"]
        if discovered:
            summary_parts.append(f"discovered {discovered}")
        if website:
            summary_parts.append(f"website={website}")
        findings.append(
            {
                "matched_asset": matched_asset,
                "feed": "ransomware_live",
                "indicator": indicator,
                "category": "ransomware_victim",
                "reference_url": (post_url or "https://www.ransomware.live/")[:512],
                "summary": "; ".join(summary_parts)[:1800],
            }
        )
    return findings


async def _fetch_bounded_bytes(
    client: httpx.AsyncClient, url: str
) -> tuple[bytes | None, str | None]:
    try:
        async with client.stream("GET", url) as resp:
            if resp.status_code != 200:
                log.warning("open_feeds_http_status", url=url, status=resp.status_code)
                return None, f"{url}: HTTP {resp.status_code}"
            return await read_head(resp, _MAX_FEED_BYTES), None
    except (httpx.HTTPError, OSError) as exc:
        log.warning("open_feeds_fetch_failed", url=url, err=type(exc).__name__)
        return None, f"{url}: {type(exc).__name__}"


class OpenFeedsConnector(ConnectorBase):
    connector_type = "threat_feeds"
    default_job_type = "threat_feeds.open"
    finding_kind = "threat_feed_match"
    asset_types = ["domain", "ip_address", "brand_name", "keyword_domain"]

    async def run_scan(self, work: dict[str, Any]) -> tuple[list[dict], dict]:
        assets = work.get("params") or work.get("assets") or {}
        domains: list[str] = list(assets.get("domains") or [])
        ips: list[str] = list(assets.get("ips") or [])
        brand_names: list[str] = list(assets.get("brand_names") or [])
        keywords: list[str] = [
            str(item.get("value") or "").strip()
            for item in (assets.get("keyword_domains") or [])
            if isinstance(item, dict) and item.get("type") == "keyword_domain"
        ]

        if not (domains or ips or brand_names or keywords):
            return [], {"status": "success", "findings_submitted": 0, "feeds_checked": 0}

        all_findings: list[dict[str, Any]] = []
        feeds_checked = 0
        feeds_attempted = 0
        errors: list[str] = []

        async with httpx.AsyncClient(
            timeout=_FEED_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": "OpenDRP-OpenFeeds/1.0"},
        ) as client:
            if domains or ips:
                feeds_attempted += 1
                raw_urlhaus, err = await _fetch_bounded_bytes(client, _URLHAUS_URL)
                if err is not None:
                    errors.append(err)
                elif raw_urlhaus is not None:
                    feeds_checked += 1
                    all_findings.extend(
                        match_urlhaus_lines(
                            raw_urlhaus.decode("utf-8", errors="replace"),
                            domains=domains,
                            ips=ips,
                        )
                    )

            if domains or keywords or brand_names:
                feeds_attempted += 1
                raw_openphish, err = await _fetch_bounded_bytes(client, _OPENPHISH_URL)
                if err is not None:
                    errors.append(err)
                elif raw_openphish is not None:
                    feeds_checked += 1
                    all_findings.extend(
                        match_openphish_lines(
                            raw_openphish.decode("utf-8", errors="replace"),
                            domains=domains,
                            keywords=keywords,
                            brand_names=brand_names,
                        )
                    )

            if brand_names or domains:
                feeds_attempted += 1
                raw_ransom, err = await _fetch_bounded_bytes(client, _RANSOMWARE_URL)
                if err is not None:
                    errors.append(err)
                elif raw_ransom is not None:
                    feeds_checked += 1
                    try:
                        parsed = json.loads(raw_ransom.decode("utf-8", errors="replace"))
                    except ValueError:
                        errors.append("ransomware.live: invalid_json")
                        parsed = []
                    if isinstance(parsed, list):
                        all_findings.extend(
                            match_ransomware_victims(
                                parsed,
                                brand_names=brand_names,
                                domains=domains,
                            )
                        )

        if errors and feeds_checked == 0 and feeds_attempted > 0:
            status = "error"
        elif errors:
            status = "partial"
        else:
            status = "success"

        summary: dict[str, Any] = {
            "status": status,
            "feeds_checked": feeds_checked,
            "findings_submitted": len(all_findings),
        }
        if errors:
            summary["errors"] = errors[:10]
            summary["error_message"] = "; ".join(errors[:3])
        return all_findings, summary


def main() -> None:
    OpenFeedsConnector().main()


if __name__ == "__main__":
    main()
