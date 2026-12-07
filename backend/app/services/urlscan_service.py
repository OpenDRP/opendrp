"""Chromium-free visual enrichment via urlscan.io (Plan 048 batch-05).

Queries urlscan.io for existing scans of a phishing candidate domain and, when
an API key is configured and no scan exists (or ``force_submit`` is requested),
submits an unlisted scan. Only validated ``https://urlscan.io/...`` screenshot
and report URLs are stored so the SPA never renders untrusted origins.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import structlog
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import BadRequestException
from app.core.outbound import validate_domain_target
from app.models.phishing import PhishingDomain
from app.services.settings_service import SettingsService

log = structlog.get_logger()

_URLSCAN_API_BASE = "https://urlscan.io/api/v1"
_URLSCAN_WEB_ORIGIN = "https://urlscan.io/"
_URLSCAN_TIMEOUT_SECONDS = 12.0
_UUID_RE = re.compile(r"^[0-9a-fA-F-]{8,64}$")


def safe_urlscan_url(raw: str | None) -> str | None:
    """Accept only HTTPS URLs hosted on urlscan.io."""
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or len(candidate) > 1024:
        return None
    parsed = urlsplit(candidate)
    if parsed.scheme != "https" or parsed.hostname != "urlscan.io":
        return None
    return candidate


def classify_urlscan_verdict(result_payload: dict[str, Any] | None) -> str:
    """Derive a compact verdict vocabulary from urlscan.io result JSON."""
    if not isinstance(result_payload, dict):
        return "unknown"
    verdicts = result_payload.get("verdicts")
    if not isinstance(verdicts, dict):
        return "unknown"
    overall = verdicts.get("overall")
    if not isinstance(overall, dict):
        return "unknown"
    if overall.get("malicious") is True:
        return "malicious"
    score = overall.get("score")
    if isinstance(score, (int, float)):
        if score >= 50:
            return "malicious"
        if score > 0:
            return "suspicious"
    if overall.get("hasVerdicts") is True:
        return "benign"
    return "unknown"


def _parse_search_hit(hit: dict[str, Any]) -> dict[str, Any]:
    raw_task = hit.get("task")
    task: dict[str, Any] = raw_task if isinstance(raw_task, dict) else {}
    raw_page = hit.get("page")
    page: dict[str, Any] = raw_page if isinstance(raw_page, dict) else {}
    raw_uuid = str(hit.get("_id") or task.get("uuid") or "").strip()
    scan_uuid = raw_uuid if _UUID_RE.match(raw_uuid) else None

    screenshot_url = safe_urlscan_url(hit.get("screenshot"))
    if not screenshot_url and scan_uuid:
        screenshot_url = f"{_URLSCAN_WEB_ORIGIN}screenshots/{scan_uuid}.png"

    result_url = safe_urlscan_url(hit.get("result"))
    if result_url and "/api/v1/result/" in result_url and scan_uuid:
        result_url = f"{_URLSCAN_WEB_ORIGIN}result/{scan_uuid}/"
    elif not result_url and scan_uuid:
        result_url = f"{_URLSCAN_WEB_ORIGIN}result/{scan_uuid}/"

    page_title = page.get("title")
    final_url = page.get("url")
    return {
        "uuid": scan_uuid,
        "screenshot_url": screenshot_url,
        "result_url": result_url,
        "page_title": str(page_title).strip()[:512] if isinstance(page_title, str) and page_title.strip() else None,
        "final_url": str(final_url).strip()[:1024] if isinstance(final_url, str) and final_url.strip() else None,
    }


async def enrich_threat_with_urlscan(
    db: AsyncSession,
    threat: PhishingDomain,
    *,
    force_submit: bool = False,
) -> dict[str, Any]:
    """Query urlscan.io (or submit an unlisted scan) and persist visual evidence."""
    try:
        domain = validate_domain_target(threat.phishing_domain)
    except ValueError as exc:
        raise BadRequestException(f"Invalid phishing domain for urlscan enrichment: {exc}") from exc

    settings_row = await SettingsService(db).get_singleton()
    api_key = (settings_row.urlscan_api_key_decrypted or "").strip() or None

    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "OpenDRP-Urlscan/1.0",
    }
    if api_key:
        headers["API-Key"] = api_key

    now_utc = datetime.now(timezone.utc)
    found: dict[str, Any] | None = None
    verdict = "unknown"
    status_label = "not_found"

    try:
        async with httpx.AsyncClient(
            timeout=_URLSCAN_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            if not force_submit:
                search_url = f"{_URLSCAN_API_BASE}/search/?q={quote(f'page.domain:{domain}', safe='')}&size=1"
                resp = await client.get(search_url, headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    results = data.get("results") if isinstance(data, dict) else None
                    if isinstance(results, list) and results and isinstance(results[0], dict):
                        found = _parse_search_hit(results[0])
                        status_label = "enriched"
                        if found["uuid"]:
                            res_url = f"{_URLSCAN_API_BASE}/result/{found['uuid']}/"
                            res_resp = await client.get(res_url, headers=headers)
                            if res_resp.status_code == 200:
                                res_json = res_resp.json()
                                verdict = classify_urlscan_verdict(res_json)
                                page_obj = res_json.get("page") if isinstance(res_json, dict) else None
                                if isinstance(page_obj, dict):
                                    if not found["page_title"] and isinstance(page_obj.get("title"), str):
                                        found["page_title"] = page_obj["title"].strip()[:512] or None
                                    if not found["final_url"] and isinstance(page_obj.get("url"), str):
                                        found["final_url"] = page_obj["url"].strip()[:1024] or None

            if found is None and api_key:
                submit_resp = await client.post(
                    f"{_URLSCAN_API_BASE}/scan/",
                    headers=headers,
                    json={"url": f"https://{domain}", "visibility": "unlisted"},
                )
                if submit_resp.status_code in (200, 201):
                    sub = submit_resp.json()
                    raw_uuid = str(sub.get("uuid") or "").strip()
                    scan_uuid = raw_uuid if _UUID_RE.match(raw_uuid) else None
                    found = {
                        "uuid": scan_uuid,
                        "screenshot_url": f"{_URLSCAN_WEB_ORIGIN}screenshots/{scan_uuid}.png" if scan_uuid else None,
                        "result_url": safe_urlscan_url(sub.get("result"))
                        or (f"{_URLSCAN_WEB_ORIGIN}result/{scan_uuid}/" if scan_uuid else None),
                        "page_title": None,
                        "final_url": f"https://{domain}",
                    }
                    verdict = "pending"
                    status_label = "submitted"
                elif submit_resp.status_code == 429:
                    raise BadRequestException("urlscan.io rate limit reached; try again later")
                elif submit_resp.status_code in (401, 403):
                    raise BadRequestException("urlscan.io rejected the configured API key")
                else:
                    raise BadRequestException(f"urlscan.io scan submission failed (HTTP {submit_resp.status_code})")
            elif found is None and force_submit and not api_key:
                raise BadRequestException(
                    "urlscan.io API key is required to submit a new scan (configure it in Settings)"
                )
    except BadRequestException:
        raise
    except httpx.TimeoutException as exc:
        raise BadRequestException("urlscan.io request timed out") from exc
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("urlscan_enrichment_failed", domain=domain, err=type(exc).__name__)
        raise BadRequestException("urlscan.io is currently unavailable") from exc

    if found is not None:
        threat.urlscan_uuid = found["uuid"]
        threat.urlscan_screenshot_url = found["screenshot_url"]
        threat.urlscan_result_url = found["result_url"]
        threat.urlscan_verdict = verdict
        threat.urlscan_page_title = found["page_title"]
        threat.urlscan_final_url = found["final_url"]
        threat.urlscan_checked_at = now_utc
        await db.flush()

    return {
        "threat_id": threat.id,
        "status": status_label,
        "urlscan_uuid": threat.urlscan_uuid,
        "urlscan_screenshot_url": threat.urlscan_screenshot_url,
        "urlscan_result_url": threat.urlscan_result_url,
        "urlscan_verdict": threat.urlscan_verdict,
        "urlscan_page_title": threat.urlscan_page_title,
        "urlscan_final_url": threat.urlscan_final_url,
        "urlscan_checked_at": threat.urlscan_checked_at,
    }
