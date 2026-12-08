"""GitHub Code & Secret Leak connector (Plan 048 / Wave 2 / batch-09).

Queries the official GitHub Code Search REST API (``/search/code``) combining
monitored assets with high-signal secret/config patterns, redacts all detected
credential values before submission, deduplicates by ``(repo_full_name,
file_path)``, and honours GitHub secondary rate limits (``Retry-After``).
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
from opendrp_connector.base import DEFAULT_SUBMIT_BATCH
from opendrp_connector.provider import read_bounded

log = structlog.get_logger()

_GITHUB_SEARCH_URL = "https://api.github.com/search/code"
_MAX_BODY_BYTES = int(os.environ.get("GITHUB_LEAKS_MAX_BYTES", str(2 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("GITHUB_LEAKS_TIMEOUT_SECONDS", "15.0"))
_PACE_SECONDS = float(os.environ.get("GITHUB_LEAKS_PACE_SECONDS", "6.5"))
_MAX_QUERIES_PER_RUN = int(os.environ.get("GITHUB_LEAKS_MAX_QUERIES", "15"))
_MAX_RESULTS_PER_QUERY = 20
_MIN_KEYWORD_LEN = 4

#: High-signal search suffixes combined with each monitored domain/keyword.
SECRET_QUERY_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("env_or_secret", '"{term}" (filename:.env OR "API_KEY" OR "SECRET_KEY")'),
    ("credentials", '"{term}" ("password" OR "client_secret" OR "PRIVATE KEY")'),
)

#: Patterns redacted from any snippet before it ever leaves the connector.
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,255}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"(?i)([A-Za-z0-9_]*?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[A-Za-z0-9_]*\s*[:=]\s*['\"]?)([^\s'\"`,;]{4,})"
        ),
        r"\1[REDACTED]",
    ),
)


def redact_snippet(raw: str | None) -> str:
    """Redact credentials, tokens, and private keys from a code fragment."""
    if not raw:
        return ""
    text = str(raw)
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text.strip()[:1200]


def parse_github_code_items(
    items: list[dict[str, Any]],
    *,
    matched_asset: str,
    secret_pattern: str,
    seen_keys: set[tuple[str, str]],
) -> list[dict[str, Any]]:
    """Convert GitHub /search/code items into deduplicated, redacted code_leak rows."""
    findings: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        repo_obj = item.get("repository")
        repo_full_name = (
            str(repo_obj.get("full_name") or "").strip()
            if isinstance(repo_obj, dict)
            else ""
        )
        file_path = str(item.get("path") or "").strip()
        html_url = str(item.get("html_url") or "").strip()
        if not repo_full_name or not file_path or not html_url:
            continue
        key = (repo_full_name.lower(), file_path)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        fragments: list[str] = []
        for match in item.get("text_matches") or []:
            if isinstance(match, dict) and isinstance(match.get("fragment"), str):
                fragments.append(match["fragment"])
        snippet = redact_snippet("\n...\n".join(fragments))

        findings.append(
            {
                "matched_asset": matched_asset[:512],
                "repo_full_name": repo_full_name[:512],
                "file_path": file_path[:512],
                "html_url": html_url[:512],
                "secret_pattern": secret_pattern[:128],
                "snippet_redacted": snippet or "Matched code search pattern (no preview fragment).",
            }
        )
    return findings


async def _search_github_code(
    client: httpx.AsyncClient,
    *,
    query: str,
    token: str,
) -> tuple[list[dict[str, Any]], int | None]:
    """Run one GitHub code search query.

    Returns ``(items, retry_after_seconds)``. A non-None ``retry_after_seconds``
    signals that GitHub rate-limited the connector and callers should stop.
    """
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.text-match+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "OpenDRP-GitHubLeaks/1.0",
    }
    url = f"{_GITHUB_SEARCH_URL}?q={quote(query, safe='')}&per_page={_MAX_RESULTS_PER_QUERY}"
    try:
        async with client.stream("GET", url, headers=headers) as resp:
            if resp.status_code in (403, 429):
                retry_hdr = resp.headers.get("Retry-After")
                try:
                    retry_sec = int(retry_hdr) if retry_hdr else 60
                except ValueError:
                    retry_sec = 60
                log.warning(
                    "github_leaks_rate_limited",
                    status=resp.status_code,
                    retry_after=retry_sec,
                )
                return [], retry_sec
            if resp.status_code != 200:
                log.warning("github_leaks_http_error", status=resp.status_code)
                return [], None
            raw = await read_bounded(resp, _MAX_BODY_BYTES)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        log.warning("github_leaks_request_failed", err=type(exc).__name__)
        return [], None

    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return [], None
    items = payload.get("items") if isinstance(payload, dict) else None
    return (items if isinstance(items, list) else []), None


class GitHubLeaksConnector(ConnectorBase):
    connector_type = "leaks"
    default_job_type = "leaks.github"
    finding_kind = "secret_leak"
    asset_types = ["domain", "keyword_domain"]

    async def execute_job(self, job: dict) -> dict:
        job_id = str(job["id"])
        token = (os.environ.get("GITHUB_LEAKS_TOKEN") or "").strip()
        if not token:
            return {
                "status": "skipped",
                "reason": "GITHUB_LEAKS_TOKEN is not configured",
                "queries_run": 0,
                "findings_submitted": 0,
            }

        assets = job.get("assets") or {}
        terms: list[str] = []
        for dom in assets.get("domains") or []:
            cleaned = str(dom).strip().lower()
            if cleaned and cleaned not in terms:
                terms.append(cleaned)
        for item in assets.get("keyword_domains") or []:
            if isinstance(item, dict) and item.get("type") == "keyword_domain":
                cleaned = str(item.get("value") or "").strip()
                if len(cleaned) >= _MIN_KEYWORD_LEN and cleaned not in terms:
                    terms.append(cleaned)
        for brand in assets.get("brand_names") or []:
            cleaned = str(brand).strip()
            if len(cleaned) >= _MIN_KEYWORD_LEN and cleaned not in terms:
                terms.append(cleaned)

        if not terms:
            return {"status": "success", "queries_run": 0, "findings_submitted": 0}

        plan: list[tuple[str, str, str]] = []
        for term in terms:
            for pattern_name, tmpl in SECRET_QUERY_TEMPLATES:
                plan.append((term, pattern_name, tmpl.format(term=term)))
        plan = plan[:_MAX_QUERIES_PER_RUN]

        seen_keys: set[tuple[str, str]] = set()
        all_findings: list[dict[str, Any]] = []
        queries_run = 0
        rate_limited = False

        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            for idx, (term, pattern_name, query) in enumerate(plan):
                if idx > 0 and _PACE_SECONDS > 0:
                    await asyncio.sleep(_PACE_SECONDS)
                items, retry_after = await _search_github_code(
                    client, query=query, token=token
                )
                queries_run += 1
                if retry_after is not None:
                    rate_limited = True
                    break
                all_findings.extend(
                    parse_github_code_items(
                        items,
                        matched_asset=term,
                        secret_pattern=pattern_name,
                        seen_keys=seen_keys,
                    )
                )

        submitted = 0
        for idx in range(0, len(all_findings), DEFAULT_SUBMIT_BATCH):
            batch = all_findings[idx : idx + DEFAULT_SUBMIT_BATCH]
            await self.submit_findings(job_id, batch)
            submitted += len(batch)

        return {
            "status": "partial" if rate_limited else "success",
            "queries_run": queries_run,
            "rate_limited": rate_limited,
            "findings_submitted": submitted,
        }


def main() -> None:
    connector = GitHubLeaksConnector()
    asyncio.run(connector.run_forever())


if __name__ == "__main__":
    main()
