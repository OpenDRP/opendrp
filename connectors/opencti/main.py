"""OpenCTI Hybrid Connector (Plan 048 / Wave 2 / batch-07).

Connects OpenDRP to an existing OpenCTI instance via its native GraphQL API
using lightweight ``httpx`` (no heavy ``pycti`` dependency):

1. **Pull / Correlation** — queries OpenCTI ``stixCoreObjects`` for
   ``Indicator``, ``StixCyberObservable``, ``Incident``, and ``Report`` matches
   against monitored ``domain``, ``ip_address``, ``email_account``, and
   ``brand_name`` assets.
2. **Candidate Enrichment** — checks confirmed OpenDRP phishing candidates in
   OpenCTI and emits correlated findings linking directly to the OpenCTI entity.
3. **Optional Outbound Push** (``OPENCTI_PUSH_CONFIRMED=true``) — pushes
   confirmed phishing domains to OpenCTI as STIX ``Indicator`` objects labelled
   ``opendrp``.

All GraphQL responses are streamed through ``read_bounded`` with a strict byte
bound so memory stays bounded.
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.base import DEFAULT_SUBMIT_BATCH
from opendrp_connector.provider import read_bounded

log = structlog.get_logger()

_MAX_GRAPHQL_BYTES = int(os.environ.get("OPENCTI_MAX_RESPONSE_BYTES", str(2 * 1024 * 1024)))
_TIMEOUT_SECONDS = float(os.environ.get("OPENCTI_TIMEOUT_SECONDS", "15.0"))
_MAX_PAGE_SIZE = 50
_MAX_TERMS_PER_RUN = 100

_SEARCH_STIX_QUERY = """
query OpenDRPSearchStix($search: String!, $first: Int!) {
  stixCoreObjects(
    search: $search
    types: ["Indicator", "Stix-Cyber-Observable", "Incident", "Report"]
    first: $first
  ) {
    edges {
      node {
        id
        entity_type
        created_at
        ... on Indicator {
          name
          pattern
          x_opencti_score
        }
        ... on Incident {
          name
          description
        }
        ... on Report {
          name
          description
        }
        ... on StixCyberObservable {
          observable_value
        }
      }
    }
  }
}
"""

_PUSH_INDICATOR_MUTATION = """
mutation OpenDRPPushIndicator($input: IndicatorAddInput!) {
  indicatorAdd(input: $input) {
    id
    name
  }
}
"""


def normalize_opencti_base_url(raw: str | None) -> str | None:
    """Validate and normalize an operator-configured OpenCTI base URL."""
    if not raw or not isinstance(raw, str):
        return None
    candidate = raw.strip().rstrip("/")
    if not candidate:
        return None
    parsed = urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return candidate


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def parse_stix_edges(
    edges: list[dict[str, Any]],
    *,
    matched_asset: str,
    base_url: str,
    category_override: str | None = None,
) -> list[dict[str, Any]]:
    """Convert OpenCTI GraphQL edges into normalized threat_feed_match rows."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        node = edge.get("node")
        if not isinstance(node, dict):
            continue
        entity_id = str(node.get("id") or "").strip()
        entity_type = str(node.get("entity_type") or "StixObject").strip()
        label = (
            str(node.get("name") or node.get("observable_value") or node.get("pattern") or "")
            .strip()
        )
        if not entity_id or not label:
            continue
        indicator = f"{entity_type}:{label}"[:512]
        if indicator in seen:
            continue
        seen.add(indicator)
        score = node.get("x_opencti_score")
        desc = str(node.get("description") or "").strip()
        summary_parts = [f"OpenCTI {entity_type} matched '{matched_asset}': {label}"]
        if isinstance(score, int):
            summary_parts.append(f"score={score}")
        if desc:
            summary_parts.append(desc[:400])
        findings.append(
            {
                "matched_asset": matched_asset[:512],
                "feed": "opencti",
                "indicator": indicator,
                "category": (category_override or entity_type.lower().replace("-", "_"))[:100],
                "reference_url": f"{base_url}/dashboard/id/{entity_id}"[:512],
                "summary": "; ".join(summary_parts)[:1800],
            }
        )
    return findings


class OpenCTIClient:
    """Minimal async GraphQL client for OpenCTI using bounded response reads."""

    def __init__(self, base_url: str, token: str, *, timeout: float = _TIMEOUT_SECONDS) -> None:
        normalized = normalize_opencti_base_url(base_url)
        if not normalized:
            raise ValueError("OPENCTI_URL must be a valid http(s) URL")
        self.base_url = normalized
        self.graphql_url = f"{normalized}/graphql"
        self.token = token.strip()
        self.timeout = timeout

    async def _graphql(
        self,
        client: httpx.AsyncClient,
        query: str,
        variables: dict[str, Any],
    ) -> dict[str, Any] | None:
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "OpenDRP-OpenCTI/1.0",
        }
        try:
            async with client.stream(
                "POST",
                self.graphql_url,
                headers=headers,
                json={"query": query, "variables": variables},
            ) as resp:
                if resp.status_code in (401, 403):
                    log.warning("opencti_auth_rejected", status=resp.status_code)
                    return None
                if resp.status_code != 200:
                    log.warning("opencti_http_error", status=resp.status_code)
                    return None
                raw = await read_bounded(resp, _MAX_GRAPHQL_BYTES)
        except (httpx.HTTPError, OSError, ValueError) as exc:
            log.warning("opencti_request_failed", err=type(exc).__name__)
            return None

        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("errors"):
            log.warning("opencti_graphql_errors", count=len(payload["errors"]))
        data = payload.get("data")
        return data if isinstance(data, dict) else None

    async def search_term(
        self,
        client: httpx.AsyncClient,
        term: str,
        *,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        capped = max(1, min(int(limit), _MAX_PAGE_SIZE))
        data = await self._graphql(
            client,
            _SEARCH_STIX_QUERY,
            {"search": term, "first": capped},
        )
        if not data:
            return []
        container = data.get("stixCoreObjects")
        if not isinstance(container, dict):
            return []
        edges = container.get("edges")
        return edges if isinstance(edges, list) else []

    async def push_confirmed_domain(
        self,
        client: httpx.AsyncClient,
        *,
        domain: str,
        matched_asset: str,
    ) -> str | None:
        cleaned = domain.strip().lower().rstrip(".")
        if not cleaned:
            return None
        pattern = f"[domain-name:value = '{_stix_escape(cleaned)}']"
        variables = {
            "input": {
                "name": cleaned,
                "description": f"Confirmed phishing domain targeting {matched_asset} (detected by OpenDRP).",
                "pattern_type": "stix",
                "pattern": pattern,
                "x_opencti_main_observable_type": "Domain-Name",
                "x_opencti_score": 85,
                "objectLabel": ["opendrp", "phishing"],
            }
        }
        data = await self._graphql(client, _PUSH_INDICATOR_MUTATION, variables)
        if not data:
            return None
        created = data.get("indicatorAdd")
        if isinstance(created, dict) and created.get("id"):
            return str(created["id"])
        return None


class OpenCTIConnector(ConnectorBase):
    connector_type = "threat_feeds"
    default_job_type = "threat_feeds.opencti"
    finding_kind = "threat_feed_match"
    asset_types = ["domain", "ip_address", "email_account", "brand_name"]

    async def execute_job(self, job: dict) -> dict:
        job_id = str(job["id"])
        opencti_url = normalize_opencti_base_url(os.environ.get("OPENCTI_URL"))
        opencti_token = (os.environ.get("OPENCTI_TOKEN") or "").strip()
        if not opencti_url or not opencti_token:
            return {
                "status": "skipped",
                "reason": "OPENCTI_URL and OPENCTI_TOKEN must be configured",
                "findings_submitted": 0,
                "pushed": 0,
            }

        push_confirmed = (
            (os.environ.get("OPENCTI_PUSH_CONFIRMED") or "false").strip().lower()
            in ("1", "true", "yes")
        )
        assets = job.get("assets") or {}
        search_terms: list[str] = []
        for key in ("domains", "ips", "emails", "brand_names"):
            for val in assets.get(key) or []:
                cleaned = str(val).strip()
                if cleaned and cleaned not in search_terms:
                    search_terms.append(cleaned)
        search_terms = search_terms[:_MAX_TERMS_PER_RUN]
        candidates: list[dict[str, Any]] = list(assets.get("candidates") or [])[:50]

        gql = OpenCTIClient(opencti_url, opencti_token)
        all_findings: list[dict[str, Any]] = []
        pushed = 0

        async with httpx.AsyncClient(
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            for term in search_terms:
                edges = await gql.search_term(client, term, limit=15)
                all_findings.extend(
                    parse_stix_edges(edges, matched_asset=term, base_url=gql.base_url)
                )

            for cand in candidates:
                cand_domain = str(cand.get("value") or "").strip().lower()
                matched_asset = str(cand.get("matched_asset") or cand_domain).strip()
                if not cand_domain:
                    continue
                edges = await gql.search_term(client, cand_domain, limit=10)
                all_findings.extend(
                    parse_stix_edges(
                        edges,
                        matched_asset=matched_asset,
                        base_url=gql.base_url,
                        category_override="opencti_phishing_enrichment",
                    )
                )
                if push_confirmed:
                    created_id = await gql.push_confirmed_domain(
                        client, domain=cand_domain, matched_asset=matched_asset
                    )
                    if created_id:
                        pushed += 1

        submitted = 0
        for idx in range(0, len(all_findings), DEFAULT_SUBMIT_BATCH):
            batch = all_findings[idx : idx + DEFAULT_SUBMIT_BATCH]
            await self.submit_findings(job_id, batch)
            submitted += len(batch)

        return {
            "status": "success",
            "terms_queried": len(search_terms),
            "candidates_checked": len(candidates),
            "findings_submitted": submitted,
            "pushed": pushed,
        }


def main() -> None:
    connector = OpenCTIConnector()
    asyncio.run(connector.run_forever())


if __name__ == "__main__":
    main()
