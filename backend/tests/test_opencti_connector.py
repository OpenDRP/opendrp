"""Tests for Plan 048 / Wave 2 / batch-07: OpenCTI Hybrid GraphQL Connector."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import httpx
import pytest


def _load_opencti_module() -> ModuleType:
    repo_root = Path(__file__).resolve().parents[2]
    sdk_path = str(repo_root / "connectors" / "base")
    if sdk_path not in sys.path:
        sys.path.insert(0, sdk_path)
    mod_path = repo_root / "connectors" / "opencti" / "main.py"
    spec = importlib.util.spec_from_file_location("opendrp_opencti_main", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeStreamResponse:
    def __init__(self, status_code: int, payload: dict) -> None:
        self.status_code = status_code
        self._raw = json.dumps(payload).encode("utf-8")

    async def aiter_bytes(self):
        yield self._raw


def test_normalize_opencti_base_url():
    mod = _load_opencti_module()
    assert mod.normalize_opencti_base_url("https://opencti.example.com/") == "https://opencti.example.com"
    assert mod.normalize_opencti_base_url("http://opencti:8080/prefix/") == "http://opencti:8080/prefix"
    assert mod.normalize_opencti_base_url("ftp://opencti.example.com") is None
    assert mod.normalize_opencti_base_url("not-a-url") is None
    assert mod.normalize_opencti_base_url("") is None


def test_parse_stix_edges_deduplicates_and_formats_links():
    mod = _load_opencti_module()
    edges = [
        {
            "node": {
                "id": "ind-1",
                "entity_type": "Indicator",
                "name": "acme-login.xyz",
                "x_opencti_score": 90,
            }
        },
        {
            "node": {
                "id": "ind-1-dup",
                "entity_type": "Indicator",
                "name": "acme-login.xyz",
            }
        },
        {
            "node": {
                "id": "inc-2",
                "entity_type": "Incident",
                "name": "Acme Credential Phishing Wave",
                "description": "Active campaign targeting Acme employees.",
            }
        },
    ]
    findings = mod.parse_stix_edges(
        edges,
        matched_asset="acme.com",
        base_url="https://opencti.example.com",
    )
    assert len(findings) == 2
    assert findings[0]["feed"] == "opencti"
    assert findings[0]["reference_url"] == "https://opencti.example.com/dashboard/id/ind-1"
    assert "score=90" in findings[0]["summary"]
    assert findings[1]["category"] == "incident"
    assert findings[1]["reference_url"] == "https://opencti.example.com/dashboard/id/inc-2"


@pytest.mark.asyncio
async def test_opencti_client_search_pagination_cap_and_push():
    mod = _load_opencti_module()
    gql = mod.OpenCTIClient("https://opencti.example.com/", "octi-secret-token")
    calls: list[dict] = []

    class FakeClient:
        @asynccontextmanager
        async def stream(self, method: str, url: str, *, headers: dict, json: dict):
            calls.append({"method": method, "url": url, "headers": headers, "json": json})
            if "indicatorAdd" in json["query"]:
                yield _FakeStreamResponse(200, {"data": {"indicatorAdd": {"id": "ind-new-1", "name": "acme-login.xyz"}}})
            else:
                yield _FakeStreamResponse(
                    200,
                    {
                        "data": {
                            "stixCoreObjects": {
                                "edges": [
                                    {
                                        "node": {
                                            "id": "obs-1",
                                            "entity_type": "Domain-Name",
                                            "observable_value": "acme-login.xyz",
                                        }
                                    }
                                ]
                            }
                        }
                    },
                )

    fake_http = FakeClient()
    edges = await gql.search_term(fake_http, "acme.com", limit=500)
    assert len(edges) == 1
    assert calls[0]["url"] == "https://opencti.example.com/graphql"
    assert calls[0]["headers"]["Authorization"] == "Bearer octi-secret-token"
    assert calls[0]["json"]["variables"]["first"] == 50  # capped at _MAX_PAGE_SIZE

    created_id = await gql.push_confirmed_domain(
        fake_http, domain="acme-login.xyz", matched_asset="acme.com"
    )
    assert created_id == "ind-new-1"
    push_vars = calls[1]["json"]["variables"]["input"]
    assert push_vars["pattern"] == "[domain-name:value = 'acme-login.xyz']"
    assert "opendrp" in push_vars["objectLabel"]


@pytest.mark.asyncio
async def test_opencti_connector_execute_job_pull_enrich_and_push(monkeypatch):
    mod = _load_opencti_module()
    monkeypatch.setenv("OPENCTI_URL", "https://opencti.example.com")
    monkeypatch.setenv("OPENCTI_TOKEN", "octi-token")
    monkeypatch.setenv("OPENCTI_PUSH_CONFIRMED", "true")

    connector = object.__new__(mod.OpenCTIConnector)
    submitted_batches: list[list[dict]] = []

    async def fake_submit(job_id: str, batch: list[dict]):
        submitted_batches.append(batch)

    connector.submit_findings = fake_submit  # type: ignore[method-assign]

    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str, *, headers: dict, json: dict):
            if "indicatorAdd" in json["query"]:
                yield _FakeStreamResponse(200, {"data": {"indicatorAdd": {"id": "ind-pushed-1"}}})
            else:
                search_val = json["variables"]["search"]
                yield _FakeStreamResponse(
                    200,
                    {
                        "data": {
                            "stixCoreObjects": {
                                "edges": [
                                    {
                                        "node": {
                                            "id": f"id-{search_val}",
                                            "entity_type": "Indicator",
                                            "name": f"hit-{search_val}",
                                        }
                                    }
                                ]
                            }
                        }
                    },
                )

    with patch.object(mod.httpx, "AsyncClient", FakeAsyncClient):
        findings, result = await connector.run_scan(
            {
                "job_id": "job-1",
                "assets": {
                    "domains": ["acme.com"],
                    "brand_names": ["Acme"],
                    "candidates": [{"value": "acme-login.xyz", "matched_asset": "acme.com"}],
                },
            }
        )

    assert result["status"] == "success"
    assert result["terms_queried"] == 2
    assert result["candidates_checked"] == 1
    assert result["findings_submitted"] == 3
    assert result["pushed"] == 1
    assert len(findings) == 3
    assert any(item["category"] == "opencti_phishing_enrichment" for item in findings)


@pytest.mark.asyncio
async def test_opencti_connector_handles_missing_config_and_unreachable(monkeypatch):
    mod = _load_opencti_module()
    monkeypatch.delenv("OPENCTI_URL", raising=False)
    monkeypatch.delenv("OPENCTI_TOKEN", raising=False)

    connector = object.__new__(mod.OpenCTIConnector)
    skipped_findings, skipped = await connector.run_scan(
        {"job_id": "job-2", "assets": {"domains": ["acme.com"]}}
    )
    assert skipped_findings == []
    assert skipped["status"] == "skipped"
    assert skipped["findings_submitted"] == 0

    monkeypatch.setenv("OPENCTI_URL", "https://opencti.unreachable.test")
    monkeypatch.setenv("OPENCTI_TOKEN", "octi-token")

    class FailingClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, *args, **kwargs):
            raise httpx.ConnectError("connection refused")
            yield  # pragma: no cover

    with patch.object(mod.httpx, "AsyncClient", FailingClient):
        res_findings, res = await connector.run_scan(
            {"job_id": "job-3", "assets": {"domains": ["acme.com"]}}
        )
    assert res_findings == []
    assert res["status"] == "success"
    assert res["findings_submitted"] == 0
