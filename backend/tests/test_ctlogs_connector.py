"""Tests for Plan 048 / Wave 2 / batch-08: Brand CT-Logs Combosquatting (phishing-ctlogs)."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest
from sqlalchemy import select

from app.models.phishing import PhishingDomain
from app.models.suppression import SuppressionRule
from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


def _load_ctlogs_module() -> ModuleType:
    repo_root = Path(__file__).resolve().parents[2]
    sdk_path = str(repo_root / "connectors" / "base")
    if sdk_path not in sys.path:
        sys.path.insert(0, sdk_path)
    mod_path = repo_root / "connectors" / "ctlogs" / "main.py"
    spec = importlib.util.spec_from_file_location("opendrp_ctlogs_main", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeStreamResponse:
    def __init__(self, status_code: int, payload: list[dict]) -> None:
        self.status_code = status_code
        self._raw = json.dumps(payload).encode("utf-8")

    async def aiter_bytes(self):
        yield self._raw


def test_extract_combosquat_findings_filters_owned_wildcards_and_deduplicates():
    mod = _load_ctlogs_module()
    records = [
        {
            "id": 1001,
            "name_value": "*.acme-login.com\nportal.acme.com\nnot a domain",
            "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
            "not_before": "2026-12-07T00:00:00",
        },
        {
            "id": 1002,
            "name_value": "acme-login.com\npay-acme.xyz",
            "issuer_name": "C=US, O=ZeroSSL",
            "not_before": "2026-12-07T01:00:00",
        },
        {
            "id": 1003,
            "name_value": "unrelated.example.org",
            "issuer_name": "C=US, O=Let's Encrypt",
        },
    ]
    findings = mod.extract_combosquat_findings(
        records,
        keyword="acme",
        owned_domains={"acme.com"},
    )
    domains = [f["phishing_domain"] for f in findings]
    assert domains == ["acme-login.com", "pay-acme.xyz"]
    assert findings[0]["detection_source"] == "ctlogs"
    assert findings[0]["attributes"]["ct_source"] == "crt.sh"
    assert findings[0]["attributes"]["issuer"] == "C=US, O=Let's Encrypt, CN=R3"


@pytest.mark.asyncio
async def test_ctlogs_connector_skips_short_keywords_and_submits_findings(monkeypatch):
    mod = _load_ctlogs_module()
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)

    connector = object.__new__(mod.CTLogsPhishingConnector)
    submitted: list[dict] = []

    async def fake_submit(job_id: str, batch: list[dict]):
        submitted.extend(batch)

    connector.submit_findings = fake_submit  # type: ignore[method-assign]
    queried_urls: list[str] = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str):
            queried_urls.append(url)
            yield _FakeStreamResponse(
                200,
                [
                    {
                        "id": 42,
                        "name_value": "acme-billing.net\nmail.acme.com",
                        "issuer_name": "Let's Encrypt",
                    }
                ],
            )

    with patch.object(mod.httpx, "AsyncClient", FakeClient):
        findings, result = await connector.run_scan(
            {
                "job_id": "job-ct-1",
                "assets": {
                    "domains": ["acme.com"],
                    "exclude": ["acme.com"],
                    "keyword_domains": [
                        {"value": "abc", "type": "keyword_domain"},  # too short (<4)
                        {"value": "acme", "type": "keyword_domain"},
                    ],
                },
            }
        )

    assert result["status"] == "success"
    assert result["keywords_queried"] == 1
    assert result["findings_submitted"] == 1
    assert len(queried_urls) == 1
    assert findings[0]["phishing_domain"] == "acme-billing.net"


@pytest.mark.asyncio
async def test_ctlogs_findings_respect_suppression_rules_on_ingest(db_session):
    db_session.add(
        SuppressionRule(
            scope="phishing",
            match_type="domain_suffix",
            pattern="amazonaws.com",
            reason="Cloud hosting noise",
            is_active=True,
        )
    )
    await db_session.commit()

    conn = await ConnectorService(db_session).register(
        name="phishing-ctlogs",
        connector_type="phishing",
        default_job_type="phishing.ctlogs",
    )
    specs = await load_modules(db_session)
    res = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=[
            {
                "phishing_domain": "acme-test.amazonaws.com",
                "matched_asset": "acme",
                "detection_source": "ctlogs",
            },
            {
                "phishing_domain": "acme-secure-portal.xyz",
                "matched_asset": "acme",
                "detection_source": "ctlogs",
            },
        ],
        connector_name=conn.name,
        connector_type=conn.connector_type,
        finding_kind="phishing",
        module_spec=specs["phishing"],
    )
    assert res.created == 1
    rows = list((await db_session.execute(select(PhishingDomain))).scalars().all())
    assert [r.phishing_domain for r in rows] == ["acme-secure-portal.xyz"]
