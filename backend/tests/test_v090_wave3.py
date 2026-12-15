"""Regression & wire-contract tests for ExecPlan 050 Wave 3 (v0.9.0)."""

from __future__ import annotations

from contextlib import asynccontextmanager
import importlib.util
from pathlib import Path
import socket
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.core.config import settings
from app.models.dns_observation import DNSObservation
from app.models.phishing import PhishingDomain
from app.schemas.connector import BreachFinding, PhishingFinding
from app.services import domain_posture_service, oidc_service, takedown_service

_ROOT = Path(__file__).resolve().parents[2]
_SDK = _ROOT / "connectors" / "base"
if _SDK.is_dir() and str(_SDK) not in sys.path:
    sys.path.insert(0, str(_SDK))


def _load_connector_module(relpath: str, name: str):
    path = _ROOT / relpath
    if not path.is_file():
        pytest.skip(f"connector module {relpath} not present")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_oidc_allowed_domains_and_production_jit_guard(monkeypatch):
    monkeypatch.setattr(settings, "OIDC_ALLOWED_DOMAINS", "acme.com, corp.example")
    monkeypatch.setattr(settings, "APP_ENV", "production")

    assert oidc_service.validate_oidc_email_domain("alice@acme.com", {}, is_new_user=True) is None
    assert (
        oidc_service.validate_oidc_email_domain("alice@acme.com", {"hd": "acme.com"}, is_new_user=True)
        is None
    )
    assert (
        oidc_service.validate_oidc_email_domain("alice@acme.com", {"hd": "evil.com"}, is_new_user=True)
        is not None
    )
    assert oidc_service.validate_oidc_email_domain("stranger@gmail.com", {}, is_new_user=True) is not None

    # In production, empty OIDC_ALLOWED_DOMAINS must refuse JIT auto-provisioning
    monkeypatch.setattr(settings, "OIDC_ALLOWED_DOMAINS", "")
    assert oidc_service.validate_oidc_email_domain("new@acme.com", {}, is_new_user=True) is not None
    # Existing pre-created accounts remain allowed
    assert oidc_service.validate_oidc_email_domain("existing@acme.com", {}, is_new_user=False) is None


@pytest.mark.asyncio
async def test_oidc_login_start_returns_503_on_discovery_error(client, monkeypatch):
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "client-1")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "secret-1")

    with patch(
        "app.services.oidc_service.discover_oidc_metadata",
        AsyncMock(side_effect=httpx.ConnectTimeout("timeout")),
    ):
        resp = await client.get("/api/v1/auth/oidc/login")
    assert resp.status_code == 503


@pytest.mark.asyncio
async def test_hudsonrock_and_ctlogs_consume_core_params_and_pass_wire_schemas():
    hr = _load_connector_module("connectors/hudsonrock/main.py", "v090_hr")
    ct = _load_connector_module("connectors/ctlogs/main.py", "v090_ct")

    class _FakeResp:
        def __init__(self, status_code: int, body: bytes):
            self.status_code = status_code
            self._body = body

        async def aiter_bytes(self):
            yield self._body

    class _FakeClient:
        def __init__(self, status_code: int, body: bytes):
            self._status = status_code
            self._body = body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str):
            yield _FakeResp(self._status, self._body)

    # 1. Hudson Rock consumes Core `params` and outputs valid BreachFinding
    hr_conn = object.__new__(hr.HudsonRockConnector)
    hr_body = b'{"employees": 2, "users": 5, "third_parties": 1}'
    with patch.object(hr.httpx, "AsyncClient", lambda **kw: _FakeClient(200, hr_body)):
        findings, summary = await hr_conn.run_scan(
            {"job_id": "j1", "params": {"domains": ["acme.com"]}}
        )
    assert summary["status"] == "success"
    assert len(findings) == 1
    validated_breach = BreachFinding.model_validate(findings[0])
    assert validated_breach.matched_domain == "acme.com"
    assert validated_breach.exposure_kind == "stealer_log"
    assert validated_breach.attributes.get("metadata_incomplete") is True

    # HTTP 429 must report status="error" rather than silent "success"
    with patch.object(hr.httpx, "AsyncClient", lambda **kw: _FakeClient(429, b"rate limited")):
        findings_err, summary_err = await hr_conn.run_scan(
            {"job_id": "j2", "params": {"domains": ["acme.com"]}}
        )
    assert findings_err == []
    assert summary_err["status"] == "error"

    # 2. CTLogs consumes Core `params` and outputs valid PhishingFinding
    ct_conn = object.__new__(ct.CTLogsPhishingConnector)
    ct_body = (
        b'[{"id": 123, "common_name": "acme-login.evil.com", '
        b'"name_value": "acme-login.evil.com", "issuer_name": "LE", "not_before": "2026-12-01T00:00:00"}]'
    )
    with patch.object(ct.httpx, "AsyncClient", lambda **kw: _FakeClient(200, ct_body)):
        ct_findings, ct_summary = await ct_conn.run_scan(
            {
                "job_id": "j3",
                "params": {
                    "domains": ["acme.com"],
                    "exclude": ["acme.com"],
                    "keyword_domains": [{"type": "keyword_domain", "value": "acme"}],
                },
            }
        )
    assert ct_summary["status"] == "success"
    assert len(ct_findings) == 1
    validated_phish = PhishingFinding.model_validate(ct_findings[0])
    assert validated_phish.phishing_domain == "acme-login.evil.com"
    assert validated_phish.metadata["ct_source"] == "crt.sh"


def test_domain_posture_extract_values_reads_resolver_record_values():
    obs = DNSObservation(
        observation_key="txt-1",
        observation_type="txt",
        subject="acme.com",
        source="dns-resolver",
        value="google-site-verification=abc",
        metadata_json={
            "record_values": [
                "google-site-verification=abc",
                "v=spf1 include:_spf.google.com -all",
            ]
        },
    )
    values = domain_posture_service._extract_values(obs)
    assert "v=spf1 include:_spf.google.com -all" in values


@pytest.mark.asyncio
async def test_takedown_rdap_follows_ssrf_checked_redirect_and_liveness_resolves(db_session):
    redirect_resp = MagicMock(status_code=302, headers={"location": "https://rdap.db.ripe.net/ip/193.0.6.139"})
    final_resp = MagicMock(status_code=200, headers={})
    final_resp.json.return_value = {
        "name": "RIPE-NCC-NET",
        "entities": [
            {
                "roles": ["abuse"],
                "vcardArray": ["vcard", [["email", {}, "text", "abuse@ripe.net"]]],
            }
        ],
    }
    mock_client = AsyncMock()
    mock_client.get = AsyncMock(side_effect=[redirect_resp, final_resp])
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)

    with (
        patch("app.core.outbound.resolve_addresses", return_value=("193.0.6.139",)),
        patch("app.services.takedown_service.httpx.AsyncClient", return_value=mock_client),
    ):
        info = await takedown_service.lookup_ip_rdap("193.0.6.139")

    assert info is not None
    assert info.hosting_org == "RIPE-NCC-NET"
    assert info.hosting_abuse_email == "abuse@ripe.net"

    # Liveness check keeps transient EAI_AGAIN live and auto-resolves EAI_NONAME
    phish = PhishingDomain(
        phishing_domain="dead-phish.invalid",
        matched_asset="acme.com",
        detection_source="dnstwist",
        status="takedown_requested",
    )
    db_session.add(phish)
    await db_session.commit()

    with patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution"),
    ):
        res_transient = await takedown_service.check_open_takedown_liveness(db_session)
    assert res_transient["checked"] == 1
    assert res_transient["resolved"] == 0
    await db_session.refresh(phish)
    assert phish.status == "takedown_requested"

    with patch(
        "socket.getaddrinfo",
        side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    ):
        res = await takedown_service.check_open_takedown_liveness(db_session)

    assert res["checked"] == 1
    assert res["resolved"] == 1
    await db_session.refresh(phish)
    assert phish.status == "taken_down"
    assert phish.takedown_resolved_at is not None
    assert phish.signals.get("takedown_liveness", {}).get("status") == "nxdomain"
