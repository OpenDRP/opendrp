"""Regression & wire-contract tests for ExecPlan 050 Wave 3 (v0.9.0)."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.core.config import settings
from app.models.dns_observation import DNSObservation
from app.models.phishing import PhishingDomain
from app.services import domain_posture_service, oidc_service, takedown_service

_ROOT = Path(__file__).resolve().parents[2]
_SDK = _ROOT / "connectors" / "base"
if _SDK.is_dir() and str(_SDK) not in sys.path:
    sys.path.insert(0, str(_SDK))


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
async def test_takedown_liveness_resolves(db_session):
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
