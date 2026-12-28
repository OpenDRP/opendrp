"""Plan 048 / Wave 4 (v0.6.0): SMB Polish & Enterprise-Lite tests.

Covers:
- Service API Tokens (`POST/GET/DELETE /api/v1/api-tokens`, `Bearer` & `X-API-Key`
  auth, role scoping, revocation, and expiry returning 401).
- Bounded CSV/JSON exports with OWASP formula-injection neutralization and
  STIX 2.1 bundle export (`/api/v1/exports/stix`, `/api/v1/exports/{dataset}`).
- Weekly Executive Summary PDF digest Redis dedup guard.
- Generic OIDC / SSO (PKCE S256 generation, state consumption, role mapping,
  and `/api/v1/auth/oidc/*` endpoints).
- 2-Minute Quick-Start Onboarding Wizard (`POST /api/v1/assets/quick-onboard`).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch
import uuid

import pytest

from app.core.config import settings
from app.models.asset import Asset, AssetType
from app.models.phishing import PhishingDomain
from app.models.service_token import ServiceApiToken
from app.models.user import UserRole
from app.services.export_service import sanitize_csv_cell
from app.services.oidc_service import (
    consume_oidc_state,
    generate_pkce_pair,
    resolve_oidc_role,
    store_oidc_state,
)


@pytest.mark.asyncio
async def test_service_api_token_lifecycle_auth_and_revocation(
    client, db_session, auth_headers_admin, auth_headers_viewer
):
    # Non-admin cannot create service tokens
    denied = await client.post(
        "/api/v1/api-tokens",
        json={"name": "SIEM reader", "role": "viewer"},
        headers=auth_headers_viewer,
    )
    assert denied.status_code == 403

    # Admin creates a viewer-scoped token
    created = await client.post(
        "/api/v1/api-tokens",
        json={"name": "Splunk SIEM", "role": "viewer", "expires_in_days": 30},
        headers=auth_headers_admin,
    )
    assert created.status_code == 201
    body = created.json()
    raw_token = body["token"]
    token_id = body["id"]
    assert raw_token.startswith("odrp_")
    assert body["token_prefix"] == raw_token[:14]

    # Authenticate via X-API-Key AND Authorization: Bearer
    r1 = await client.get("/api/v1/assets", headers={"X-API-Key": raw_token})
    assert r1.status_code == 200
    r2 = await client.get(
        "/api/v1/assets", headers={"Authorization": f"Bearer {raw_token}"}
    )
    assert r2.status_code == 200

    # Viewer-scoped token is denied admin routes
    r_admin = await client.get("/api/v1/api-tokens", headers={"X-API-Key": raw_token})
    assert r_admin.status_code == 403

    # Revoke token -> immediate 401
    rev = await client.delete(
        f"/api/v1/api-tokens/{token_id}", headers=auth_headers_admin
    )
    assert rev.status_code == 200
    r_revoked = await client.get("/api/v1/assets", headers={"X-API-Key": raw_token})
    assert r_revoked.status_code == 401

    # Expired token -> immediate 401
    created2 = await client.post(
        "/api/v1/api-tokens",
        json={"name": "Expired test", "role": "viewer", "expires_in_days": 1},
        headers=auth_headers_admin,
    )
    raw2 = created2.json()["token"]
    row2 = await db_session.get(ServiceApiToken, uuid.UUID(created2.json()["id"]))
    assert row2 is not None
    row2.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    await db_session.commit()
    r_exp = await client.get("/api/v1/assets", headers={"X-API-Key": raw2})
    assert r_exp.status_code == 401


@pytest.mark.asyncio
async def test_exports_csv_formula_neutralization_json_and_stix(
    client, db_session, auth_headers_viewer, auth_headers_admin
):
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("+1+1").startswith("'")
    assert sanitize_csv_cell("-2+3").startswith("'")
    assert sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert sanitize_csv_cell("normal.example.com") == "normal.example.com"

    db_session.add(
        Asset(
            asset_type=AssetType.brand_name,
            asset_value="=SUM(1,2) Acme",
            criticality="high",
            is_active=True,
        )
    )
    db_session.add(
        PhishingDomain(
            phishing_domain="acme-login-verify.xyz",
            matched_asset="acme.com",
            detection_source="ctlogs",
            confidence=85,
            verdict="confirmed",
            status="active",
        )
    )
    await db_session.commit()

    csv_res = await client.get(
        "/api/v1/exports/assets?format=csv", headers=auth_headers_viewer
    )
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    assert "'=SUM(1,2) Acme" in csv_res.text

    json_res = await client.get(
        "/api/v1/exports/phishing?format=json", headers=auth_headers_viewer
    )
    assert json_res.status_code == 200
    assert json_res.json()["count"] >= 1

    # Audit log export requires admin
    audit_denied = await client.get(
        "/api/v1/exports/audit_log?format=csv", headers=auth_headers_viewer
    )
    assert audit_denied.status_code == 403
    audit_ok = await client.get(
        "/api/v1/exports/audit_log?format=csv", headers=auth_headers_admin
    )
    assert audit_ok.status_code == 200

    stix_res = await client.get("/api/v1/exports/stix", headers=auth_headers_viewer)
    assert stix_res.status_code == 200
    bundle = stix_res.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert any(
        obj.get("name") == "acme-login-verify.xyz"
        and "[domain-name:value = 'acme-login-verify.xyz']" in obj.get("pattern", "")
        for obj in bundle["objects"]
    )


@pytest.mark.asyncio
async def test_oidc_pkce_state_role_mapping_and_callback(client, monkeypatch):
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert challenge and "=" not in challenge

    await store_oidc_state("state-123", nonce="nonce-abc", code_verifier=verifier)
    consumed = await consume_oidc_state("state-123")
    assert consumed == {"nonce": "nonce-abc", "code_verifier": verifier}
    assert await consume_oidc_state("state-123") is None  # single-use

    monkeypatch.setattr(
        settings, "OIDC_GROUP_ROLE_MAP", "secops-admins:admin,secops-analysts:analyst"
    )
    monkeypatch.setattr(settings, "OIDC_DEFAULT_ROLE", "viewer")
    assert resolve_oidc_role({"groups": ["secops-analysts"]}) == UserRole.analyst
    assert (
        resolve_oidc_role({"groups": ["secops-analysts", "secops-admins"]})
        == UserRole.admin
    )
    assert resolve_oidc_role({"groups": ["other"]}) == UserRole.viewer

    # Unconfigured OIDC returns enabled=False and 404 on login
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "")
    cfg_off = await client.get("/api/v1/auth/oidc/config")
    assert cfg_off.status_code == 200
    assert cfg_off.json()["enabled"] is False
    assert (await client.get("/api/v1/auth/oidc/login")).status_code == 404

    # Configured OIDC callback provisions user and mints session
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "opendrp-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "opendrp-secret")
    monkeypatch.setattr(settings, "OIDC_PROVIDER_NAME", "Okta")

    cfg_on = await client.get("/api/v1/auth/oidc/config")
    assert cfg_on.status_code == 200
    assert cfg_on.json() == {"enabled": True, "provider_name": "Okta"}

    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://app.example.invalid/login")
    await store_oidc_state("st-ok", nonce="nn-ok", code_verifier=verifier, redirect_uri=settings.OIDC_REDIRECT_URI)
    fake_claims = {
        "iss": settings.OIDC_ISSUER_URL, "sub": "analyst-subject", "aud": settings.OIDC_CLIENT_ID,
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp()),
        "email": "sso.analyst@example.com",
        "email_verified": True,
        "name": "SSO Analyst",
        "groups": ["secops-analysts"],
        "nonce": "nn-ok",
    }
    with patch(
        "app.services.oidc_service.exchange_code_and_verify_id_token",
        AsyncMock(return_value=fake_claims),
    ):
        cb = await client.post(
            "/api/v1/auth/oidc/callback", json={"code": "auth-code", "state": "st-ok"}
        )
    assert cb.status_code == 200
    cb_data = cb.json()
    assert cb_data["access_token"]
    assert cb_data["user"]["email"] == "sso.analyst@example.com"
    assert cb_data["user"]["role"] == "analyst"


@pytest.mark.asyncio
async def test_quick_onboard_wizard_creates_and_deduplicates_assets(
    client, auth_headers_admin, auth_headers_viewer
):
    denied = await client.post(
        "/api/v1/assets/quick-onboard",
        json={"primary_domain": "acme-corp.com"},
        headers=auth_headers_viewer,
    )
    assert denied.status_code == 403

    res1 = await client.post(
        "/api/v1/assets/quick-onboard",
        json={"primary_domain": "https://www.acme-corp.com/"},
        headers=auth_headers_admin,
    )
    assert res1.status_code == 201
    data1 = res1.json()
    assert data1["primary_domain"] == "acme-corp.com"
    assert data1["suggested_brand"] == "Acme Corp"
    assert data1["suggested_keyword"] == "acme-corp"
    assert len(data1["created_assets"]) == 3
    assert data1["skipped_existing"] == []

    # Second call is idempotent
    res2 = await client.post(
        "/api/v1/assets/quick-onboard",
        json={"primary_domain": "acme-corp.com"},
        headers=auth_headers_admin,
    )
    assert res2.status_code == 201
    assert res2.json()["created_assets"] == []
    assert len(res2.json()["skipped_existing"]) == 3


@pytest.mark.asyncio
async def test_weekly_executive_digest_generates_and_deduplicates(db_session):
    from contextlib import asynccontextmanager
    from app.tasks import report_tasks

    @asynccontextmanager
    async def fake_session_cm():
        yield db_session

    # Duplicate week is skipped cleanly when guard returns False
    raw_coro = report_tasks.send_weekly_executive_digest.__wrapped__.__wrapped__
    with patch.object(report_tasks, "_acquire_weekly_digest_guard", AsyncMock(return_value=False)):
        skipped = await raw_coro(force=False)
    assert skipped["status"] == "duplicate_skipped"

    # When guard succeeds, creates an executive Report and summarizes 7d findings
    with (
        patch.object(report_tasks, "_acquire_weekly_digest_guard", AsyncMock(return_value=True)),
        patch("app.core.database.AsyncSessionLocal", fake_session_cm),
        patch(
            "app.services.report_service.ReportService.generate_and_save",
            AsyncMock(return_value=("weekly-exec.pdf", {"truncated": False})),
        ),
    ):
        done = await raw_coro(force=False)
    assert done["status"] == "completed"
    assert done["file"] == "weekly-exec.pdf"
    assert done["confirmed_phishing_7d"] >= 0
    assert done["new_breaches_7d"] >= 0
    assert done["brand_abuse_7d"] >= 0
