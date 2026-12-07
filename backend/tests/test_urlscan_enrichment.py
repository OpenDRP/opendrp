"""Tests for Plan 048 batch-05: urlscan.io Visual Enrichment."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.models.phishing import PhishingDomain
from app.services.urlscan_service import classify_urlscan_verdict, safe_urlscan_url


def test_safe_urlscan_url_only_accepts_https_urlscan_io():
    assert safe_urlscan_url("https://urlscan.io/screenshots/12345678-aaaa.png") == (
        "https://urlscan.io/screenshots/12345678-aaaa.png"
    )
    assert safe_urlscan_url("http://urlscan.io/screenshots/123.png") is None
    assert safe_urlscan_url("https://evil.example/screenshots/123.png") is None
    assert safe_urlscan_url("javascript:alert(1)") is None
    assert safe_urlscan_url("") is None


def test_classify_urlscan_verdict():
    assert classify_urlscan_verdict({"verdicts": {"overall": {"malicious": True, "score": 100}}}) == "malicious"
    assert classify_urlscan_verdict({"verdicts": {"overall": {"malicious": False, "score": 60}}}) == "malicious"
    assert classify_urlscan_verdict({"verdicts": {"overall": {"malicious": False, "score": 20}}}) == "suspicious"
    assert classify_urlscan_verdict({"verdicts": {"overall": {"malicious": False, "score": 0, "hasVerdicts": True}}}) == "benign"
    assert classify_urlscan_verdict({}) == "unknown"


async def _seed_threat(db_session) -> PhishingDomain:
    threat = PhishingDomain(
        id=uuid.uuid4(),
        phishing_domain="acme-verify-account.com",
        matched_asset="acme.com",
        ip_address="198.51.100.77",
        detection_source="dnstwist",
        status="active",
        confidence=75,
    )
    db_session.add(threat)
    await db_session.commit()
    await db_session.refresh(threat)
    return threat


@pytest.mark.asyncio
async def test_urlscan_api_key_encrypted_and_masked_in_settings(client, auth_headers_admin):
    raw_key = "uscan_live_secret_token_99887766"
    put_resp = await client.put(
        "/api/v1/settings",
        headers=auth_headers_admin,
        json={"urlscan_api_key": raw_key},
    )
    assert put_resp.status_code == 200, put_resp.text

    get_resp = await client.get("/api/v1/settings", headers=auth_headers_admin)
    assert get_resp.status_code == 200
    masked = get_resp.json()["urlscan_api_key"]
    assert masked is not None
    assert masked != raw_key
    assert "secret_token" not in masked


@pytest.mark.asyncio
async def test_enrich_urlscan_from_existing_search_hit(client, db_session, auth_headers_analyst):
    threat = await _seed_threat(db_session)
    scan_uuid = "11111111-2222-3333-4444-555555555555"

    async def fake_get(url: str, *, headers: dict):
        if "/search/" in url:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "_id": scan_uuid,
                            "screenshot": f"https://urlscan.io/screenshots/{scan_uuid}.png",
                            "result": f"https://urlscan.io/api/v1/result/{scan_uuid}/",
                            "page": {
                                "title": "Acme Secure Sign-In",
                                "url": "https://acme-verify-account.com/login",
                            },
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={"verdicts": {"overall": {"malicious": True, "score": 100}}},
        )

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=fake_get)

    with patch("app.services.urlscan_service.httpx.AsyncClient", return_value=mock_client):
        resp = await client.post(
            f"/api/v1/phishing/threats/{threat.id}/urlscan",
            headers=auth_headers_analyst,
            json={"force_submit": False},
        )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "enriched"
    assert body["urlscan_uuid"] == scan_uuid
    assert body["urlscan_verdict"] == "malicious"
    assert body["urlscan_screenshot_url"] == f"https://urlscan.io/screenshots/{scan_uuid}.png"
    assert body["urlscan_result_url"] == f"https://urlscan.io/result/{scan_uuid}/"
    assert body["urlscan_page_title"] == "Acme Secure Sign-In"
    assert body["urlscan_final_url"] == "https://acme-verify-account.com/login"
    assert body["urlscan_checked_at"] is not None


@pytest.mark.asyncio
async def test_enrich_urlscan_submits_unlisted_scan_when_api_key_set(
    client, db_session, auth_headers_admin, auth_headers_analyst
):
    await client.put(
        "/api/v1/settings",
        headers=auth_headers_admin,
        json={"urlscan_api_key": "uscan_submit_key_123456"},
    )
    threat = await _seed_threat(db_session)
    new_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    captured: dict = {}

    async def fake_get(url: str, *, headers: dict):
        return httpx.Response(200, json={"results": []})

    async def fake_post(url: str, *, headers: dict, json: dict):
        captured["url"] = url
        captured["headers"] = headers
        captured["json"] = json
        return httpx.Response(
            200,
            json={"uuid": new_uuid, "result": f"https://urlscan.io/result/{new_uuid}/"},
        )

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.get = AsyncMock(side_effect=fake_get)
    mock_client.post = AsyncMock(side_effect=fake_post)

    with patch("app.services.urlscan_service.httpx.AsyncClient", return_value=mock_client):
        resp = await client.post(
            f"/api/v1/phishing/threats/{threat.id}/urlscan",
            headers=auth_headers_analyst,
            json={"force_submit": False},
        )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "submitted"
    assert body["urlscan_verdict"] == "pending"
    assert body["urlscan_uuid"] == new_uuid
    assert captured["headers"]["API-Key"] == "uscan_submit_key_123456"
    assert captured["json"]["visibility"] == "unlisted"


@pytest.mark.asyncio
async def test_enrich_urlscan_requires_analyst_role(client, db_session, auth_headers_viewer):
    threat = await _seed_threat(db_session)
    resp = await client.post(
        f"/api/v1/phishing/threats/{threat.id}/urlscan",
        headers=auth_headers_viewer,
        json={},
    )
    assert resp.status_code == 403
