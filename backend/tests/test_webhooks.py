"""Tests for Plan 048 batch-03: Generic HMAC Webhooks + Slack / MS Teams / Discord Alerting."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from sqlalchemy import select

from app.models.alert_delivery import AlertDelivery, AlertDeliveryStatus
from app.services.alert_delivery_service import AlertDeliveryService
from app.services.settings_service import SettingsService
from app.services.webhook_formatter import build_webhook_payload, sign_webhook_body


def test_sign_webhook_body_hmac_sha256():
    body = b'{"event":"opendrp.test"}'
    sig = sign_webhook_body(body, "super-secret-key")
    assert sig.startswith("sha256=")
    assert len(sig) == len("sha256=") + 64
    assert sig == sign_webhook_body(body, "super-secret-key")
    assert sig != sign_webhook_body(body, "different-secret")


@pytest.mark.parametrize("fmt", ["generic_json", "slack", "teams", "discord"])
def test_build_webhook_payload_all_formats(fmt: str):
    payload = build_webhook_payload(
        fmt,
        title="[OpenDRP] Phishing alert",
        module="phishing",
        summary_text="2 suspicious domains detected.",
        total=2,
        included=2,
        link="https://app.example.com/phishing",
        items=[
            {"subject": "acrne-login.com", "detail": "score 85"},
            {"subject": "acrne-pay.com", "detail": "score 72"},
        ],
        event="opendrp.alert",
    )
    assert isinstance(payload, dict)
    if fmt == "generic_json":
        assert payload["event"] == "opendrp.alert"
        assert payload["module"] == "phishing"
        assert payload["total"] == 2
        assert len(payload["items"]) == 2
    elif fmt == "slack":
        assert "blocks" in payload
        assert isinstance(payload["blocks"], list)
        assert any(b.get("type") == "header" for b in payload["blocks"])
    elif fmt == "teams":
        assert payload["type"] == "message"
        assert payload["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    elif fmt == "discord":
        assert "embeds" in payload
        assert payload["embeds"][0]["title"] == "[OpenDRP] Phishing alert"


@pytest.mark.asyncio
async def test_webhook_settings_encrypted_and_masked(client, auth_headers_admin):
    raw_url = "https://hooks.slack.com/services/T00000000/B00000000/SecretTokenValue99"
    raw_secret = "whsec_live_super_secret_signing_key_123456"

    put_resp = await client.put(
        "/api/v1/settings",
        headers=auth_headers_admin,
        json={
            "webhook_alerts_enabled": True,
            "webhook_url": raw_url,
            "webhook_secret": raw_secret,
            "webhook_format": "slack",
        },
    )
    assert put_resp.status_code == 200, put_resp.text

    get_resp = await client.get("/api/v1/settings", headers=auth_headers_admin)
    assert get_resp.status_code == 200
    data = get_resp.json()
    assert data["webhook_alerts_enabled"] is True
    assert data["webhook_format"] == "slack"
    assert data["webhook_url"] is not None
    assert data["webhook_url"] != raw_url
    assert "SecretTokenValue99" not in data["webhook_url"]
    assert data["webhook_secret"] is not None
    assert data["webhook_secret"] != raw_secret
    assert "super_secret_signing_key" not in data["webhook_secret"]


@pytest.mark.asyncio
async def test_send_test_webhook_requires_admin(client, auth_headers_analyst):
    resp = await client.post(
        "/api/v1/settings/test-webhook",
        headers=auth_headers_analyst,
        json={"format": "generic_json"},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_send_test_webhook_signed_delivery(client, auth_headers_admin):
    raw_url = "https://hooks.example.com/opendrp/alerts"
    raw_secret = "whsec_unit_test_secret_98765"

    put_resp = await client.put(
        "/api/v1/settings",
        headers=auth_headers_admin,
        json={
            "webhook_alerts_enabled": True,
            "webhook_url": raw_url,
            "webhook_secret": raw_secret,
            "webhook_format": "slack",
        },
    )
    assert put_resp.status_code == 200

    captured: dict = {}

    async def fake_post(url: str, *, content: bytes, headers: dict):
        captured["url"] = url
        captured["content"] = content
        captured["headers"] = headers
        return httpx.Response(200, text="ok")

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.post = AsyncMock(side_effect=fake_post)

    with (
        patch("app.core.outbound.ensure_allowed", return_value=None),
        patch("app.services.alert_service.httpx.AsyncClient", return_value=mock_client),
    ):
        resp = await client.post(
            "/api/v1/settings/test-webhook",
            headers=auth_headers_admin,
            json={"format": "slack"},
        )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["ok"] is True
    assert body["format"] == "slack"
    assert body["signed"] is True

    assert captured["url"] == raw_url
    assert "X-OpenDRP-Timestamp" in captured["headers"]
    expected_sig = sign_webhook_body(captured["content"], raw_secret)
    assert captured["headers"]["X-OpenDRP-Signature-256"] == expected_sig
    assert b'"blocks"' in captured["content"]


@pytest.mark.asyncio
async def test_send_test_webhook_blocks_ssrf_loopback(client, auth_headers_admin):
    put_resp = await client.put(
        "/api/v1/settings",
        headers=auth_headers_admin,
        json={
            "webhook_alerts_enabled": True,
            "webhook_url": "http://127.0.0.1:8080/internal-hook",
            "webhook_format": "generic_json",
        },
    )
    assert put_resp.status_code == 200

    mock_post = AsyncMock()
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post

    with patch("app.services.alert_service.httpx.AsyncClient", return_value=mock_client):
        resp = await client.post(
            "/api/v1/settings/test-webhook",
            headers=auth_headers_admin,
            json={"format": "generic_json"},
        )

    assert resp.status_code == 400
    mock_post.assert_not_awaited()


@pytest.mark.asyncio
async def test_alert_delivery_enqueues_and_delivers_webhook(db_session):
    settings_row = await SettingsService(db_session).get_singleton()
    settings_row.email_alerts_enabled = False
    settings_row.telegram_alerts_enabled = False
    settings_row.webhook_alerts_enabled = True
    settings_row.webhook_url_decrypted = "https://hooks.example.com/ingest"
    settings_row.webhook_secret_decrypted = "whsec_queue_secret"
    settings_row.webhook_format = "discord"
    await db_session.commit()

    svc = AlertDeliveryService(db_session)
    row = await svc.enqueue(
        threat_type="phishing",
        details={"domain": "phish-brand.example", "risk_score": 88},
    )
    assert row is not None
    assert row.channel == "webhook"
    # Never store the raw webhook URL (which often embeds auth tokens) in target
    assert row.target == "discord"

    # Make the queued row immediately due
    row.next_attempt_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    await db_session.commit()

    delivered_payloads: list[dict] = []

    async def fake_post(url: str, *, content: bytes, headers: dict):
        delivered_payloads.append({"url": url, "content": content, "headers": headers})
        return httpx.Response(204)

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = False
    mock_client.post = AsyncMock(side_effect=fake_post)

    with (
        patch("app.core.outbound.ensure_allowed", return_value=None),
        patch("app.services.alert_service.httpx.AsyncClient", return_value=mock_client),
    ):
        processed = await svc.process_one_group(max_attempts=3)

    assert processed == {"count": 1, "status": "sent"}
    assert len(delivered_payloads) == 1
    assert delivered_payloads[0]["url"] == "https://hooks.example.com/ingest"
    assert b'"embeds"' in delivered_payloads[0]["content"]
    assert delivered_payloads[0]["headers"]["X-OpenDRP-Signature-256"] == sign_webhook_body(
        delivered_payloads[0]["content"], "whsec_queue_secret"
    )

    refreshed = (
        await db_session.execute(select(AlertDelivery).where(AlertDelivery.id == row.id))
    ).scalar_one()
    assert refreshed.status == AlertDeliveryStatus.sent
