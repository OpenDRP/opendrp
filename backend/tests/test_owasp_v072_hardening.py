"""OWASP Top 10 security hardening regression tests for v0.7.2."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

import pytest
from sqlalchemy.ext.hybrid import hybrid_property

from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.crypto import reset_cache
from app.core.outbound import OutboundBlocked, build_pinned_url, classify_address, ensure_allowed
from app.models.settings import SystemSettings
from app.models.user import User, UserRole
from app.services.oidc_service import store_oidc_state
from app.services.service_token_service import (
    authenticate_service_token,
    generate_service_token,
    hash_service_token,
    service_token_digests,
)
from scripts.rotate_keys import ENCRYPTED_COLUMNS


@pytest.mark.asyncio
async def test_celery_audit_task_emit_strips_raw_args_and_sanitizes_extra():
    from app.core import celery_app as celery_mod

    session_ctx = MagicMock()
    session_ctx.__aenter__ = AsyncMock(return_value=AsyncMock())
    session_ctx.__aexit__ = AsyncMock(return_value=None)

    emit_mock = AsyncMock()
    with (
        patch.object(celery_mod, "AsyncSessionLocal", return_value=session_ctx),
        patch.object(AuditLogger, "emit", emit_mock),
    ):
        await celery_mod._audit_task_emit(
            action="task.completed",
            task_id="task-123",
            task_name="send_invitation_email",
            args=("super-secret-invite-token", "user@example.com"),
            kwargs={"token": "raw-token-abc", "email": "user@example.com"},
            error="https://user:secretpass@webhook.example.com/hook?api_key=leak",
        )

    emit_mock.assert_awaited_once()
    details = emit_mock.call_args.kwargs["details"]
    serialized = json.dumps(details)
    assert "super-secret-invite-token" not in serialized
    assert "raw-token-abc" not in serialized
    assert "secretpass" not in serialized
    assert details["arg_count"] == 2
    assert details["kwarg_keys"] == ["email", "token"]


def test_audit_stdout_event_redacts_sensitive_keys_preserving_safe_metadata():
    event, *_ = AuditLogger._stdout_event(
        datetime.now(timezone.utc),
        None,
        "auth.login.failed",
        "127.0.0.1",
        {
            "token_id": "tok-uuid-1",
            "token_prefix": "odrp_abcd1234",
            "has_password": True,
            "password_changed": True,
            "api_key_hint": "****1234",
            "raw_token": "odrp_secret_full_value",
            "password": "PlaintextPassword!",
            "nested": {"webhook_secret": "whsec_leak", "webhook_url": "https://user:pw@hook.test/x"},
        },
    )
    serialized = json.dumps(event)
    assert "odrp_secret_full_value" not in serialized
    assert "PlaintextPassword!" not in serialized
    assert "whsec_leak" not in serialized
    assert event["details"]["token_id"] == "tok-uuid-1"
    assert event["details"]["token_prefix"] == "odrp_abcd1234"
    assert event["details"]["has_password"] is True
    assert event["details"]["password_changed"] is True
    assert event["details"]["api_key_hint"] == "****1234"
    assert event["details"]["raw_token"] == "[REDACTED]"
    assert event["details"]["password"] == "[REDACTED]"
    assert event["details"]["nested"]["webhook_secret"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_api_token_delete_fails_closed_when_audit_persistence_fails(
    client, auth_headers_admin
):
    created = await client.post(
        "/api/v1/api-tokens",
        json={"name": "Fail-closed token", "role": "viewer", "expires_in_days": 7},
        headers=auth_headers_admin,
    )
    assert created.status_code == 201
    token_id = created.json()["id"]
    raw_token = created.json()["token"]

    with patch(
        "app.core.audit._persist_audit_row",
        AsyncMock(side_effect=RuntimeError("simulated audit table failure")),
    ):
        resp = await client.delete(
            f"/api/v1/api-tokens/{token_id}", headers=auth_headers_admin
        )
    assert resp.status_code == 503

    # Token must remain active because the transaction rolled back on audit failure
    still_valid = await client.get("/api/v1/assets", headers={"X-API-Key": raw_token})
    assert still_valid.status_code == 200


@pytest.mark.asyncio
async def test_service_token_hmac_rotation_and_scope_restrictions(
    client, db_session, monkeypatch, auth_headers_admin
):
    raw_token, token_prefix, digest_v1 = generate_service_token()
    assert raw_token.startswith("odrp_")
    assert digest_v1 == hash_service_token(raw_token)

    created = await client.post(
        "/api/v1/api-tokens",
        json={"name": "HMAC rotation token", "role": "analyst", "expires_in_days": 14},
        headers=auth_headers_admin,
    )
    assert created.status_code == 201
    siem_token = created.json()["token"]
    old_digest = hash_service_token(siem_token)

    # Rotate primary ENCRYPTION_KEY while keeping old key in ENCRYPTION_PREVIOUS_KEYS
    old_key = settings.ENCRYPTION_KEY
    new_key = "ZmFrZS1uZXctcm90YXRlZC1rZXktMzItYnl0ZXMtbG9uZyEh"
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", new_key)
    monkeypatch.setattr(settings, "ENCRYPTION_PREVIOUS_KEYS", old_key)
    reset_cache()
    try:
        digests = service_token_digests(siem_token)
        assert len(digests) == 2
        assert old_digest in digests

        auth_result = await authenticate_service_token(db_session, siem_token)
        assert auth_result is not None
        _tok_row, principal = auth_result
        assert getattr(principal, "is_service_token", False) is True
    finally:
        reset_cache()

    # Service tokens cannot access self-service /auth/me or trigger PDF report generation
    me_resp = await client.get("/api/v1/auth/me", headers={"X-API-Key": siem_token})
    assert me_resp.status_code == 403

    report_resp = await client.post(
        "/api/v1/reports/generate",
        json={"report_name": "Unauthorized service token report"},
        headers={"X-API-Key": siem_token},
    )
    assert report_resp.status_code == 403


@pytest.mark.asyncio
async def test_demo_account_cannot_generate_reports(client, db_session, monkeypatch):
    from app.core.security import create_access_token, hash_password

    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "demo@opendrp.dev")

    demo_user = User(
        id=uuid.uuid4(),
        email="demo@opendrp.dev",
        password_hash=hash_password("DemoPass123!"),
        role=UserRole.viewer.value,
        is_active=True,
    )
    db_session.add(demo_user)
    await db_session.commit()

    token, _ = create_access_token({"sub": str(demo_user.id), "role": "viewer"})
    resp = await client.post(
        "/api/v1/reports/generate",
        json={"report_name": "Blocked demo report"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("verified_claim", [None, False])
async def test_oidc_rejects_unverified_email(client, monkeypatch, verified_claim):
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "opendrp-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "opendrp-secret")

    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://app.example.invalid/login")
    state_val = f"st-unverified-{verified_claim}"
    await store_oidc_state(state_val, nonce="nn-unv", code_verifier="verif-1234567890",
                           redirect_uri=settings.OIDC_REDIRECT_URI)
    claims = {
        "email": "unverified.sso@example.com",
        "name": "Unverified User",
        "nonce": "nn-unv",
    }
    if verified_claim is not None:
        claims["email_verified"] = verified_claim

    with patch(
        "app.services.oidc_service.exchange_code_and_verify_id_token",
        AsyncMock(return_value=claims),
    ):
        resp = await client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "code-1", "state": state_val},
        )
    assert resp.status_code == 403


def test_rotate_keys_covers_all_system_settings_encrypted_columns():
    hybrid_decrypted = {
        name[:-len("_decrypted")]
        for name, attr in vars(SystemSettings).items()
        if name.endswith("_decrypted") and isinstance(attr, hybrid_property)
    }
    rotated_cols = set(ENCRYPTED_COLUMNS)
    assert hybrid_decrypted <= rotated_cols


@pytest.mark.asyncio
async def test_users_export_csv_neutralizes_formulas_and_sets_nosniff(
    client, db_session, auth_headers_admin
):
    from app.core.security import hash_password

    evil_user = User(
        id=uuid.uuid4(),
        email="formula.target@example.com",
        full_name="=CMD|'/C calc'!A0",
        password_hash=hash_password("Pass1234!"),
        role=UserRole.viewer.value,
        is_active=True,
    )
    db_session.add(evil_user)
    await db_session.commit()

    resp = await client.get(
        "/api/v1/users/export?format=csv", headers=auth_headers_admin
    )
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert "'=CMD|'/C calc'!A0" in resp.text


def test_outbound_ssrf_cgnat_ula_strict_and_pinned_url():
    assert classify_address("100.64.0.1") == "blocked_network"
    assert classify_address("fd00::1") == "blocked_network"
    # 6to4 embedding 127.0.0.1 -> 2002:7f00:0001::1
    assert classify_address("2002:7f00:0001::1") == "blocked_network"
    # Teredo embedding 127.0.0.1 (XORed with 0xffffffff -> 80ff:fffe)
    assert classify_address("2001:0000:4136:e378:8000:63bf:80ff:fffe") == "blocked_network"

    with pytest.raises(OutboundBlocked):
        ensure_allowed("https://100.64.1.5/hook", strict=True)

    with pytest.raises(OutboundBlocked):
        ensure_allowed("https://[fd12:3456:789a::1]/hook", strict=True)

    with patch("app.core.outbound.resolve_addresses", return_value=()):
        with pytest.raises(OutboundBlocked) as exc_info:
            ensure_allowed("unresolvable.invalid", strict=True)
        assert exc_info.value.reason == "dns_unavailable"

    pinned_url, headers, extensions = build_pinned_url(
        "https://hooks.example.com:8443/notify?a=1",
        (ipaddress.ip_address("93.184.216.34"),),
    )
    assert pinned_url == "https://93.184.216.34:8443/notify?a=1"
    assert headers == {"Host": "hooks.example.com:8443"}
    assert extensions == {"sni_hostname": b"hooks.example.com"}

    # Fallback branches and IPv6 + HTTP pinning
    assert build_pinned_url("https://hooks.example.com/x", ()) == (
        "https://hooks.example.com/x",
        {},
        None,
    )
    assert build_pinned_url("https://hooks.example.com/x", ("not-an-ip",)) == (
        "https://hooks.example.com/x",
        {},
        None,
    )
    assert build_pinned_url("/relative/path", ("93.184.216.34",)) == (
        "/relative/path",
        {},
        None,
    )
    v6_url, v6_headers, v6_ext = build_pinned_url(
        "http://hooks.example.com/hook", ("2001:db8::1",)
    )
    assert v6_url == "http://[2001:db8::1]/hook"
    assert v6_headers == {"Host": "hooks.example.com"}
    assert v6_ext is None


@pytest.mark.asyncio
async def test_auth_public_endpoints_rate_limits_and_oidc_role_sync(
    client, db_session, monkeypatch, test_admin, test_viewer
):
    from datetime import timedelta

    from app.api.v1.routers.auth import _resolve_oidc_redirect_uri
    from app.core.request_rate_limit import RequestRateLimiter
    from app.core.security import create_access_token

    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.com")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "opendrp-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "opendrp-secret")
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "")

    # _resolve_oidc_redirect_uri prefers public_origin(), falling back to request.base_url
    fake_req = MagicMock()
    fake_req.base_url = "https://fallback.example.com/"
    with patch("app.services.invitations.public_origin", return_value="https://drp.example.com"):
        assert _resolve_oidc_redirect_uri(fake_req) == "https://drp.example.com/login"
    with patch("app.services.invitations.public_origin", return_value=None):
        assert _resolve_oidc_redirect_uri(fake_req) == "https://fallback.example.com/login"

    # Rate-limit 429 paths on demo_login, oidc_login_start, oidc_login_callback, accept_invitation
    denied_verdict = MagicMock(allowed=False, retry_after=30)
    with patch.object(RequestRateLimiter, "check", AsyncMock(return_value=denied_verdict)):
        r_demo = await client.post("/api/v1/auth/demo-login")
        assert r_demo.status_code == 429
        r_oidc_start = await client.get("/api/v1/auth/oidc/login")
        assert r_oidc_start.status_code == 429
        r_oidc_cb = await client.post(
            "/api/v1/auth/oidc/callback", json={"code": "c", "state": "s"}
        )
        assert r_oidc_cb.status_code == 429
        r_inv = await client.post(
            "/api/v1/auth/accept-invitation",
            json={"token": "tok-1234567890", "new_password": "StrongPassword123!"},
        )
        assert r_inv.status_code == 429

    # OIDC role sync preserves sole active admin via LastActiveAdminError
    monkeypatch.setattr(settings, "OIDC_GROUP_ROLE_MAP", "secops-viewers:viewer")
    monkeypatch.setattr(settings, "OIDC_DEFAULT_ROLE", "viewer")
    # These existing accounts have been explicitly linked by a trusted operator.
    from app.models.identity import IdentityLink
    from app.models.installation_license import InstallationLicense
    from app.services.identity import provider_key

    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://app.example.invalid/login")
    now = datetime.now(timezone.utc)
    installation = await db_session.get(InstallationLicense, 1)
    for account, external in ((test_admin, "admin-subject"), (test_viewer, "viewer-subject")):
        db_session.add(IdentityLink(installation_id=uuid.UUID(installation.deployment_id),
            user_id=account.id, issuer=settings.OIDC_ISSUER_URL, subject=external,
            provider_key=provider_key(settings.OIDC_ISSUER_URL, settings.OIDC_CLIENT_ID),
            state="approved", created_at=now))
    await db_session.commit()
    await store_oidc_state("st-admin-sync", nonce="nn-adm", code_verifier="verif-adm",
                           redirect_uri=settings.OIDC_REDIRECT_URI)
    with patch(
        "app.services.oidc_service.exchange_code_and_verify_id_token",
        AsyncMock(
            return_value={
                "email": test_admin.email,
                "iss": settings.OIDC_ISSUER_URL, "sub": "admin-subject", "aud": settings.OIDC_CLIENT_ID,
                "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=5)).timestamp()),
                "email_verified": True,
                "name": "Admin",
                "groups": ["secops-viewers"],
                "nonce": "nn-adm",
            }
        ),
    ):
        cb_admin = await client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "code-adm", "state": "st-admin-sync"},
        )
    assert cb_admin.status_code == 200
    assert cb_admin.json()["user"]["role"] == "admin"

    # OIDC role sync promotes an existing viewer when group mapping matches
    monkeypatch.setattr(settings, "OIDC_GROUP_ROLE_MAP", "secops-analysts:analyst")
    await store_oidc_state("st-viewer-sync", nonce="nn-vw", code_verifier="verif-vw",
                           redirect_uri=settings.OIDC_REDIRECT_URI)
    with patch(
        "app.services.oidc_service.exchange_code_and_verify_id_token",
        AsyncMock(
            return_value={
                "email": test_viewer.email,
                "iss": settings.OIDC_ISSUER_URL, "sub": "viewer-subject", "aud": settings.OIDC_CLIENT_ID,
                "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=5)).timestamp()),
                "email_verified": True,
                "name": "Viewer",
                "groups": ["secops-analysts"],
                "nonce": "nn-vw",
            }
        ),
    ):
        cb_viewer = await client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "code-vw", "state": "st-viewer-sync"},
        )
    assert cb_viewer.status_code == 200
    assert cb_viewer.json()["user"]["role"] == "analyst"

    # change_password enforces MFA lockout window
    test_admin.mfa_locked_until = datetime.now(timezone.utc) + timedelta(minutes=10)
    await db_session.commit()
    token, _ = create_access_token({"sub": str(test_admin.id), "role": "admin"})
    r_locked = await client.post(
        "/api/v1/auth/password",
        json={"current_password": "WrongPassword1!", "new_password": "NewStrongPassword1!"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r_locked.status_code == 429
