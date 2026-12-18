"""Tests for opt-in public DEMO_MODE and read-only demo viewer protection (Plan 047)."""

from __future__ import annotations

import pytest

from app.core.config import settings
from app.core.security import create_access_token, hash_password
from app.models.user import User, UserRole


@pytest.mark.asyncio
async def test_demo_status_and_login_disabled_by_default(client, monkeypatch):
    monkeypatch.setattr(settings, "DEMO_MODE", False)

    status_res = await client.get("/api/v1/auth/demo-status")
    assert status_res.status_code == 200
    assert status_res.json() == {"enabled": False, "email": None}

    login_res = await client.post("/api/v1/auth/demo-login")
    assert login_res.status_code == 404


@pytest.mark.asyncio
async def test_demo_login_issues_viewer_session_and_forbids_non_viewer(
    client, db_session, monkeypatch
):
    demo_viewer = User(
        email="demo@opendrp.dev",
        password_hash=hash_password("DemoOnlyLongPass123!"),
        role=UserRole.viewer.value,
        is_active=True,
    )
    analyst = User(
        email="analyst-demo@opendrp.dev",
        password_hash=hash_password("DemoOnlyLongPass123!"),
        role=UserRole.analyst.value,
        is_active=True,
    )
    db_session.add_all([demo_viewer, analyst])
    await db_session.commit()

    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "demo@opendrp.dev")

    status_res = await client.get("/api/v1/auth/demo-status")
    assert status_res.status_code == 200
    assert status_res.json() == {"enabled": True, "email": "demo@opendrp.dev"}

    login_res = await client.post("/api/v1/auth/demo-login")
    assert login_res.status_code == 200
    body = login_res.json()
    assert body["token_type"] == "bearer"
    assert body["user"]["email"] == "demo@opendrp.dev"
    assert body["user"]["role"] == "viewer"
    assert "opendrp_refresh" in login_res.cookies
    assert "opendrp_csrf" in login_res.cookies

    # A non-viewer account must never be handed out via demo-login, even if misconfigured.
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "analyst-demo@opendrp.dev")
    refused = await client.post("/api/v1/auth/demo-login")
    assert refused.status_code == 403


@pytest.mark.asyncio
async def test_demo_viewer_cannot_mutate_password_mfa_or_sessions(
    client, db_session, test_admin, auth_headers_admin, monkeypatch
):
    demo_viewer = User(
        email="demo@opendrp.dev",
        password_hash=hash_password("DemoOnlyLongPass123!"),
        role=UserRole.viewer.value,
        is_active=True,
    )
    db_session.add(demo_viewer)
    await db_session.commit()

    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "demo@opendrp.dev")

    token, _ = create_access_token({"sub": str(demo_viewer.id), "role": "viewer"})
    viewer_headers = {"Authorization": f"Bearer {token}"}

    pw_res = await client.post(
        "/api/v1/auth/password",
        json={"current_password": "DemoOnlyLongPass123!", "new_password": "NewStrongPassword9!"},
        headers=viewer_headers,
    )
    assert pw_res.status_code == 403

    mfa_setup_res = await client.post(
        "/api/v1/auth/mfa/setup",
        json={"password": "DemoOnlyLongPass123!"},
        headers=viewer_headers,
    )
    assert mfa_setup_res.status_code == 403

    revoke_res = await client.post(
        "/api/v1/auth/sessions/revoke-others",
        headers=viewer_headers,
    )
    assert revoke_res.status_code == 403

    # Non-demo accounts (e.g. admin) keep normal self-service access even when DEMO_MODE is active.
    admin_mfa = await client.post(
        "/api/v1/auth/mfa/setup",
        json={"password": "TestPass123!"},
        headers=auth_headers_admin,
    )
    assert admin_mfa.status_code == 200


@pytest.mark.asyncio
async def test_guests_share_no_session_or_audit_history(
    client, db_session, auth_headers_admin, monkeypatch
):
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "guest@example.org")
    db_session.add(User(
        email=settings.DEMO_VIEWER_EMAIL,
        password_hash=hash_password("DemoOnlyLongPass123!"),
        role=UserRole.viewer.value,
        is_active=True,
    ))
    await db_session.commit()
    guests = []
    for _ in range(2):
        result = await client.post("/api/v1/auth/demo-login")
        assert result.status_code == 200
        assert result.json()["user"]["last_login_at"] is None
        guests.append({"Authorization": "Bearer " + result.json()["access_token"]})
    for headers in guests:
        me = (await client.get("/api/v1/auth/me", headers=headers)).json()
        assert me["last_login_at"] is None and me["updated_at"] == me["created_at"]
        for path in ("auth/sessions", "auth/security-activity"):
            response = await client.get("/api/v1/" + path, headers=headers)
            assert response.status_code == 200 and response.json() == []
        for path in ("audit/logs", "audit/actions", "users"):
            assert (await client.get("/api/v1/" + path, headers=headers)).status_code == 403
    audit = await client.get("/api/v1/audit/logs", headers=auth_headers_admin,
                             params={"user_id": me["id"], "action": "auth.login.success"})
    assert audit.status_code == 200
    assert audit.json()["total"] >= 2
