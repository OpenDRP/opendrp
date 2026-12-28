"""Synthetic session lifecycle. Scoped uses are internal, never registered on the public app."""
import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from sqlalchemy import select

from app.core import database, totp
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.config import settings
from app.core.crypto import encrypt_value
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.core.security import decode_token
from app.core.access import Action
from app.models.access import AccessPolicy
from app.models.audit import AuditLog
from app.models.installation_license import InstallationLicense
from app.models.service_token import ServiceApiToken
from app.models.token import RefreshTokenFamily
from app.models.user import User, UserRole
from app.services import oidc_service
from app.services.access_lifecycle import authorized_use
from app.services.access_sessions import binding_from_verified
from tests.test_access_management import Harness, asset, assignment, group, role
from tests.test_licensing import NOW, _claims, _document


@pytest.fixture
async def control(db_session, test_admin):
    test_admin.local_recovery_ready = True
    await db_session.commit()
    return Harness(db_session, test_admin.id, Ed25519PrivateKey.generate())


async def login(client):
    client.base_url = "https://testserver"
    response = await client.post("/api/v1/auth/login", json={
        "email": "test_viewer@example.com", "password": "TestPass123!",
    })
    assert response.status_code == 200
    return response.json()["access_token"]


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


async def csrf(client, operation):
    assert "opendrp_refresh" in client.cookies
    return await client.post("/api/v1/auth/" + operation,
                             headers={"X-CSRF-Token": client.cookies["opendrp_csrf"]})


async def setup_access(h, uid):
    await h.activate()
    await h.change({"kind": "convert", "id": uid})
    target = await asset(h.db, "north.example.invalid")
    reader = role(actions=("assets.read", "findings.read", "sensitive.read"))
    area = group("asset_group", [target], "Area")
    people = group("user_group", [uid], "Team")
    grant = assignment(reader["id"], area["id"], user_group_id=people["id"])
    for command in (reader, area, people, grant):
        await h.change(command)
    return target, reader, area, people, grant


async def binding_for(h, client, uid):
    token = await login(client)
    payload = decode_token(token)
    assert not {"grants", "permissions", "revision", "assets"} & set(payload)
    binding = binding_from_verified(await h.db.get(User, uid), payload)
    assert binding and binding.method == "password"
    return binding


def use(h, binding, target, **kwargs):
    return authorized_use(h.db, binding, Action.FINDINGS_READ, target_id=target,
                          linked_assets=frozenset({target}), license_service=h.license, **kwargs)


async def test_conversion_rotates_families_refresh_logout_and_account_only(control, test_viewer, client):
    h, uid = control, test_viewer.id
    old = await login(client)
    await h.activate()
    plan = await h.preview({"kind": "convert", "id": uid})
    assert not (await h.db.scalar(select(RefreshTokenFamily))).revoked
    await h.apply(plan)
    assert (await h.db.scalar(select(RefreshTokenFamily))).revoked
    assert (await csrf(client, "refresh")).status_code == 401
    assert (await client.get("/api/v1/auth/me", headers=bearer(old))).status_code == 403
    first = await login(client)
    second = await login(client)
    assert (await client.post("/api/v1/auth/sessions/revoke-others", headers=bearer(second))).status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=bearer(first))).status_code == 403
    refreshed = await csrf(client, "refresh")
    assert refreshed.status_code == 200
    token = refreshed.json()["access_token"]
    assert decode_token(token)["method"] == "password"
    assert (await client.get("/api/v1/auth/me", headers=bearer(token))).status_code == 200
    assert (await client.get("/api/v1/assets", headers=bearer(token))).status_code == 403
    assert (await client.get("/api/v1/api-tokens", headers=bearer(token))).status_code == 403
    assert (await client.post("/api/v1/api-tokens", json={"name": "test"}, headers=bearer(token))).status_code == 403
    log = await client.get("/api/v1/auth/security-activity", headers=bearer(token))
    assert log.status_code == 200 and log.json() and all(not row["details"] for row in log.json())
    assert (await csrf(client, "logout")).status_code == 204
    for stale in (token, second):
        assert (await client.get("/api/v1/auth/me", headers=bearer(stale))).status_code == 403


async def test_membership_role_area_direct_grant_and_credential_changes(control, test_viewer, client):
    h, uid = control, test_viewer.id
    target, reader, area, people, grant = await setup_access(h, uid)
    binding = await binding_for(h, client, uid)
    async with use(h, binding, target, sensitive=True) as original:
        assert original.scope.sensitive_asset_ids == {target}
    await h.change(reader | {"create": False, "actions": ["assets.read", "findings.read"]})
    with pytest.raises(ConflictException):
        async with use(h, binding, target, expected_revision=original.revision):
            pytest.fail()
    with pytest.raises(NotFoundException):
        async with use(h, binding, target, sensitive=True):
            pytest.fail()
    async with use(h, binding, target) as now:
        assert not now.scope.sensitive_asset_ids and now.revision > original.revision
    await h.change(area | {"create": False, "members": []})
    with pytest.raises(ForbiddenException):
        async with use(h, binding, target):
            pytest.fail()
    await h.change(area | {"create": False})
    direct = assignment(reader["id"], area["id"], user_id=uid)
    await h.change(direct)
    await h.change(people | {"create": False, "members": []})
    async with use(h, binding, target):
        pass
    await h.change({"kind": "remove", "target": "assignment", "id": direct["id"]})
    with pytest.raises(ForbiddenException):
        async with use(h, binding, target):
            pytest.fail()
    await h.change(people | {"create": False})
    for field, value in (("must_change_password", True), ("must_enrol_mfa", True), ("is_active", False)):
        user = await h.db.get(User, uid)
        setattr(user, field, value)
        await h.db.commit()
        with pytest.raises(ForbiddenException):
            async with use(h, binding, target):
                pytest.fail()
        setattr(await h.db.get(User, uid), field, not value)
        await h.db.commit()
    events = (await h.db.scalars(select(AuditLog).where(AuditLog.action.like("access.%")))).all()
    assert {e.action for e in events} == {"access.policy.change", "access.denied", "access.use"}
    for event in events:
        assert event.user_id and event.timestamp
        assert all(event.details[k] for k in ("method", "target_id", "revision", "installation_id", "reason",
                                              "result", "operation", "request_id"))
        assert not {"actor_email", "email", "token", "password", "document"} & event.details.keys()
    assert any(e.details.get("sensitive") and e.details["method"] == "password" for e in events)


async def test_expiry_renewal_missing_policy_and_atomic_use(control, test_viewer, client, monkeypatch):
    h, uid = control, test_viewer.id
    target, _, _, people, _ = await setup_access(h, uid)
    binding = await binding_for(h, client, uid)
    h.now = NOW + timedelta(days=31)
    async with use(h, binding, target):
        pass
    marker = uuid4()
    async def fail(*args, **kwargs):
        raise AuditPersistenceError("synthetic")
    with monkeypatch.context() as patch:
        patch.setattr(AuditLogger, "emit", fail)
        with pytest.raises(AuditPersistenceError):
            async with use(h, binding, target, sensitive=True):
                h.db.add(RefreshTokenFamily(user_id=uid, family_id=marker))
    assert await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == marker)) is None
    with pytest.raises(ForbiddenException):
        async with use(h, binding, target):
            h.db.add(RefreshTokenFamily(user_id=uid, family_id=marker))
            h.now = NOW + timedelta(days=61)
    assert await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == marker)) is None
    with pytest.raises(ForbiddenException):
        async with use(h, binding, target):
            pytest.fail()
    token = await login(client)
    assert (await client.get("/api/v1/auth/me", headers=bearer(token))).status_code == 200
    await h.change(people | {"create": False, "members": []})
    row = await h.db.get(InstallationLicense, 1)
    doc = _document(h.signer, _claims(row.deployment_id, sequence=2, expires_at="2027-05-01T00:00:00Z"))
    preview = await h.license.preview(doc)
    await h.license.activate(doc, row.version, preview["fingerprint"], user_id=h.admin_id, ip_address="127.0.0.1")
    with pytest.raises(ForbiddenException):
        async with use(h, binding, target):
            pytest.fail()
    await h.change(people | {"create": False})
    async with use(h, binding, target):
        pass
    await h.db.delete(await h.db.get(AccessPolicy, 1))
    await h.db.commit()
    with pytest.raises(HTTPException) as failure:
        async with use(h, binding, target):
            pytest.fail()
    assert failure.value.status_code == 503
    assert (await client.get("/api/v1/auth/me", headers=bearer(token))).status_code == 200
    assert (await csrf(client, "logout")).status_code == 204


@pytest.mark.parametrize("groups", [[], ["admins"]])
async def test_enrollment_oidc_mapping_reentry_and_totp(db_session, client, monkeypatch, groups):
    for name, value in {
        "OIDC_ISSUER_URL": "https://sso.example.invalid", "OIDC_CLIENT_ID": "synthetic",
        "OIDC_CLIENT_SECRET": "synthetic", "OIDC_DEFAULT_ROLE": "analyst",
        "OIDC_REDIRECT_URI": "https://app.example.invalid/login",
        "OIDC_GROUP_ROLE_MAP": "admins:admin",
    }.items():
        monkeypatch.setattr(settings, name, value)
    email = "enrolled@example.com"
    claims = {"email": email, "email_verified": True, "groups": groups,
              "iss": settings.OIDC_ISSUER_URL, "sub": "enrolled-subject", "aud": settings.OIDC_CLIENT_ID,
              "iat": int(datetime.now(timezone.utc).timestamp()),
              "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp())}
    monkeypatch.setattr(oidc_service, "exchange_code_and_verify_id_token", AsyncMock(return_value=claims))
    policy = await db_session.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    await db_session.commit()

    async def callback(**data):
        state = uuid4().hex
        await oidc_service.store_oidc_state(state, nonce="synthetic", code_verifier="synthetic",
                                           redirect_uri=settings.OIDC_REDIRECT_URI)
        return await client.post("/api/v1/auth/oidc/callback", json={"code": "test", "state": state, **data})

    result = await callback()
    assert result.status_code == 200
    user = await db_session.scalar(select(User).where(User.email == email))
    assert user.access_mode == "managed" and user.role == UserRole.viewer
    assert (await client.get("/api/v1/assets", headers=bearer(result.json()["access_token"]))).status_code == 403
    policy.protected_enrollment = False
    secret = totp.generate_secret()
    user.totp_secret = encrypt_value(secret)
    user.totp_enabled_at = datetime.now(timezone.utc)
    await db_session.commit()
    claims["groups"] = ["admins"]
    assert (await callback()).status_code == 401
    code = totp.code_at(secret, totp.current_step())
    result = await callback(totp_code=code)
    assert result.status_code == 200 and result.json()["user"]["role"] == "viewer"
    assert decode_token(result.json()["access_token"])["method"] == "oidc"
    assert (await callback(totp_code=code)).status_code == 401
    await db_session.refresh(user)
    assert user.access_mode == "managed" and user.role == UserRole.viewer


async def test_enrollment_password_onboarding_disable_and_no_admin_grant(
    db_session, client, auth_headers_admin, test_viewer,
):
    policy = await db_session.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    await db_session.commit()
    client.base_url = "https://testserver"
    payload = {"email": "synthetic@example.com", "role": "admin", "password": "NewTestPass123!"}
    assert (await client.post("/api/v1/users", headers=auth_headers_admin, json=payload)).status_code == 403
    created = await client.post("/api/v1/users", headers=auth_headers_admin, json=payload | {"role": "viewer"})
    assert created.status_code == 201
    user = await db_session.scalar(select(User).where(User.email == payload["email"]))
    assert user.access_mode == "managed" and user.must_change_password
    uid = user.id
    existing = await db_session.scalar(select(User).where(User.email == "test_viewer@example.com"))
    assert existing.access_mode != "managed"
    login_result = await client.post("/api/v1/auth/login", json={"email": payload["email"], "password": payload["password"]})
    assert login_result.status_code == 200
    headers = bearer(login_result.json()["access_token"])
    assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 200
    assert (await client.get("/api/v1/auth/sessions", headers=headers)).status_code == 403
    assert (await client.put(f"/api/v1/users/{uid}", headers=auth_headers_admin,
                             json={"is_active": False})).status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 401
    assert (await csrf(client, "refresh")).status_code == 401


async def test_automation_is_not_a_delegation(control, client, auth_headers_admin, test_viewer):
    h, uid = control, test_viewer.id
    # Historical creator has already been demoted. Explicit revocation belongs
    # to the installation, never to a managed credential.
    result = await client.post("/api/v1/api-tokens", headers=auth_headers_admin,
                               json={"name": "Synthetic automation", "role": "viewer"})
    assert result.status_code == 201
    service = bearer(result.json()["token"])
    row = await h.db.scalar(select(ServiceApiToken))
    row.created_by = uid
    await h.db.commit()
    await h.activate()
    await h.change({"kind": "convert", "id": uid})
    assert (await client.get("/api/v1/assets", headers=service)).status_code == 200
    assert (await client.get("/api/v1/auth/me", headers=service)).status_code == 403
    assert (await client.get("/api/v1/api-tokens", headers=service)).status_code == 403
    assert (await client.delete(f"/api/v1/users/{uid}", headers=auth_headers_admin)).status_code == 204
    assert (await client.get("/api/v1/assets", headers=service)).status_code == 200
    await h.db.refresh(row)
    assert row.created_by is None
    assert (await client.delete(f"/api/v1/api-tokens/{row.id}", headers=auth_headers_admin)).status_code == 200
    assert (await client.get("/api/v1/assets", headers=service)).status_code == 401


async def test_revocation_serializes_with_inflight_use(control, test_viewer, client):
    h, uid = control, test_viewer.id
    if h.db.get_bind().dialect.name != "postgresql":
        pytest.skip("Requires PostgreSQL transaction locks")
    target, _, _, people, _ = await setup_access(h, uid)
    binding = await binding_for(h, client, uid)
    plan = await h.preview(people | {"create": False, "members": []})
    started = asyncio.Event()

    async def revoke():
        async with database.AsyncSessionLocal() as db:
            contender = Harness(db, h.admin_id, h.signer)
            started.set()
            return await contender.apply(plan)

    async with use(h, binding, target, expected_revision=plan["revision"]):
        pending = asyncio.create_task(revoke())
        await started.wait()
        await asyncio.sleep(0.1)
        assert not pending.done()
    assert (await asyncio.wait_for(pending, timeout=10))["revision"] == plan["revision"] + 1
    with pytest.raises(ForbiddenException):
        async with use(h, binding, target):
            pytest.fail()


async def test_managed_password_mfa_and_cli_cannot_restore_privileges(control, test_viewer, client):
    from scripts.manage_admin import cmd_reset, cmd_unlock

    h, uid = control, test_viewer.id
    await h.activate()
    await h.change({"kind": "convert", "id": uid})
    user = await h.db.get(User, uid)
    secret = totp.generate_secret()
    user.totp_secret = encrypt_value(secret)
    user.totp_enabled_at = datetime.now(timezone.utc)
    await h.db.commit()
    data = {"email": user.email, "password": "TestPass123!"}
    assert (await client.post("/api/v1/auth/login", json=data)).status_code == 401
    data["totp_code"] = totp.code_at(secret, totp.current_step())
    assert (await client.post("/api/v1/auth/login", json=data)).status_code == 200
    assert (await client.post("/api/v1/auth/login", json=data)).status_code == 401
    with pytest.raises(SystemExit) as refusal:
        await cmd_reset(user.email, "FreshPass456!", ensure_admin=True)
    assert refusal.value.code == 5
    user.is_active = False
    await h.db.commit()
    with pytest.raises(SystemExit) as unlock:
        await cmd_unlock(user.email, activate=True)
    assert unlock.value.code == 5
    await h.db.refresh(user)
    assert user.role == UserRole.viewer and user.access_mode == "managed" and not user.is_active


async def test_protected_invitation_and_no_privileged_scope_for_demo(
    db_session, control, client, auth_headers_admin, test_viewer, monkeypatch,
):
    h, uid = control, test_viewer.id
    target, *_ = await setup_access(h, uid)
    binding = await binding_for(h, client, uid)
    policy = await db_session.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    await db_session.commit()
    invite = await client.post("/api/v1/users/invite", headers=auth_headers_admin,
                               json={"email": "invite-test@example.com", "role": "analyst"})
    assert invite.status_code == 201
    invited = await db_session.scalar(select(User).where(User.email == "invite-test@example.com"))
    assert invited.access_mode == "managed"
    configured = await h.service.effective(await db_session.get(User, h.admin_id), invited.id)
    assert configured["effective_actions"] == {}
    with monkeypatch.context() as patch:
        patch.setattr(settings, "DEMO_MODE", True)
        with pytest.raises(ForbiddenException):
            async with use(h, binding, target):
                pytest.fail()


async def test_policy_io_failure_and_unavailable_license_are_closed(control, client, test_viewer, monkeypatch):
    from sqlalchemy.exc import OperationalError

    h, uid = control, test_viewer.id
    target, *_ = await setup_access(h, uid)
    binding = await binding_for(h, client, uid)
    with monkeypatch.context() as patch:
        patch.setattr(h.db, "get", AsyncMock(side_effect=OperationalError("synthetic", {}, RuntimeError())))
        with pytest.raises(HTTPException) as unavailable:
            async with use(h, binding, target):
                pytest.fail()
        assert unavailable.value.status_code == 503
        assert unavailable.value.detail == "access_policy_unavailable"
    # The stored document remains intact, but its signing key is no longer trusted.
    with monkeypatch.context() as patch:
        patch.setattr(h.license, "keys", {})
        with pytest.raises(ForbiddenException):
            async with use(h, binding, target):
                pytest.fail()
    token = await login(client)
    assert (await client.get("/api/v1/auth/me", headers=bearer(token))).status_code == 200
    assert (await client.get("/api/v1/assets", headers=bearer(token))).status_code == 403
    event = await h.db.scalar(select(AuditLog).where(AuditLog.action == "authz.denied", AuditLog.user_id == uid))
    assert event.details["sign_in"] == "password" and event.details["revision"]
    assert event.details["request_id"] and event.details["installation_id"]
    assert event.details["target_id"] == str(uid) and "actor_email" not in event.details
