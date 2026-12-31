"""License policy, persistence and administrative HTTP boundary."""

import base64
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from app.api.v1.routers.licensing import error_response, service_dependency
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.config import settings
from app.licensing.policy import allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError, fingerprint, verify
from app.models.audit import AuditLog
from app.models.installation_license import InstallationLicense

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _claims(deployment_id, **changes):
    data = {
        "schema_version": 1, "product": "opendrp", "edition": "enterprise",
        "plan_version": 1, "license_id": "synthetic-license", "customer_id": "synthetic-org",
        "deployment_id": deployment_id, "sequence": 1,
        "issued_at": "2026-12-01T00:00:00Z", "not_before": "2026-12-01T00:00:00Z",
        "expires_at": "2027-02-01T00:00:00Z", "grace_period_days": 30, "limits": {},
    }
    data.update(changes)
    return data


def _document(key, claims, header=None):
    header = header or {"alg": "Ed25519", "typ": "opendrp-license+jws", "kid": "test-only"}
    payload = json.dumps(claims).encode("utf-8") if isinstance(claims, dict) else claims
    message = ".".join((_b64(json.dumps(header).encode()), _b64(payload)))
    return message + "." + _b64(key.sign(message.encode("ascii")))


@pytest.fixture
def signer():
    return Ed25519PrivateKey.generate()


@pytest.fixture
def keys(signer):
    return {"test-only": signer.public_key()}


@pytest.mark.parametrize("changes", [
    {"schema_version": True}, {"plan_version": 2}, {"product": "other"},
    {"edition": "community"}, {"sequence": "1"}, {"sequence": 0},
    {"grace_period_days": 31}, {"expires_at": "2026-11-01T00:00:00Z"},
    {"not_before": "2026-12-01T00:00:00+00:00"}, {"limits": {"max_tenants": 1}},
    {"edition": "mssp", "limits": {"max_tenants": True}},
    {"edition": "mssp", "limits": {}}, {"unknown": 0},
])
def test_invalid_claims(signer, keys, changes):
    deployment = str(uuid4())
    token = _document(signer, _claims(deployment, **changes))
    with pytest.raises(LicenseError, match="invalid_claims"):
        verify(token, deployment, keys)


def test_signature_format_and_binding(signer, keys):
    deployment = str(uuid4())
    token = _document(signer, _claims(deployment))
    assert verify(token + "\n", deployment, keys).edition == "enterprise"
    for value, identity, trust in [
        (token, str(uuid4()), keys), (token, deployment, {}),
        (token + "=", deployment, keys), ("x" * 16385, deployment, keys),
        (_document(Ed25519PrivateKey.generate(), _claims(deployment)), deployment, keys),
        (_document(signer, _claims(deployment), {"alg": "none", "typ": "opendrp-license+jws", "kid": "test-only"}), deployment, keys),
        (_document(signer, b'{"edition":"enterprise","edition":"mssp"}'), deployment, keys),
    ]:
        with pytest.raises(LicenseError):
            verify(value, identity, trust)


def test_state_and_entitlements(signer, keys):
    deployment = str(uuid4())
    features = {"example.enterprise": "enterprise", "example.mssp": "mssp"}
    for edition, limits in [("enterprise", {}), ("mssp", {"max_tenants": 3})]:
        claims = verify(_document(signer, _claims(deployment, edition=edition, limits=limits)), deployment, keys)
        second = timedelta(seconds=1)
        for now, state in [(claims.start-second, "invalid"), (claims.start, "active"),
                           (claims.end-second, "active"), (claims.end, "grace"),
                           (claims.grace_end-second, "grace"), (claims.grace_end, "expired")]:
            assert state_at(claims, now) == state
            allowed = state in {"active", "grace"}
            assert allows_feature(claims, state, "example.enterprise", features) == allowed
            assert allows_feature(claims, state, "example.mssp", features) == (allowed and edition == "mssp")
            assert not allows_feature(claims, state, "unknown", features)
            assert not allows_feature(claims, state, "example.enterprise")
    assert not allows_feature(None, "community", "example.enterprise", features)


def test_future_operation_rechecks_current_entitlement_and_scope(signer, keys):
    deployment = str(uuid4())
    claims = verify(_document(signer, _claims(deployment, edition="mssp", limits={"max_tenants": 5})), deployment, keys)
    features = {"example.enterprise": "enterprise", "example.mssp": "mssp"}

    # Test composition for an API admission and a later worker. Current user,
    # resource scope and provider approval are independent inputs, supplied by
    # the future caller of the entitlement policy.
    def permitted(now, *, actor_allowed, scope_allowed, provider_approved):
        return (allows_feature(claims, state_at(claims, now), "example.mssp", features)
                and actor_allowed and scope_allowed and provider_approved)

    assert permitted(NOW, actor_allowed=True, scope_allowed=True, provider_approved=True)
    for permissions in [(False, True, True), (True, False, True), (True, True, False)]:
        assert not permitted(NOW, actor_allowed=permissions[0], scope_allowed=permissions[1],
                             provider_approved=permissions[2])
    assert not permitted(claims.grace_end, actor_allowed=True, scope_allowed=True, provider_approved=True)


@pytest.fixture
def test_license_service(keys):
    from fastapi import Depends
    from app.api.deps import get_db
    from app.main import app

    def dependency(db=Depends(get_db)):
        return LicenseService(db, keys, lambda: NOW)

    app.dependency_overrides[service_dependency] = dependency
    try:
        yield
    finally:
        app.dependency_overrides.pop(service_dependency, None)


async def test_community_and_permissions(client, auth_headers_admin, auth_headers_viewer, auth_headers_analyst):
    path = "/api/v1/license"
    status = await client.get(path, headers=auth_headers_admin)
    assert status.status_code == 200
    assert status.json()["state"] == "community"
    assert status.json()["activation_available"] is False
    assert status.headers["cache-control"] == "no-store"
    for headers in ({}, auth_headers_viewer, auth_headers_analyst):
        assert (await client.get(path, headers=headers)).status_code in (401, 403)
        assert (await client.post(path+"/preview", json={"document": "x"}, headers=headers)).status_code in (401, 403)
        assert (await client.put(path, json={}, headers=headers)).status_code in (401, 403)


async def test_lifecycle(client, db_session, auth_headers_admin, signer, test_license_service):
    headers = auth_headers_admin
    path = "/api/v1/license"
    initial = (await client.get(path, headers=headers)).json()
    document = _document(signer, _claims(initial["deployment_id"]))
    preview = await client.post(path+"/preview", json={"document": document}, headers=headers)
    assert preview.status_code == 200
    assert preview.json()["license"]["edition"] == "enterprise"
    assert (await client.get(path, headers=headers)).json()["state"] == "community"
    body = {"document": document, "expected_version": initial["version"], "expected_fingerprint": fingerprint(document)}
    activated = await client.put(path, json=body, headers=headers)
    assert activated.status_code == 200, activated.text
    assert activated.json()["edition"] == "enterprise"
    assert document not in activated.text
    repeat = await client.put(path, json=body, headers=headers)
    assert repeat.json() == activated.json()
    bad = await client.put(path, json={**body, "document": document+"x"}, headers=headers)
    assert bad.status_code == 409 and document not in bad.text
    assert (await client.get(path, headers=headers)).json() == activated.json()
    row = (await db_session.execute(select(InstallationLicense))).scalar_one()
    assert row.document != document and row.sequence == 1
    events = (await db_session.execute(select(AuditLog).where(AuditLog.action == "license.activated"))).scalars().all()
    assert len(events) == 1
    assert document not in str(events[0].details)
    mssp = _document(signer, _claims(initial["deployment_id"], sequence=2, edition="mssp", limits={"max_tenants": 3}))
    renewed = await client.put(path, json={"document": mssp, "expected_version": activated.json()["version"],
                                           "expected_fingerprint": fingerprint(mssp)}, headers=headers)
    assert renewed.status_code == 200
    assert renewed.json()["edition"] == "mssp"
    assert renewed.json()["features"] == [
        "access.asset_scopes", "access.custom_roles", "access.scim", "access.session_policies", "access.user_groups",
        "audit.advanced", "audit.archiving", "audit.integrity", "audit.siem_delivery",
        "incidents.case_management", "incidents.sla", "reports.executive_brief",
    ]


async def test_audit_failure(client, auth_headers_admin, signer, test_license_service, monkeypatch):
    path = "/api/v1/license"
    initial = (await client.get(path, headers=auth_headers_admin)).json()
    token = _document(signer, _claims(initial["deployment_id"]))

    async def fail(*args, **kwargs):
        raise AuditPersistenceError("test failure")

    monkeypatch.setattr(AuditLogger, "emit", fail)
    response = await client.put(path, headers=auth_headers_admin, json={
        "document": token, "expected_version": initial["version"], "expected_fingerprint": fingerprint(token),
    })
    assert response.status_code == 503 and response.json()["code"] == "audit_unavailable"
    assert (await client.get(path, headers=auth_headers_admin)).json() == initial


async def test_service_token_and_mfa_boundary(client, db_session, auth_headers_admin, test_admin, monkeypatch):
    created = await client.post("/api/v1/api-tokens", json={"name": "license-test", "role": "analyst"},
                                headers=auth_headers_admin)
    assert created.status_code == 201
    service_headers = {"X-API-Key": created.json()["token"]}
    for method, path in [("GET", "/api/v1/license"), ("POST", "/api/v1/license/preview"),
                         ("PUT", "/api/v1/license")]:
        assert (await client.request(method, path, headers=service_headers)).status_code == 403
    monkeypatch.setattr(settings, "REQUIRE_MFA_FOR_ADMINS", True)
    refused = await client.get("/api/v1/license", headers=auth_headers_admin)
    assert refused.status_code == 403
    assert refused.headers["cache-control"] == "no-store"
    test_admin.totp_enabled_at = NOW
    await db_session.commit()
    assert (await client.get("/api/v1/license", headers=auth_headers_admin)).status_code == 200


async def test_body_and_demo(client, auth_headers_admin, monkeypatch):
    path = "/api/v1/license"
    for content, expected in [('{"document":"synthetic","document":"duplicate"}', 400), ('x'*25000, 413)]:
        response = await client.post(path+"/preview", content=content,
                                     headers={**auth_headers_admin, "Content-Type": "application/json"})
        assert response.status_code == expected
        assert "synthetic" not in response.text
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    assert (await client.get(path, headers=auth_headers_admin)).status_code == 403


async def test_renewal_expiry_and_replacement_rules(db_session, signer, keys, test_admin):
    moment = [NOW]
    service = LicenseService(db_session, keys, lambda: moment[0])
    initial = await service.status()
    deployment = initial["deployment_id"]
    original = _document(signer, _claims(deployment, grace_period_days=0))
    await service.activate(original, 1, fingerprint(original), user_id=test_admin.id, ip_address="127.0.0.1")

    moment[0] = datetime(2027, 2, 1, tzinfo=timezone.utc)
    assert (await service.status())["state"] == "expired"
    for changes in ({"sequence": 1}, {"sequence": 2, "customer_id": "other"},
                    {"sequence": 2, "not_before": "2027-03-01T00:00:00Z"}):
        data = _claims(deployment, expires_at="2027-04-01T00:00:00Z", **changes)
        with pytest.raises(LicenseError):
            await service.preview(_document(signer, data))
    renewed = _document(signer, _claims(deployment, sequence=2, expires_at="2027-04-01T00:00:00Z"))
    result = await service.activate(renewed, 2, fingerprint(renewed),
                                    user_id=test_admin.id, ip_address="127.0.0.1")
    assert result["state"] == "active" and result["version"] == 3
    assert test_admin.role == "admin"


async def test_signing_key_overlap_and_retirement(db_session, signer, keys, test_admin):
    service = LicenseService(db_session, keys, lambda: NOW)
    deployment = (await service.status())["deployment_id"]
    token = _document(signer, _claims(deployment))
    await service.activate(token, 1, fingerprint(token), user_id=test_admin.id, ip_address="127.0.0.1")
    next_key = Ed25519PrivateKey.generate()
    rotated = {"next-only": next_key.public_key()}
    assert (await LicenseService(db_session, rotated, lambda: NOW).status())["state"] == "invalid"
    overlap = LicenseService(db_session, {**keys, **rotated}, lambda: NOW)
    replacement = _document(next_key, _claims(deployment, sequence=2),
                            {"alg": "Ed25519", "typ": "opendrp-license+jws", "kid": "next-only"})
    await overlap.activate(replacement, 2, fingerprint(replacement), user_id=test_admin.id, ip_address="127.0.0.1")
    assert (await LicenseService(db_session, rotated, lambda: NOW).status())["state"] == "active"


async def test_rewrap_preserves_license(db_session, signer, keys, test_admin, monkeypatch):
    from cryptography.fernet import Fernet
    from app.core import crypto
    from scripts.rotate_keys import rewrap_stored

    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", old_key)
    monkeypatch.setattr(settings, "ENCRYPTION_PREVIOUS_KEYS", "")
    crypto.reset_cache()
    try:
        service = LicenseService(db_session, keys, lambda: NOW)
        deployment = (await service.status())["deployment_id"]
        token = _document(signer, _claims(deployment))
        await service.activate(token, 1, fingerprint(token), user_id=test_admin.id, ip_address="127.0.0.1")
        monkeypatch.setattr(settings, "ENCRYPTION_KEY", new_key)
        monkeypatch.setattr(settings, "ENCRYPTION_PREVIOUS_KEYS", old_key)
        crypto.reset_cache()
        assert await rewrap_stored(db_session) == (1, [])
        monkeypatch.setattr(settings, "ENCRYPTION_PREVIOUS_KEYS", "")
        crypto.reset_cache()
        assert (await service.status())["state"] == "active"
        assert (await service.status())["deployment_id"] == deployment
        monkeypatch.setattr(settings, "ENCRYPTION_KEY", Fernet.generate_key().decode())
        crypto.reset_cache()
        assert (await service.status())["state"] == "unavailable"
        assert (await service.status())["deployment_id"] == deployment
    finally:
        crypto.reset_cache()


@pytest.mark.parametrize("method,route,operation", [
    ("POST", "/api/v1/license/preview", "preview"),
    ("PUT", "/api/v1/license", "activate"),
])
@pytest.mark.parametrize("internal_reason", ["synthetic_internal_reason", "synthetic diagnostic\ninternal only"])
async def test_public_rejection_boundary(client, db_session, auth_headers_admin, monkeypatch,
                                         method, route, operation, internal_reason):
    body = {"document": "synthetic"}
    if method == "PUT":
        body.update(expected_version=1, expected_fingerprint="0" * 64)
    initial = (await client.get("/api/v1/license", headers=auth_headers_admin)).json()

    async def known(*args, **kwargs):
        raise LicenseError("invalid_signature")

    monkeypatch.setattr(LicenseService, operation, known)
    response = await client.request(method, route, headers=auth_headers_admin, json=body)
    assert response.status_code == 400
    assert response.json() == {"detail": "License operation refused", "code": "invalid_signature"}
    assert response.headers["cache-control"] == "no-store"

    async def unexpected(*args, **kwargs):
        raise LicenseError(internal_reason)

    monkeypatch.setattr(LicenseService, operation, unexpected)
    response = await client.request(method, route, headers=auth_headers_admin, json=body)
    assert response.status_code == 503
    assert response.json() == {"detail": "License operation refused", "code": "license_unavailable"}
    assert response.headers["cache-control"] == "no-store"
    assert internal_reason not in response.text
    assert (await client.get("/api/v1/license", headers=auth_headers_admin)).json() == initial
    events = (await db_session.execute(select(AuditLog).where(AuditLog.action == "license.rejected"))).scalars().all()
    assert [event.details["reason"] for event in events] == ["invalid_signature"]


def test_public_license_error_codes():
    expected = {
        "activation_unavailable": 503, "audit_unavailable": 503,
        "document_too_large": 413, "incompatible_replacement": 409,
        "invalid_claims": 400, "invalid_format": 400, "invalid_signature": 400,
        "invalid_stored_license": 503, "license_conflict": 409,
        "license_not_active": 400, "license_unavailable": 503,
        "preview_mismatch": 409, "rate_limited": 429, "stale_sequence": 409,
        "unknown_signing_key": 400, "wrong_deployment": 400,
    }
    for code, status in expected.items():
        error = LicenseError(code)
        assert str(error) == code
        response = error_response(error.code)
        assert response.status_code == status
        assert json.loads(response.body) == {"detail": "License operation refused", "code": code}
