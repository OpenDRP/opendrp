"""Synthetic verified OIDC and independent external source regression checks."""
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app.core.access import AccessContext, Action
from app.core.config import settings
from app.core.exceptions import UnauthorizedException
from app.models.access import AccessPolicy, AccessUserGroupMember
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership
from app.models.installation_license import InstallationLicense
from app.models.user import User
from app.services import identity, oidc_service
from app.services.access_lifecycle import _grants
from app.services.access_management import _snapshot
from tests.test_access_management import assignment, asset, group, harness, role  # noqa: F401
from tests.test_access_lifecycle import bearer


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://identity.example.invalid")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "synthetic-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "synthetic-secret")
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://opendrp.example.invalid/login")
    return settings.OIDC_ISSUER_URL


def claims(email, subject, at, groups=None):
    result = {"iss": settings.OIDC_ISSUER_URL, "sub": subject,
              "aud": settings.OIDC_CLIENT_ID, "iat": int(at.timestamp()),
              "exp": int((at + timedelta(minutes=30)).timestamp()),
              "email": email, "email_verified": True}
    if groups is not None:
        result["groups"] = groups
    return result


async def callback(client, monkeypatch, value):
    state = uuid4().hex
    await oidc_service.store_oidc_state(state, nonce="synthetic", code_verifier="synthetic",
                                       redirect_uri=settings.OIDC_REDIRECT_URI)
    monkeypatch.setattr(oidc_service, "exchange_code_and_verify_id_token", AsyncMock(return_value=value))
    return await client.post("/api/v1/auth/oidc/callback", json={"state": state, "code": "synthetic"})


async def test_verified_pair_not_email_and_free_role_map(client, db_session, test_viewer, provider, monkeypatch):
    monkeypatch.setattr(settings, "OIDC_GROUP_ROLE_MAP", "analysts:analyst")
    at = datetime.now(timezone.utc)
    collision = await callback(client, monkeypatch, claims(test_viewer.email, "different", at, ["analysts"]))
    assert collision.status_code == 403
    assert not await db_session.scalar(select(IdentityLink.id))
    first = await callback(client, monkeypatch, claims("first@example.invalid", "Subject", at, ["analysts"]))
    assert first.status_code == 200
    assert first.json()["user"]["role"] == "analyst"
    uid = first.json()["user"]["id"]
    token = first.json()["access_token"]
    second = await callback(client, monkeypatch, claims("changed@example.invalid", "Subject", at, ["analysts"]))
    assert second.status_code == 200 and second.json()["user"]["id"] == uid
    distinct = await callback(client, monkeypatch, claims("first@example.invalid", "subject", at, ["analysts"]))
    assert distinct.status_code == 403
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://second.example.invalid")
    same_external_id = await callback(client, monkeypatch, claims("first@example.invalid", "Subject", at, ["analysts"]))
    assert same_external_id.status_code == 403
    assert (await client.get("/api/v1/auth/me", headers=bearer(token))).status_code == 401


def test_proof_boundary_and_group_semantics(provider):
    at = datetime.now(timezone.utc)
    proof = identity.verified_proof(claims("person@example.invalid", "Opaque", at, ["Team", "team"]), at)
    assert proof.valid_until == at + timedelta(minutes=15)
    assert proof.groups == {"Team", "team"}
    short = claims("person@example.invalid", "Opaque", at, [])
    short["exp"] = int((at + timedelta(seconds=30)).timestamp())
    assert identity.verified_proof(short, at).valid_until == datetime.fromtimestamp(short["exp"], timezone.utc)
    assert identity.verified_proof(short, at).groups == frozenset()
    assert identity.group_claim(None) is None and identity.group_claim(["Team", 1]) is None
    for field, value in (("iss", "https://other.example.invalid"), ("sub", None), ("exp", 0)):
        with pytest.raises(UnauthorizedException):
            identity.verified_proof(short | {field: value}, at)


async def test_external_source_expiry_and_manual_independence(harness, test_viewer, provider):  # noqa: F811
    h, uid = harness, test_viewer.id
    await h.activate()
    await h.change({"kind": "convert", "id": uid})
    north = await asset(h.db, "north.example.invalid")
    south = await asset(h.db, "south.example.invalid")
    reader = role(actions=["assets.read"])
    area_n = group("asset_group", [north], "North")
    area_s = group("asset_group", [south], "South")
    external = group("user_group", [], "External")
    for item in (reader, area_n, area_s, external,
                 assignment(reader["id"], area_n["id"], user_id=uid),
                 assignment(reader["id"], area_s["id"], user_group_id=external["id"])):
        await h.change(item)
    at = datetime.now(timezone.utc)
    user = await h.db.get(User, uid)
    row = await h.db.get(InstallationLicense, 1)
    iid = UUID(row.deployment_id)
    email = user.email
    proof = identity.verified_proof(claims(email, "opaque", at, ["Team", "Backup"]), at)
    link = await identity.new_link(h.db, user, proof)
    link_id = link.id
    link.state = "approved"
    for external_key in ("Team", "Backup"):
        h.db.add(IdentityMapping(installation_id=iid, provider_key=proof.provider, external_group=external_key,
                                  group_id=external["id"], created_by=h.admin_id, created_at=at))
    await h.db.commit()
    await identity.sync_memberships(h.db, link, proof, license_service=h.license)
    await h.db.commit()
    context = AccessContext(iid, (await h.db.get(AccessPolicy, 1)).revision, True)

    async def assets(when):
        return set().union(*(g.asset_ids for g in await _grants(h.db, uid, context, at=when)
                             if g.action == Action.ASSETS_READ))
    assert await assets(at) == {north, south}
    assert await assets(proof.valid_until) == {north}
    from app.services import delegation_sources
    assert {asset_id for _, asset_id in await h.db.execute(delegation_sources.base_rows(uid, at))} == {north}
    assert not (await h.db.execute(identity.active_memberships(at, uuid4(), uid))).all()
    assert not await h.db.scalar(select(AccessUserGroupMember.user_id).where(
        AccessUserGroupMember.group_id == external["id"]))
    snapshot = (await _snapshot(h.db))[str(uid)]
    assert sum(source.get("origin") == "external" for source in snapshot["sources"].values()) == 2
    # Replacement invalidates evidence tied to the preceding verified license version.
    from tests.test_licensing import _claims, _document
    row = await h.license.row()
    renewed = _document(h.signer, _claims(row.deployment_id, sequence=2, expires_at="2027-03-01T00:00:00Z"))
    preview = await h.license.preview(renewed)
    await h.license.activate(renewed, row.version, preview["fingerprint"], user_id=h.admin_id, ip_address="127.0.0.1")
    assert await assets(at) == {north}
    later = at + timedelta(seconds=5)
    fresh = identity.verified_proof(claims(email, "opaque", later, ["Team", "Backup"]), later)
    link = await h.db.get(IdentityLink, link_id, populate_existing=True)
    await identity.sync_memberships(h.db, link, fresh, license_service=h.license)
    await h.db.commit()
    assert await assets(later) == {north, south}
    removed_at = later + timedelta(seconds=5)
    removed = identity.verified_proof(claims(email, "opaque", removed_at, ["Backup"]), removed_at)
    await identity.sync_memberships(h.db, link, removed, license_service=h.license)
    await h.db.commit()
    assert await assets(removed_at) == {north, south}
    unknown_at = removed_at + timedelta(seconds=5)
    unknown = identity.verified_proof(claims(email, "opaque", unknown_at), unknown_at)
    await identity.sync_memberships(h.db, link, unknown, license_service=h.license)
    await h.db.commit()
    assert await assets(unknown_at) == {north}
    assert {m.state for m in await h.db.scalars(select(IdentityMembership))} == {"withdrawn"}


async def test_recovery_admin_binding_and_targeted_session_revoke(client, db_session, test_admin,
                                                                  test_viewer, provider, monkeypatch):
    from app.models.token import RefreshTokenFamily
    from app.services.access_sessions import SessionBinding
    from app.services.identity_admin import IdentityAdministration, IdentityApply, IdentityPreview

    test_admin.local_recovery_ready = True
    family_id = uuid4()
    db_session.add(RefreshTokenFamily(family_id=family_id, user_id=test_admin.id))
    await db_session.commit()
    binding = SessionBinding(test_admin.id, family_id, test_admin.access_version, "password", 4102444800)
    admin = IdentityAdministration(db_session, binding)
    uid = test_viewer.id
    local = await client.post("/api/v1/auth/login",
                              json={"email": test_viewer.email, "password": "TestPass123!"})
    assert local.status_code == 200
    now = datetime.now(timezone.utc)
    value = claims(test_viewer.email, "bound-person", now)
    assert (await callback(client, monkeypatch, value)).status_code == 403
    identifier = uuid4()
    command = {"kind": "bind", "id": identifier, "user_id": uid,
               "issuer": provider, "subject": "bound-person", "independently_verified": True}

    async def apply(change):
        revision = await db_session.scalar(select(AccessPolicy.revision))
        request = IdentityPreview(revision=revision, change=change)
        preview = await admin.preview(request)
        return await admin.apply(IdentityApply(revision=revision, change=change,
                                                preview_digest=preview["preview_digest"]))

    await apply(command)
    oidc = await callback(client, monkeypatch, value)
    assert oidc.status_code == 200 and oidc.json()["user"]["id"] == str(uid)
    await apply({"kind": "revoke_link", "id": identifier})
    assert (await client.get("/api/v1/auth/me", headers=bearer(oidc.json()["access_token"]))).status_code == 401
    assert (await client.get("/api/v1/auth/me", headers=bearer(local.json()["access_token"]))).status_code == 200
    assert (await callback(client, monkeypatch, value)).status_code == 401


async def test_verified_oidc_mfa_challenge_is_single_use(client, db_session, provider, monkeypatch):
    from app.core import totp
    from app.core.crypto import encrypt_value

    at = datetime.now(timezone.utc)
    value = claims("factor@example.invalid", "factor-subject", at)
    first = await callback(client, monkeypatch, value)
    assert first.status_code == 200
    user = await db_session.get(User, UUID(first.json()["user"]["id"]))
    secret = totp.generate_secret()
    user.totp_secret = encrypt_value(secret)
    user.totp_enabled_at = at
    await db_session.commit()
    second = await callback(client, monkeypatch, value)
    assert second.status_code == 401 and second.headers.get("X-OIDC-Challenge")
    body = {"challenge": second.headers["X-OIDC-Challenge"], "totp_code": totp.code_at(secret, totp.current_step())}
    result = await client.post("/api/v1/auth/oidc/mfa", json=body)
    assert result.status_code == 200
    assert (await client.post("/api/v1/auth/oidc/mfa", json=body)).status_code == 401


async def test_quarantine_requires_explicit_source_reapproval(harness, test_viewer, provider, monkeypatch):  # noqa: F811
    from app.models.token import RefreshTokenFamily
    from app.services.access_sessions import SessionBinding
    from app.services.identity_admin import IdentityAdministration, IdentityApply, IdentityPreview

    h, uid = harness, test_viewer.id
    await h.activate()
    await h.change({"kind": "convert", "id": uid})
    north, south = [await asset(h.db, f"{name}.example.invalid") for name in ("north", "south")]
    reader = role(actions=["assets.read"])
    area_n, area_s = group("asset_group", [north], "North"), group("asset_group", [south], "South")
    external = group("user_group", [], "External")
    for item in (reader, area_n, area_s, external,
                 assignment(reader["id"], area_n["id"], user_id=uid),
                 assignment(reader["id"], area_s["id"], user_group_id=external["id"])):
        await h.change(item)
    family_id = uuid4()
    h.db.add(RefreshTokenFamily(family_id=family_id, user_id=h.admin_id))
    await h.db.commit()
    actor = await h.db.get(User, h.admin_id)
    admin = IdentityAdministration(h.db, SessionBinding(actor.id, family_id, actor.access_version,
                                                         "password", 4102444800), h.license)
    installation_id = UUID((await h.db.get(InstallationLicense, 1)).deployment_id)
    link_id, mapping_id = uuid4(), uuid4()

    async def apply(change):
        revision = await h.db.scalar(select(AccessPolicy.revision))
        preview = await admin.preview(IdentityPreview(revision=revision, change=change))
        return await admin.apply(IdentityApply(revision=revision, change=change,
                                                preview_digest=preview["preview_digest"]))

    await apply({"kind": "bind", "id": link_id, "user_id": uid, "issuer": provider,
                 "subject": "external-subject", "independently_verified": True})
    await apply({"kind": "map", "id": mapping_id, "group_id": external["id"], "external_group": "External"})
    at = datetime.now(timezone.utc)
    user = await h.db.get(User, uid)
    email = user.email
    link = await h.db.get(IdentityLink, link_id)
    proof = identity.verified_proof(claims(email, "external-subject", at, ["External"]), at)
    await identity.sync_memberships(h.db, link, proof, license_service=h.license)
    await h.db.commit()
    source_id = (await h.db.scalar(select(IdentityMembership))).id

    async def assets(when):
        revision = await h.db.scalar(select(AccessPolicy.revision))
        context = AccessContext(installation_id, revision, True)
        return set().union(*(g.asset_ids for g in await _grants(h.db, uid, context, at=when)
                             if g.action == Action.ASSETS_READ))
    assert await assets(at) == {north, south}
    from app.core.audit import AuditLogger, AuditPersistenceError
    quarantine = {"kind": "quarantine", "id": installation_id}
    revision = await h.db.scalar(select(AccessPolicy.revision))
    plan = await admin.preview(IdentityPreview(revision=revision, change=quarantine))
    async def fail_audit(*args, **kwargs):
        raise AuditPersistenceError("synthetic")
    with monkeypatch.context() as scoped:
        scoped.setattr(AuditLogger, "emit", fail_audit)
        with pytest.raises(AuditPersistenceError):
            await admin.apply(IdentityApply(revision=revision, change=quarantine,
                                             preview_digest=plan["preview_digest"]))
    assert await h.db.scalar(select(AccessPolicy.revision)) == revision
    assert await assets(at) == {north, south}
    await apply(quarantine)
    assert await assets(at) == {north}
    assert (await h.db.get(IdentityLink, link_id)).state == "suspended"
    assert (await h.db.get(IdentityMembership, source_id)).state == "retired"
    with pytest.raises(UnauthorizedException):
        await identity.find_link(h.db, proof)
    await h.db.rollback()
    await apply({"kind": "resume_provider", "id": installation_id})
    await apply({"kind": "admit", "id": link_id})
    await apply({"kind": "enable_mapping", "id": mapping_id})
    later = at + timedelta(seconds=4)
    new_proof = identity.verified_proof(claims(email, "external-subject", later, ["External"]), later)
    await identity.sync_memberships(h.db, await h.db.get(IdentityLink, link_id), new_proof, license_service=h.license)
    await h.db.commit()
    assert await assets(later) == {north}
    await apply({"kind": "approve_source", "id": source_id})
    assert await assets(later) == {north}
    latest = later + timedelta(seconds=4)
    restored = identity.verified_proof(claims(email, "external-subject", latest, ["External"]), latest)
    await identity.sync_memberships(h.db, await h.db.get(IdentityLink, link_id), restored, license_service=h.license)
    await h.db.commit()
    assert await assets(latest) == {north, south}


async def test_local_global_admin_manages_mapping_but_cannot_bind_or_quarantine(harness, test_viewer, provider):  # noqa: F811
    from app.core.exceptions import ForbiddenException
    from app.models.token import RefreshTokenFamily
    from app.services.access_sessions import SessionBinding
    from app.services.identity_admin import IdentityAdministration, IdentityApply, IdentityPreview

    h, target_id = harness, test_viewer.id
    await h.activate()
    external = group("user_group", [], "External")
    await h.change(external)
    actor = await h.db.get(User, h.admin_id)
    actor.local_recovery_ready = False
    h.db.add(User(email="recovery@example.invalid", role="admin", password_hash="synthetic",
                  local_recovery_ready=True))
    family_id = uuid4()
    h.db.add(RefreshTokenFamily(family_id=family_id, user_id=actor.id))
    await h.db.commit()
    binding = SessionBinding(actor.id, family_id, actor.access_version, "password", 4102444800)
    admin = IdentityAdministration(h.db, binding, h.license)
    revision = await h.db.scalar(select(AccessPolicy.revision))
    command = {"kind": "map", "id": uuid4(), "group_id": external["id"], "external_group": "Team"}
    request = IdentityPreview(revision=revision, change=command)
    preview = await admin.preview(request)
    await admin.apply(IdentityApply(revision=revision, change=command, preview_digest=preview["preview_digest"]))
    assert len((await admin.listing())["mappings"]) == 1
    revision = await h.db.scalar(select(AccessPolicy.revision))
    installation_id = UUID((await h.db.get(InstallationLicense, 1)).deployment_id)
    for command in (
        {"kind": "bind", "id": uuid4(), "user_id": target_id, "issuer": provider,
         "subject": "person", "independently_verified": True},
        {"kind": "quarantine", "id": installation_id},
    ):
        with pytest.raises(ForbiddenException) as exc:
            await admin.preview(IdentityPreview(revision=revision, change=command))
        assert exc.value.detail == "access_identity_recovery_admin_required"
        await h.db.rollback()
