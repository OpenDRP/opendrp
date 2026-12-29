"""Tests of internal session policy composition using synthetic database rows."""
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from sqlalchemy import select

from app.core.session_policy import Evidence, Factor, SessionStatus
from app.models.access import AccessUserGroup, AccessUserGroupMember
from app.models.installation_license import InstallationLicense
from app.models.session_policy import SessionPolicy
from app.models.token import RefreshTokenFamily
from app.models.user import User
from tests.test_access_management import harness  # noqa: F401
from app.services.family_assurance import decide_family, stage_new_family
from app.services.session_policies import applicable_limits


NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)


async def installation(db):
    row = await db.scalar(select(InstallationLicense).where(InstallationLicense.id == 1))
    return UUID(row.deployment_id)


def policy(installation_id, actor_id, selector, *, selector_id=None, role=None,
           phase="enforced", idle=30, proof=10):
    return SessionPolicy(
        installation_id=installation_id, selector=selector, selector_id=selector_id,
        legacy_role=role, phase=phase, idle_minutes=idle, absolute_hours=8,
        proof_minutes=proof, factors=["local_totp"], operations=["export"],
        effective_at=NOW, transition_end=NOW, created_by=actor_id, created_at=NOW,
    )


async def test_manual_group_scope_and_overlap(db_session, test_viewer, test_admin):
    db = db_session
    install = await installation(db)
    group = AccessUserGroup(name="Manual", name_key="manual")
    db.add(group)
    await db.flush()
    db.add(AccessUserGroupMember(group_id=group.id, user_id=test_viewer.id))
    db.add_all([
        policy(install, test_admin.id, "manual_group", selector_id=group.id, idle=15, proof=5),
        policy(install, test_admin.id, "legacy_role", role="viewer"),
        policy(install, test_admin.id, "installation", phase="draft", idle=5),
        policy(uuid4(), test_admin.id, "installation", idle=5),
    ])
    await db.commit()
    matched = await applicable_limits(db, installation_id=install, user=test_viewer, at=NOW)
    assert matched is not None and matched.idle_minutes == 15 and matched.proof_minutes == 5
    assert await applicable_limits(db, installation_id=install, user=test_admin, at=NOW) is None


async def test_unknown_old_family_and_new_verified_family(db_session, test_viewer, test_admin):
    db = db_session
    install = await installation(db)
    test_viewer.totp_enabled_at = NOW - timedelta(minutes=1)
    db.add(policy(install, test_admin.id, "user", selector_id=test_viewer.id))
    old = RefreshTokenFamily(
        user_id=test_viewer.id, family_id=uuid4(), created_at=NOW, last_issued_at=NOW, revoked=False,
    )
    new = RefreshTokenFamily(
        user_id=test_viewer.id, family_id=uuid4(), created_at=NOW, last_issued_at=NOW, revoked=False,
    )
    db.add_all([old, new])
    await db.flush()
    no_proof = await decide_family(db, user=test_viewer, family_id=old.family_id, installation_id=install, at=NOW)
    assert no_proof is not None and no_proof[0].status is SessionStatus.FACTOR_REQUIRED
    row = await stage_new_family(
        db, user=test_viewer, family_id=new.family_id, installation_id=install, method="password",
        authenticated_at=NOW, evidence=Evidence(Factor.LOCAL_TOTP, NOW),
    )
    await db.commit()
    result = await decide_family(db, user=test_viewer, family_id=row.family_id,
                                 installation_id=install, at=NOW)
    assert result is not None and result[0].allowed
    result = await decide_family(db, user=test_viewer, family_id=row.family_id,
                                 installation_id=install, at=NOW + timedelta(minutes=10), operation="export")
    assert result is not None and result[0].status is SessionStatus.REAUTH_REQUIRED
    new.revoked = True
    await db.commit()
    result = await decide_family(db, user=test_viewer, family_id=row.family_id,
                                 installation_id=install, at=NOW)
    assert result is not None and result[0].status is SessionStatus.REVOKED

async def test_closed_password_factor_evidence_and_refresh_are_distinct(db_session, test_viewer):
    from celery import Celery
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from app.api.deps import get_db
    from app.api.v1 import api_router
    from app.api.v1.routers.access import attach_access
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.exceptions import register_exception_handlers
    from app.core.security import decode_token
    from app.models.session_policy import FamilyAssurance

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(api_router)
    attach_access(app, Celery(broker="memory://"))

    async def database():
        yield db_session

    app.dependency_overrides[get_db] = database
    secret = totp.generate_secret()
    test_viewer.totp_secret = encrypt_value(secret)
    test_viewer.totp_enabled_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    await db_session.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as client:
        result = await client.post("/api/v1/auth/login", json={
            "email": test_viewer.email, "password": "TestPass123!",
            "totp_code": totp.code_at(secret, totp.current_step()),
        })
        assert result.status_code == 200, result.text
        fid = UUID(decode_token(result.json()["access_token"])["family_id"])
        evidence = await db_session.get(FamilyAssurance, fid, populate_existing=True)
        assert evidence is not None and evidence.factor == "local_totp"
        snapshot = (evidence.verified_at, evidence.last_activity, evidence.authenticated_at, evidence.version)
        refreshed = await client.post("/api/v1/auth/refresh",
                                      headers={"X-CSRF-Token": client.cookies["opendrp_csrf"]})
        assert refreshed.status_code == 200, refreshed.text
        await db_session.refresh(evidence)
        assert (evidence.verified_at, evidence.last_activity, evidence.authenticated_at, evidence.version) == snapshot


async def test_public_password_login_does_not_activate_assurance(client, db_session, test_viewer):
    from app.models.session_policy import FamilyAssurance
    result = await client.post("/api/v1/auth/login", json={
        "email": test_viewer.email, "password": "TestPass123!",
    })
    assert result.status_code == 200
    assert await db_session.scalar(select(FamilyAssurance.family_id)) is None

async def test_draft_preview_apply_is_bound_and_has_no_effect(harness, test_admin):  # noqa: F811
    from app.core.exceptions import ConflictException
    from app.models.access import AccessPolicy
    from app.models.session_policy import SessionPolicy
    from app.schemas.session_policy import DraftApply, DraftPreview, PolicyDraft
    from app.services.access_sessions import SessionBinding
    from app.services.session_policy_drafts import PolicyDrafts

    h = harness
    await h.activate()
    now = datetime.now(timezone.utc)
    test_admin.totp_enabled_at = now - timedelta(minutes=1)
    installation_id = await installation(h.db)
    fid = uuid4()
    actor_id = test_admin.id
    version = test_admin.access_version
    h.db.add(RefreshTokenFamily(
        user_id=actor_id, family_id=fid, created_at=now, last_issued_at=now, revoked=False,
    ))
    await h.db.flush()
    await stage_new_family(h.db, user=test_admin, family_id=fid, installation_id=installation_id,
                           method="password", authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now))
    await h.db.commit()
    binding = SessionBinding(actor_id, fid, version, "password", int((now + timedelta(minutes=15)).timestamp()))
    service = PolicyDrafts(h.db, binding, h.license)
    revision = (await h.db.get(AccessPolicy, 1)).revision
    command = PolicyDraft(
        id=uuid4(), selector="managed", idle_minutes=30, absolute_hours=8,
        proof_minutes=10, factors={Factor.LOCAL_TOTP}, operations={"export"},
        effective_at=now, transition_end=now + timedelta(days=1),
    )
    request = DraftPreview(revision=revision, command=command)
    plan = await service.preview(request)
    assert await h.db.get(SessionPolicy, command.id) is None
    with pytest.raises(ConflictException):
        await service.apply(DraftApply(revision=revision, command=command,
                                       expiry=plan["expiry"], digest="0" * 64))
    result = await service.apply(DraftApply(revision=revision, command=command,
                                          expiry=plan["expiry"], digest=plan["digest"]))
    assert result["phase"] == "draft" and result["revision"] == revision + 1
    row = await h.db.get(SessionPolicy, command.id)
    assert row is not None and row.phase == "draft"
    assert await applicable_limits(h.db, installation_id=installation_id,
                                   user=await h.db.get(User, actor_id), at=now) is None



@pytest.mark.parametrize("with_totp", [False, True])
async def test_enforced_family_protects_requests_and_refresh(db_session, test_viewer, test_admin, with_totp):
    from celery import Celery
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from app.api.deps import get_db
    from app.api.v1 import api_router
    from app.api.v1.routers.access import attach_access
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.exceptions import register_exception_handlers
    from app.core.security import decode_token
    from app.core.session_policy import utc
    from app.models.session_policy import FamilyAssurance

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(api_router)
    attach_access(app, Celery(broker="memory://"))

    async def database():
        yield db_session

    app.dependency_overrides[get_db] = database
    install = await installation(db_session)
    rule = policy(install, test_admin.id, "user", selector_id=test_viewer.id)
    rule.idle_minutes = 5
    rule.absolute_hours = 1
    db_session.add(rule)
    login = {"email": test_viewer.email, "password": "TestPass123!"}
    if with_totp:
        secret = totp.generate_secret()
        test_viewer.totp_secret = encrypt_value(secret)
        test_viewer.totp_enabled_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        login["totp_code"] = totp.code_at(secret, totp.current_step())
    await db_session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as client:
        signed_in = await client.post("/api/v1/auth/login", json=login)
        assert signed_in.status_code == 200, signed_in.text
        payload = decode_token(signed_in.json()["access_token"])
        fid = UUID(payload["family_id"])
        row = await db_session.get(FamilyAssurance, fid, populate_existing=True)
        assert row is not None and row.absolute_until is not None
        refresh = decode_token(client.cookies["opendrp_refresh"])
        assert refresh["exp"] <= int(utc(row.absolute_until).timestamp())
        assert payload["exp"] <= int((utc(row.last_activity) + timedelta(minutes=5)).timestamp())
        headers = {"Authorization": "Bearer " + signed_in.json()["access_token"]}
        csrf = {"X-CSRF-Token": client.cookies["opendrp_csrf"]}
        assert (await client.get("/api/v1/auth/me", headers=headers)).status_code == 200
        before = utc(row.last_activity)
        if not with_totp:
            assert (await client.get("/api/v1/access/me", headers=headers)).status_code == 403
            assert (await client.post("/api/v1/auth/refresh", headers=csrf)).status_code == 401
            return

        assert (await client.get("/api/v1/access/me", headers=headers)).status_code == 200
        assert (await client.post("/api/v1/auth/refresh", headers=csrf)).status_code == 200
        await db_session.refresh(row)
        assert utc(row.last_activity) == before
        row.authenticated_at = datetime.now(timezone.utc) - timedelta(minutes=6)
        row.last_activity = row.authenticated_at
        await db_session.commit()
        denied = await client.get("/api/v1/access/me", headers=headers)
        assert denied.status_code == 401, denied.text
        family = await db_session.scalar(select(RefreshTokenFamily).where(
            RefreshTokenFamily.family_id == fid,
        ).execution_options(populate_existing=True))
        assert family.revoked and family.revoked_reason == "session_policy_idle_expired"
        assert (await client.post("/api/v1/auth/refresh",
                                  headers={"X-CSRF-Token": client.cookies["opendrp_csrf"]})).status_code == 401



async def test_local_confirmation_is_target_bound_and_consumed_with_export(harness, test_viewer, test_admin):  # noqa: F811
    from celery import Celery
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from app.api.deps import get_db
    from app.api.v1 import api_router
    from app.api.v1.routers.access import attach_access
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.exceptions import ForbiddenException, register_exception_handlers
    from app.core.security import decode_token
    from app.models.session_policy import SessionProofReceipt
    from app.services.access_data import Query, ScopedData
    from app.services.access_sessions import binding_from_verified
    from tests.test_access_management import assignment, asset, group, role

    h = harness
    await h.activate()
    subject = test_viewer.id
    await h.change({"kind": "convert", "id": subject})
    item = await asset(h.db, "confirmation.example.invalid")
    reader = role(actions=("assets.read", "exports.create"))
    area = group("asset_group", [item], "Confirmation")
    for command in (reader, area, assignment(reader["id"], area["id"], user_id=subject)):
        await h.change(command)
    user = await h.db.get(User, subject, populate_existing=True)
    secret = totp.generate_secret()
    user.totp_secret = encrypt_value(secret)
    user.totp_enabled_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    install = await installation(h.db)
    h.db.add(policy(install, test_admin.id, "user", selector_id=subject))
    await h.db.commit()

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(api_router)
    attach_access(app, Celery(broker="memory://"))

    async def database():
        yield h.db

    app.dependency_overrides[get_db] = database
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as client:
        initial_step = totp.current_step()
        result = await client.post("/api/v1/auth/login", json={
            "email": user.email, "password": "TestPass123!", "totp_code": totp.code_at(secret, initial_step),
        })
        assert result.status_code == 200, result.text
        payload = decode_token(result.json()["access_token"])
        binding = binding_from_verified(user, payload)
        assert binding is not None
        query = Query(dataset="assets")
        with pytest.raises(ForbiddenException, match="reauthentication_required"):
            await ScopedData(h.db, binding, license_service=h.license).export(query, output="csv")
        headers = {"Authorization": "Bearer " + result.json()["access_token"]}
        confirmation = await client.post("/api/v1/access/reauth/export", headers=headers, json={
            "query": query.model_dump(mode="json"),
            "password": "TestPass123!", "totp_code": totp.code_at(secret, max(initial_step + 1, totp.current_step())),
        })
        assert confirmation.status_code == 200, confirmation.text
        receipt = confirmation.json()["receipt"]
        assert await h.db.scalar(select(SessionProofReceipt.receipt_hash)) != receipt
        with pytest.raises(ForbiddenException, match="reauthentication_required"):
            await ScopedData(h.db, binding, license_service=h.license).export(
                Query(dataset="assets", search="different"), output="csv", receipt_token=receipt,
            )
        document = await ScopedData(h.db, binding, license_service=h.license).export(
            query, output="csv", receipt_token=receipt,
        )
        assert "confirmation.example.invalid" in document
        consumed = await h.db.scalar(select(SessionProofReceipt).execution_options(populate_existing=True))
        assert consumed.consumed_at is not None
        with pytest.raises(ForbiddenException, match="reauthentication_required"):
            await ScopedData(h.db, binding, license_service=h.license).export(
                query, output="csv", receipt_token=receipt,
            )



async def test_closed_verified_oidc_assurance_stops_on_profile_version_change(
    db_session, test_admin, monkeypatch,
):
    from celery import Celery
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from app.api.deps import get_db
    from app.api.v1 import api_router
    from app.api.v1.routers.access import attach_access
    from app.core.config import settings
    from app.core.exceptions import register_exception_handlers
    from app.core.security import decode_token
    from app.models.session_policy import FamilyAssurance, ProviderAssuranceProfile
    from app.services.identity import configured_provider
    from tests.test_external_identity import callback, claims

    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://identity.example.invalid")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "synthetic-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "synthetic-secret")
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://opendrp.example.invalid/login")
    monkeypatch.setattr(settings, "OIDC_DEFAULT_ROLE", "viewer")
    monkeypatch.setattr(settings, "OIDC_GROUP_ROLE_MAP", "")
    now = datetime.now(timezone.utc)
    install = await installation(db_session)
    rule = policy(install, test_admin.id, "legacy_role", role="viewer")
    rule.factors = ["verified_idp"]
    profile = ProviderAssuranceProfile(
        installation_id=install, provider_key=configured_provider(), version=1,
        issuer=settings.OIDC_ISSUER_URL, client_id=settings.OIDC_CLIENT_ID,
        accepted_acr=["approved-context"], required_amr=["pwd", "otp"], max_age_seconds=60,
        enabled=True, approved_by=test_admin.id, changed_at=now - timedelta(minutes=1),
    )
    db_session.add_all([rule, profile])
    await db_session.commit()
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(api_router)
    attach_access(app, Celery(broker="memory://"))

    async def database():
        yield db_session

    app.dependency_overrides[get_db] = database
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as client:
        assertion = claims("assured@example.invalid", "assured-subject", now)
        assertion.update(acr="approved-context", amr=["pwd", "otp"], auth_time=int(now.timestamp()))
        response = await callback(client, monkeypatch, assertion)
        assert response.status_code == 200, response.text
        token = response.json()["access_token"]
        fid = UUID(decode_token(token)["family_id"])
        row = await db_session.get(FamilyAssurance, fid, populate_existing=True)
        assert row.factor == "verified_idp" and row.provider_version == 1
        headers = {"Authorization": "Bearer " + token}
        assert (await client.get("/api/v1/access/me", headers=headers)).status_code == 200
        from unittest.mock import AsyncMock
        from app.models.session_policy import SessionProofReceipt
        from app.services import oidc_reauthentication, oidc_service

        states = {}
        async def save(namespace, state, data, ttl):
            assert 0 < ttl <= 300
            states[namespace, state] = data
        async def consume(namespace, state):
            return states.pop((namespace, state))
        monkeypatch.setattr(oidc_reauthentication, "store_continuation", save)
        monkeypatch.setattr(oidc_reauthentication, "consume_continuation", consume)
        monkeypatch.setattr(oidc_service, "discover_oidc_metadata", AsyncMock(return_value={}))
        monkeypatch.setattr(oidc_service, "build_oidc_authorization_url",
                            AsyncMock(return_value="https://identity.example.invalid/authorize"))
        root = "/api/v1/access/reauth/oidc"
        start = await client.post(root+"/start", headers=headers, json={"operation":"export","command":{"dataset":"assets"}})
        assert start.status_code == 200, start.text
        now = datetime.now(timezone.utc)
        fresh = claims("assured@example.invalid", "assured-subject", now)
        fresh.update(acr="approved-context", amr=["pwd", "otp"], auth_time=int(now.timestamp()))
        monkeypatch.setattr(oidc_service, "exchange_code_and_verify_id_token", AsyncMock(return_value=fresh))
        confirmed = await client.post(root+"/complete", headers=headers,
                                      json={"state":start.json()["state"],"code":"synthetic"})
        assert confirmed.status_code == 200, confirmed.text
        stored = await db_session.scalar(select(SessionProofReceipt).execution_options(populate_existing=True))
        assert stored.purpose == "export" and stored.family_id == fid
        assert stored.consumed_at is None
        profile = await db_session.get(ProviderAssuranceProfile, (install, configured_provider()), populate_existing=True)
        profile.version = 2
        await db_session.commit()
        assert (await client.get("/api/v1/access/me", headers=headers)).status_code == 403
        assert (await client.post("/api/v1/auth/refresh",
                                  headers={"X-CSRF-Token": client.cookies["opendrp_csrf"]})).status_code == 401


@pytest.mark.integration
async def test_postgres_receipt_has_one_transaction_winner(db_session, test_viewer, test_admin):
    import asyncio
    from sqlalchemy.ext.asyncio import async_sessionmaker
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.exceptions import ForbiddenException
    from app.models.access import AccessPolicy
    from app.models.session_policy import FamilyAssurance, SessionProofReceipt
    from app.services.access_sessions import SessionBinding
    from app.services.session_receipts import consume_receipt, issue_local_receipt, request_digest

    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("requires dedicated PostgreSQL test database")
    now = datetime.now(timezone.utc)
    install = await installation(db_session)
    user_id = test_viewer.id
    secret = totp.generate_secret()
    test_viewer.totp_secret = encrypt_value(secret)
    test_viewer.totp_enabled_at = now - timedelta(minutes=1)
    fid = uuid4()
    db_session.add_all([
        policy(install, test_admin.id, "user", selector_id=user_id),
        RefreshTokenFamily(user_id=user_id, family_id=fid, created_at=now,
                           last_issued_at=now, revoked=False),
    ])
    await db_session.flush()
    await stage_new_family(db_session, user=test_viewer, family_id=fid, installation_id=install,
                           method="password", authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now))
    await db_session.commit()
    binding = SessionBinding(user_id, fid, test_viewer.access_version, "password",
                             int((now + timedelta(minutes=10)).timestamp()))
    target = request_digest("test.operation", {"target": str(uuid4())})
    token, _ = await issue_local_receipt(db_session, binding, "export", target, "TestPass123!",
                                         totp.code_at(secret, totp.current_step()))
    revision = (await db_session.get(AccessPolicy, 1)).revision
    await db_session.rollback()
    factory = async_sessionmaker(db_session.bind, expire_on_commit=False)
    ready = asyncio.Barrier(2)

    async def consume():
        async with factory() as session:
            assurance = await session.get(FamilyAssurance, fid)
            await ready.wait()
            try:
                await consume_receipt(session, row=assurance, user_id=user_id, purpose="export",
                                      target_hash=target, revision=revision, token=token,
                                      at=datetime.now(timezone.utc))
                await session.commit()
                return True
            except ForbiddenException:
                await session.rollback()
                return False

    assert sorted(await asyncio.wait_for(asyncio.gather(consume(), consume()), timeout=15)) == [False, True]
    saved = await db_session.scalar(select(SessionProofReceipt).execution_options(populate_existing=True))
    assert saved.consumed_at is not None



async def test_provider_profile_approval_and_narrowing_revokes_linked_families(harness, test_admin, test_viewer, monkeypatch):  # noqa: F811
    from app.core import totp
    from app.core.config import settings
    from app.core.crypto import encrypt_value
    from app.models.access import AccessPolicy
    from app.models.session_policy import ProviderAssuranceProfile
    from app.schemas.session_policy import ProviderProfileCommand, ProviderProfilePreview, ProviderProfileApply
    from app.services.access_sessions import SessionBinding
    from app.services.identity import configured_provider
    from app.services.provider_assurance_admin import ProviderAssuranceAdmin, confirmation_target
    from app.services.session_receipts import issue_local_receipt

    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://identity.example.invalid")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "synthetic-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "synthetic-secret")
    h = harness
    viewer_id = test_viewer.id
    await h.activate()
    actor = await h.db.get(User, h.admin_id)
    install = await installation(h.db)
    now = datetime.now(timezone.utc)
    secret = totp.generate_secret()
    actor.totp_secret = encrypt_value(secret)
    actor.totp_enabled_at = now - timedelta(minutes=1)
    fid = uuid4()
    h.db.add(RefreshTokenFamily(user_id=actor.id, family_id=fid, created_at=now, last_issued_at=now, revoked=False))
    await h.db.flush()
    await stage_new_family(h.db, user=actor, family_id=fid, installation_id=install, method="password",
                           authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now))
    await h.db.commit()
    binding = SessionBinding(actor.id, fid, actor.access_version, "password", int((now + timedelta(minutes=10)).timestamp()))
    revision = (await h.db.get(AccessPolicy, 1)).revision
    request = ProviderProfilePreview(revision=revision, command=ProviderProfileCommand(
        expected_version=0, enabled=True, accepted_acr={"approved"}, required_amr={"pwd", "otp"}, max_age_seconds=300,
    ))
    step = totp.current_step()
    token, _ = await issue_local_receipt(h.db, binding, "identity", confirmation_target(request),
                                         "TestPass123!", totp.code_at(secret, step))
    admin = ProviderAssuranceAdmin(h.db, binding, h.license)
    plan = await admin.preview(request)
    result = await admin.apply(ProviderProfileApply(
        revision=revision, command=request.command, digest=plan["digest"], expiry=plan["expiry"],
    ), token)
    assert result["version"] == 1 and result["enabled"]
    profile = await h.db.get(ProviderAssuranceProfile, (install, configured_provider()))
    assert profile.version == 1
    user = await h.db.get(User, viewer_id)
    before = datetime.now(timezone.utc)
    oidc_fid = uuid4()
    h.db.add(RefreshTokenFamily(user_id=user.id, family_id=oidc_fid, created_at=before,
                               last_issued_at=before, revoked=False))
    await h.db.flush()
    await stage_new_family(
        h.db, user=user, family_id=oidc_fid, installation_id=install, method="oidc", authenticated_at=before,
        evidence=Evidence(Factor.VERIFIED_IDP, before, before + timedelta(minutes=1)), profile=profile,
    )
    await h.db.commit()
    request = ProviderProfilePreview(revision=result["revision"], command=request.command.model_copy(
        update={"expected_version": 1, "enabled": False},
    ))
    token, _ = await issue_local_receipt(h.db, binding, "identity", confirmation_target(request),
                                         "TestPass123!", totp.code_at(secret, max(step + 1, totp.current_step())))
    plan = await admin.preview(request)
    assert plan["affected_families"] == 1
    result = await admin.apply(ProviderProfileApply(
        revision=request.revision, command=request.command, digest=plan["digest"], expiry=plan["expiry"],
    ), token)
    assert result["version"] == 2 and not result["enabled"]
    external = await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == oidc_fid)
                                 .execution_options(populate_existing=True))
    local = await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == fid)
                              .execution_options(populate_existing=True))
    assert external.revoked and not local.revoked



@pytest.mark.parametrize("due_before_replacement", [False, True])
async def test_session_policy_schedule_cutoff_license_replacement_and_retirement(
    harness, test_viewer, due_before_replacement,  # noqa: F811
):
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.models.access import AccessPolicy
    from app.schemas.session_policy import PolicyTransition, PolicyTransitionPreview, PolicyTransitionApply
    from app.services.access_sessions import SessionBinding
    from app.services.session_policy_lifecycle import SessionPolicyLifecycle, confirmation_target
    from app.services.session_receipts import issue_local_receipt
    from tests.test_licensing import _claims, _document

    h = harness
    viewer_id = test_viewer.id
    await h.activate()
    actor = await h.db.get(User, h.admin_id)
    install = await installation(h.db)
    now = datetime.now(timezone.utc)
    secret = totp.generate_secret()
    actor.totp_secret = encrypt_value(secret)
    actor.totp_enabled_at = now - timedelta(minutes=1)
    admin_fid, viewer_fid, policy_id = uuid4(), uuid4(), uuid4()
    rule = policy(install, actor.id, "user", selector_id=viewer_id, phase="draft")
    rule.id = policy_id
    h.db.add_all([
        rule,
        RefreshTokenFamily(user_id=actor.id, family_id=admin_fid, created_at=now, last_issued_at=now, revoked=False),
        RefreshTokenFamily(user_id=viewer_id, family_id=viewer_fid, created_at=now, last_issued_at=now, revoked=False),
    ])
    await h.db.flush()
    await stage_new_family(h.db, user=actor, family_id=admin_fid, installation_id=install, method="password",
                           authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now))
    await h.db.commit()
    binding = SessionBinding(actor.id, admin_fid, actor.access_version, "password", int((now + timedelta(minutes=15)).timestamp()))
    revision = (await h.db.get(AccessPolicy, 1)).revision
    start, cutoff = now + timedelta(minutes=2), now + timedelta(minutes=4)
    request = PolicyTransitionPreview(revision=revision, command=PolicyTransition(
        id=policy_id, expected_version=1, operation="schedule", effective_at=start, transition_end=cutoff,
    ))
    step = totp.current_step()
    token, _ = await issue_local_receipt(h.db, binding, "policy", confirmation_target(request),
                                         "TestPass123!", totp.code_at(secret, step))
    service = SessionPolicyLifecycle(h.db, binding, h.license)
    plan = await service.preview(request)
    applied = await service.apply(PolicyTransitionApply(
        revision=request.revision, command=request.command, expiry=plan["expiry"], digest=plan["digest"],
    ), token)
    assert applied["phase"] == "scheduled" and applied["version"] == 2
    viewer = await h.db.get(User, viewer_id, populate_existing=True)
    assert await applicable_limits(h.db, installation_id=install, user=viewer, at=start,
                                   family_started=now, license_service=h.license) is None
    assert await applicable_limits(h.db, installation_id=install, user=viewer, at=start,
                                   family_started=start, license_service=h.license) is not None
    assert await applicable_limits(h.db, installation_id=install, user=viewer, at=cutoff,
                                   family_started=now, license_service=h.license) is not None
    row = await h.license.row()
    h.now = cutoff if due_before_replacement else start - timedelta(seconds=1)
    document = _document(h.signer, _claims(row.deployment_id, sequence=2, expires_at="2027-03-01T00:00:00Z"))
    preview = await h.license.preview(document)
    await h.license.activate(document, row.version, preview["fingerprint"], user_id=h.admin_id, ip_address="127.0.0.1")
    current = await h.db.get(SessionPolicy, policy_id, populate_existing=True)
    assert current.version == 3
    viewer = await h.db.get(User, viewer_id, populate_existing=True)
    if not due_before_replacement:
        assert current.phase == "retired"
        assert await applicable_limits(h.db, installation_id=install, user=viewer, at=cutoff,
                                       family_started=cutoff, license_service=h.license) is None
        return
    assert current.phase == "enforced"
    assert await applicable_limits(h.db, installation_id=install, user=viewer, at=cutoff + timedelta(days=365),
                                   family_started=now, license_service=h.license) is not None
    revision = (await h.db.get(AccessPolicy, 1, populate_existing=True)).revision
    request = PolicyTransitionPreview(revision=revision, command=PolicyTransition(
        id=policy_id, expected_version=3, operation="retire",
    ))
    token, _ = await issue_local_receipt(h.db, binding, "policy", confirmation_target(request),
                                         "TestPass123!", totp.code_at(secret, max(step + 1, totp.current_step())))
    plan = await service.preview(request)
    retired = await service.apply(PolicyTransitionApply(
        revision=request.revision, command=request.command, expiry=plan["expiry"], digest=plan["digest"],
    ), token)
    assert retired["phase"] == "retired" and retired["version"] == 4
    family = await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == viewer_fid)
                               .execution_options(populate_existing=True))
    assert family.revoked
    viewer = await h.db.get(User, viewer_id, populate_existing=True)
    assert await applicable_limits(h.db, installation_id=install, user=viewer, at=cutoff + timedelta(days=365),
                                   family_started=cutoff, license_service=h.license) is None

async def test_administrative_effect_uses_exact_receipt_atomically(harness, test_admin):  # noqa: F811
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.exceptions import ForbiddenException
    from app.models.access import AccessPolicy, AccessRole
    from app.models.session_policy import SessionProofReceipt
    from app.schemas.access import ApplyRequest
    from app.services.access_sessions import SessionBinding
    from app.services.session_receipts import AdministrativeEffect, administrative_target, issue_local_receipt
    from tests.test_access_management import role

    h = harness
    await h.activate()
    now = datetime.now(timezone.utc)
    secret = totp.generate_secret()
    actor_id = test_admin.id
    actor = await h.db.get(User, actor_id, populate_existing=True)
    actor.totp_secret = encrypt_value(secret)
    actor.totp_enabled_at = now - timedelta(minutes=1)
    iid = await installation(h.db)
    rule = policy(iid, actor_id, "user", selector_id=actor_id)
    rule.operations = ["grant"]
    fid = uuid4()
    h.db.add_all([rule, RefreshTokenFamily(user_id=actor_id, family_id=fid, created_at=now,
                                            last_issued_at=now, revoked=False)])
    await h.db.flush()
    await stage_new_family(h.db, user=actor, family_id=fid, installation_id=iid,
                           method="password", authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now))
    binding = SessionBinding(actor_id, fid, actor.access_version, "password",
                             int((now + timedelta(minutes=15)).timestamp()))
    await h.db.commit()
    plan = await h.preview(role(name="Receipt-bound"))
    request = ApplyRequest(revision=plan["revision"], change=plan["command"], preview_digest=plan["preview_digest"])
    actor = await h.db.get(User, actor_id)
    with pytest.raises(ForbiddenException, match="reauthentication_required"):
        await h.service.apply(actor, request, confirmation=AdministrativeEffect(binding, "access", request, None))
    token, _ = await issue_local_receipt(h.db, binding, "grant", administrative_target("access", request),
                                         "TestPass123!", totp.code_at(secret, totp.current_step()))
    wrong = request.model_copy(update={"preview_digest": "0" * 64})
    actor = await h.db.get(User, actor_id)
    with pytest.raises(ForbiddenException, match="reauthentication_required"):
        await h.service.apply(actor, wrong, confirmation=AdministrativeEffect(binding, "access", wrong, token))
    stored = await h.db.scalar(select(SessionProofReceipt).execution_options(populate_existing=True))
    assert stored.consumed_at is None
    assert (await h.db.get(AccessPolicy, 1)).revision == request.revision
    actor = await h.db.get(User, actor_id)
    result = await h.service.apply(actor, request, confirmation=AdministrativeEffect(binding, "access", request, token))
    assert result["revision"] == request.revision + 1
    assert await h.db.get(AccessRole, request.change.id)
    stored = await h.db.scalar(select(SessionProofReceipt).execution_options(populate_existing=True))
    assert stored.consumed_at is not None


async def test_expanded_assignment_revokes_only_grandfathered_family(harness, test_admin, test_viewer):  # noqa: F811
    from app.core import totp
    from app.core.crypto import encrypt_value
    from tests.test_access_management import asset, assignment, group, role

    h = harness
    await h.activate()
    actor_id, subject = test_admin.id, test_viewer.id
    await h.change({"kind": "convert", "id": subject})
    item = await asset(h.db, "transition-expansion.example.invalid")
    reader = role()
    area = group("asset_group", [item], "Transition scope")
    await h.change(reader)
    await h.change(area)
    at = datetime.now(timezone.utc)
    iid = await installation(h.db)
    rule = policy(iid, actor_id, "user", selector_id=subject)
    rule.effective_at = at - timedelta(minutes=10)
    rule.transition_end = at + timedelta(hours=1)
    # The existing rule is enforced, with only previously issued families
    # allowed to finish the bounded transition. A new grant must end that grace.
    h.db.add(rule)
    user = await h.db.get(User, subject)
    user.totp_secret = encrypt_value(totp.generate_secret())
    user.totp_enabled_at = at - timedelta(minutes=30)
    old_id, new_id = uuid4(), uuid4()
    h.db.add_all([
        RefreshTokenFamily(user_id=subject, family_id=old_id, created_at=at-timedelta(minutes=20),
                           last_issued_at=at-timedelta(minutes=20), revoked=False),
        RefreshTokenFamily(user_id=subject, family_id=new_id, created_at=at, last_issued_at=at, revoked=False),
    ])
    await h.db.commit()
    await h.change(assignment(reader["id"], area["id"], user_id=subject))
    old = await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == old_id)
                            .execution_options(populate_existing=True))
    new = await h.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == new_id)
                            .execution_options(populate_existing=True))
    assert old.revoked and old.revoked_reason == "session_policy_grant_expansion"
    assert not new.revoked

async def test_same_identity_oidc_enrollment_and_replay(db_session, test_admin, monkeypatch):
    from unittest.mock import AsyncMock
    from celery import Celery
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from app.api.deps import get_db
    from app.api.v1 import api_router
    from app.api.v1.routers.access import attach_access
    from app.core import totp
    from app.core.config import settings
    from app.core.exceptions import ForbiddenException, register_exception_handlers
    from app.core.security import decode_token
    from app.services import oidc_reauthentication, oidc_service
    from tests.test_external_identity import callback, claims

    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://identity.example.invalid")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "synthetic-client")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "synthetic-secret")
    monkeypatch.setattr(settings, "OIDC_REDIRECT_URI", "https://opendrp.example.invalid/login")
    monkeypatch.setattr(settings, "OIDC_DEFAULT_ROLE", "viewer")
    monkeypatch.setattr(settings, "OIDC_GROUP_ROLE_MAP", "")
    iid = await installation(db_session)
    db_session.add(policy(iid, test_admin.id, "legacy_role", role="viewer"))
    await db_session.commit()
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(api_router)
    attach_access(app, Celery(broker="memory://"))
    async def database():
        yield db_session
    app.dependency_overrides[get_db] = database

    # Synthetic transport and one-shot state. The Redis-backed implementation
    # is tested separately in integration; no actual IdP is contacted.
    states = {}
    async def save(namespace, token, data, ttl):
        assert 0 < ttl <= 300
        states[namespace, token] = data
    async def consume(namespace, token):
        result = states.pop((namespace, token), None)
        if result is None:
            raise ForbiddenException("reauthentication_required")
        return result
    monkeypatch.setattr(oidc_reauthentication, "store_continuation", save)
    monkeypatch.setattr(oidc_reauthentication, "consume_continuation", consume)
    monkeypatch.setattr(oidc_service, "discover_oidc_metadata", AsyncMock(return_value={}))
    monkeypatch.setattr(oidc_service, "build_oidc_authorization_url",
                        AsyncMock(return_value="https://identity.example.invalid/authorize"))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver") as client:
        initial = await callback(client, monkeypatch, claims("oidc-enroll@example.invalid", "subject", datetime.now(timezone.utc)))
        assert initial.status_code == 200, initial.text
        token = initial.json()["access_token"]
        uid = UUID(initial.json()["user"]["id"])
        fid = UUID(decode_token(token)["family_id"])
        user = await db_session.get(User, uid)
        original_password_hash = user.password_hash
        headers = {"Authorization": "Bearer " + token}
        assert (await client.get("/api/v1/access/me", headers=headers)).status_code == 403
        root = "/api/v1/access/reauth/oidc"
        started = await client.post(root+"/start", headers=headers, json={"operation": "enroll"})
        assert started.status_code == 200, started.text
        first_state = started.json()["state"]
        now = datetime.now(timezone.utc)
        wrong = claims("oidc-enroll@example.invalid", "different-subject", now)
        wrong["auth_time"] = int(now.timestamp())
        monkeypatch.setattr(oidc_service, "exchange_code_and_verify_id_token", AsyncMock(return_value=wrong))
        denied = await client.post(root+"/complete", headers=headers, json={"state": first_state, "code": "synthetic"})
        assert denied.status_code == 403, denied.text
        assert (await client.post(root+"/complete", headers=headers,
                                  json={"state": first_state, "code": "synthetic"})).status_code == 403
        started = await client.post(root+"/start", headers=headers, json={"operation": "enroll"})
        assert started.status_code == 200, started.text
        now = datetime.now(timezone.utc)
        same = claims("changed-email@example.invalid", "subject", now)
        same["auth_time"] = int(now.timestamp())
        monkeypatch.setattr(oidc_service, "exchange_code_and_verify_id_token", AsyncMock(return_value=same))
        setup = await client.post(root+"/complete", headers=headers, json={"state":started.json()["state"],"code":"synthetic"})
        assert setup.status_code == 200, setup.text
        item = setup.json()
        assert (await db_session.get(User, uid, populate_existing=True)).totp_enabled_at is None
        result = await client.post(root+"/enroll", headers=headers,
                                   json={"enrollment": item["enrollment"], "totp_code": totp.code_at(item["secret"], totp.current_step())})
        assert result.status_code == 200, result.text
        assert result.json()["sign_in_required"]
        user = await db_session.get(User, uid, populate_existing=True)
        assert user.totp_enabled_at is not None and user.password_hash == original_password_hash
        family = await db_session.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == fid)
                                        .execution_options(populate_existing=True))
        assert family.revoked
        assert (await client.get("/api/v1/access/me", headers=headers)).status_code == 401

async def test_restore_quarantine_binds_installation_revision_and_retains_history(db_session, test_admin, test_viewer):
    from app.core.exceptions import ConflictException
    from app.models.access import AccessPolicy
    from app.models.session_policy import FamilyAssurance, SessionProofReceipt
    from app.services.session_recovery import quarantine_restored_session_state

    db = db_session
    iid = await installation(db)
    now = datetime.now(timezone.utc)
    actor_id, user_id = test_admin.id, test_viewer.id
    original_version = test_viewer.access_version
    original_revision = (await db.get(AccessPolicy, 1)).revision
    rule = policy(iid, actor_id, "user", selector_id=user_id)
    fid = uuid4()
    db.add_all([rule, RefreshTokenFamily(user_id=user_id, family_id=fid, created_at=now,
                                           last_issued_at=now, revoked=False)])
    await db.flush()
    assurance = await stage_new_family(db, user=test_viewer, family_id=fid, installation_id=iid,
                                        method="password", authenticated_at=now, evidence=None)
    original_assurance = assurance.version
    rule_id = rule.id
    db.add(SessionProofReceipt(receipt_hash="a"*64, family_id=fid, installation_id=iid, user_id=user_id,
                               purpose="export", request_hash="b"*64, policy_revision=original_revision,
                               access_version=original_version, assurance_version=original_assurance,
                               created_at=now, expires_at=now+timedelta(minutes=2)))
    await db.commit()
    with pytest.raises(ConflictException, match="access_installation_mismatch"):
        await quarantine_restored_session_state(db, uuid4(), original_revision)
    await db.rollback()
    with pytest.raises(ConflictException, match="access_policy_revision_conflict"):
        await quarantine_restored_session_state(db, iid, original_revision+1)
    await db.rollback()
    result = await quarantine_restored_session_state(db, iid, original_revision)
    assert result["families_revoked"] == 1
    await db.rollback()
    unchanged = await db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == fid))
    assert not unchanged.revoked
    result = await quarantine_restored_session_state(db, iid, original_revision)
    await db.commit()
    assert result["revision"] == original_revision+1
    current = await db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == fid)
                             .execution_options(populate_existing=True))
    assert current.revoked and current.revoked_reason == "restore_quarantine"
    assert (await db.get(User, user_id, populate_existing=True)).access_version == original_version+1
    assert (await db.get(FamilyAssurance, fid, populate_existing=True)).version == original_assurance+1
    assert (await db.get(SessionProofReceipt, "a"*64, populate_existing=True)).assurance_version == original_assurance
    assert (await db.get(SessionPolicy, rule_id, populate_existing=True)).phase == "enforced"

@pytest.mark.integration
async def test_oidc_enterprise_continuation_real_redis_is_single_use(monkeypatch):
    import asyncio
    import os
    import secrets
    from app.core.config import settings
    from app.core.exceptions import ForbiddenException
    from app.services.oidc_reauthentication import consume_continuation, store_continuation

    url = os.environ.get("INTEGRATION_REDIS_URL")
    if not url:
        if os.environ.get("REQUIRE_INTEGRATION") == "1":
            pytest.fail("INTEGRATION_REDIS_URL is required")
        pytest.skip("requires dedicated integration Redis")
    monkeypatch.setattr(settings, "REDIS_URL", url)
    token = secrets.token_urlsafe(32)
    await store_continuation("test", token, {"purpose":"synthetic"}, 10)

    async def consume():
        try:
            return await consume_continuation("test", token)
        except ForbiddenException:
            return None

    results = await asyncio.gather(consume(), consume())
    assert sum(result == {"purpose":"synthetic"} for result in results) == 1
    assert results.count(None) == 1
    with pytest.raises(ForbiddenException):
        await consume_continuation("test", token)



@pytest.mark.parametrize("grouped", [False, True])
async def test_scheduled_assignment_applies_policy_at_start_without_writer(harness, test_viewer, grouped):  # noqa: F811
    from tests.test_access_management import asset, assignment, group, role

    h = harness
    subject = test_viewer.id
    await h.activate()
    await h.change({"kind": "convert", "id": subject})
    item = await asset(h.db, "scheduled-transition.example.invalid")
    reader = role()
    area = group("asset_group", [item], "Scheduled scope")
    await h.change(reader)
    await h.change(area)
    owner = {"user_id": subject}
    if grouped:
        team = group("user_group", [subject], "Scheduled recipients")
        await h.change(team)
        owner = {"user_group_id": team["id"]}
    now = datetime.now(timezone.utc)
    effective = now + timedelta(minutes=2)
    start = effective + timedelta(minutes=2)
    end = start + timedelta(minutes=2)
    cutoff = end + timedelta(minutes=2)
    await h.change(assignment(reader["id"], area["id"], **owner,
                              starts_at=start, ends_at=end, basis="Scheduled duty"))
    iid = await installation(h.db)
    installed = await h.license.row()
    claims = h.license.current(installed)
    assert claims is not None
    rule = policy(iid, h.admin_id, "user", selector_id=subject, phase="scheduled")
    rule.effective_at = effective
    rule.transition_end = cutoff
    rule.approval_license_version = installed.version
    rule.approval_grace_end = claims.grace_end
    rule.approved_by = h.admin_id
    rule.approved_at = now
    fid = uuid4()
    user = await h.db.get(User, subject)
    h.db.add_all([
        rule,
        RefreshTokenFamily(user_id=subject, family_id=fid, created_at=now, last_issued_at=now, revoked=False),
    ])
    await h.db.flush()
    await stage_new_family(h.db, user=user, family_id=fid, installation_id=iid,
                           method="password", authenticated_at=now, evidence=None)
    await h.db.commit()
    assert await applicable_limits(h.db, installation_id=iid, user=user, at=effective,
                                   family_started=None, license_service=h.license) is not None
    assert await decide_family(h.db, user=user, family_id=fid, installation_id=iid,
                               at=start-timedelta(microseconds=1), license_service=h.license) is None
    result = await decide_family(h.db, user=user, family_id=fid, installation_id=iid,
                                 at=start, license_service=h.license)
    assert result is not None and result[0].status is SessionStatus.FACTOR_REQUIRED
    await h.db.commit()
    after = await decide_family(h.db, user=user, family_id=fid, installation_id=iid,
                                at=end, license_service=h.license)
    assert after is not None and after[0].status is SessionStatus.FACTOR_REQUIRED
