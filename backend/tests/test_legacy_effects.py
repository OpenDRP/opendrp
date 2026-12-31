"""HTTP and offline contracts on synthetic accounts only."""
import asyncio
from datetime import datetime, timedelta, timezone
import time
from uuid import UUID, uuid4

from celery import Celery
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy import select

from app.api.deps import get_db
from app.api.v1 import api_router
from app.api.v1.routers.access import attach_access
from app.core import totp
from app.core.crypto import encrypt_value
from app.core.exceptions import ConflictException, register_exception_handlers
from app.core.security import decode_token
from app.core.session_policy import PRIVILEGED_OPERATIONS
from app.models.access import AccessPolicy
from app.models.session_policy import FamilyAssurance, SessionProofReceipt
from app.models.token import RefreshTokenFamily
from app.services.session_policy_routes import GLOBAL_OPERATIONS, classified
from app.services.session_recovery import retire_blocking_policy
from tests.route_table import capabilities_of, dependency_names, iter_api_routes
from tests.test_family_assurance import installation, policy


def test_entire_legacy_catalogue_matches_dependencies_and_aliases():
    from app.main import app
    operations = set()
    for path, methods, route in iter_api_routes(app.routes):
        names = dependency_names(route)
        for method in methods:
            key = method, path.removeprefix("/api/v1")
            if "get_current_user" not in names:
                assert key not in GLOBAL_OPERATIONS
                continue
            assert classified(method, path)
            if key[1].startswith("/auth/"):
                continue
            assert "_legacy_effect" in names
            rule = GLOBAL_OPERATIONS[key]
            assert capabilities_of(route) == {rule.capability}
            assert set(rule.purposes) <= PRIVILEGED_OPERATIONS
            if rule.kind in ("disclosure", "dispatch"):
                assert rule.purposes
            operations.add(key)
    assert operations == set(GLOBAL_OPERATIONS)
    assert not classified("GET", "/api/v1/future")
    assert not classified("DELETE", "/api/v1/dashboard/stats")


def closed(db):
    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(api_router)
    attach_access(app, Celery(broker="memory://"))

    async def override():
        try:
            yield db
        except Exception:
            await db.rollback()
            raise

    app.dependency_overrides[get_db] = override
    return AsyncClient(transport=ASGITransport(app=app), base_url="https://testserver/api/v1/")


async def regulated(db, user, client):
    secret = totp.generate_secret()
    now = datetime.now(timezone.utc)
    user.totp_enabled_at = now - timedelta(minutes=2)
    user.totp_secret = encrypt_value(secret)
    rule = policy(await installation(db), user.id, "user", selector_id=user.id)
    rule.effective_at = rule.transition_end = now - timedelta(minutes=1)
    rule.operations = sorted(PRIVILEGED_OPERATIONS)
    db.add(rule)
    await db.commit()
    # Exercise the previous step at login and reserve the current one for
    # confirmation. Leave time for password verification before rollover.
    remaining = totp.STEP_SECONDS - time.time() % totp.STEP_SECONDS
    if remaining < 2:
        await asyncio.sleep(remaining + 0.05)
    reply = await client.post("auth/login", json={
        "email": user.email, "password": "TestPass123!",
        "totp_code": totp.code_at(secret, totp.current_step() - 1),
    })
    assert reply.status_code == 200
    token = reply.json()["access_token"]
    client.headers["Authorization"] = "Bearer " + token
    return secret, UUID(decode_token(token)["family_id"])


async def confirm(client, response, secret):
    assert response.status_code == 403
    detail = response.json()["detail"]
    assert set(detail) == {"code", "challenge", "operation", "purpose"}
    reply = await client.post("access/reauth/global", json={
        "password": "TestPass123!", "totp_code": totp.code_at(secret, totp.current_step()),
        "command": {k: detail[k] for k in ("purpose", "challenge")},
    })
    assert reply.status_code == 200, reply.status_code
    return {"X-Reauthentication-Receipt": reply.json()["receipt"]}


@pytest.mark.parametrize("fixture", ["test_admin", "test_analyst", "test_viewer"])
async def test_regulated_global_access_and_single_use_export(db_session, test_admin, test_analyst, test_viewer, fixture):
    user = {"test_admin": test_admin, "test_analyst": test_analyst, "test_viewer": test_viewer}[fixture]
    db = db_session
    async with closed(db) as client:
        secret, fid = await regulated(db, user, client)
        original = (await db.get(FamilyAssurance, fid)).last_activity
        for endpoint in ("dashboard/stats", "assets", "dashboard/overview"):
            assert (await client.get(endpoint)).status_code == 200
        assert (await db.get(FamilyAssurance, fid, populate_existing=True)).last_activity == original
        if fixture != "test_admin":
            assert (await client.get("users")).status_code == 403
        headers = await confirm(client, await client.get("assets/export"), secret)
        assert (await client.get("assets/export?changed=true", headers=headers)).status_code == 403
        assert (await client.get("assets/export", headers=headers)).status_code == 200
        assert (await client.get("assets/export", headers=headers)).status_code == 403
        family = await db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == fid))
        family.revoked = True
        await db.commit()
        assert (await client.get("assets")).status_code == 401


async def test_role_write_is_bound_to_target_body_and_mandatory_audit(db_session, test_admin, test_viewer, monkeypatch):
    from app.core.audit import AuditLogger

    db = db_session
    uid, epoch = test_viewer.id, test_viewer.access_version
    path = f"users/{uid}"
    change = {"role": "analyst"}
    async with closed(db) as client:
        secret, fid = await regulated(db, test_admin, client)
        headers = await confirm(client, await client.put(path, json=change), secret)
        assert (await client.put(path, json={"role": "admin"}, headers=headers)).status_code == 403

        async def fail(*args, **kwargs):
            raise RuntimeError("synthetic audit failure")

        with monkeypatch.context() as m:
            m.setattr(AuditLogger, "emit", fail)
            with pytest.raises(RuntimeError, match="synthetic audit failure"):
                await client.put(path, json=change, headers=headers)
        assert (await db.scalar(select(SessionProofReceipt).where(SessionProofReceipt.family_id == fid))).consumed_at is None
        await db.refresh(test_viewer)
        assert test_viewer.role == "viewer"
        result = await client.put(path, json=change, headers=headers)
        assert result.status_code == 200, result.status_code
        await db.refresh(test_viewer)
        assert test_viewer.role == "analyst" and test_viewer.access_version == epoch + 1
        assert (await client.put(path, json=change, headers=headers)).status_code == 403


async def test_recovery_only_retires_exact_incompatible_rule_with_local_proof(db_session, test_admin, test_analyst):
    db = db_session
    iid = await installation(db)
    secret = totp.generate_secret()
    actor = test_admin
    actor.local_recovery_ready = True
    actor.totp_secret = encrypt_value(secret)
    now = datetime.now(timezone.utc)
    actor.totp_enabled_at = now - timedelta(minutes=2)
    rule = policy(iid, actor.id, "user", selector_id=actor.id)
    rule.effective_at = rule.transition_end = now - timedelta(minutes=1)
    rule.factors = ["verified_idp"]
    other = policy(iid, actor.id, "legacy_role", role="admin")
    other.effective_at = other.transition_end = rule.effective_at
    family = RefreshTokenFamily(user_id=actor.id, family_id=uuid4(), created_at=now, last_issued_at=now, revoked=False)
    db.add_all([rule, other, family])
    await db.commit()
    revision = (await db.get(AccessPolicy, 1)).revision
    inputs = dict(installation_id=iid, revision=revision, policy_id=rule.id, version=rule.version,
                  administrator=actor.id, password="TestPass123!", code=totp.code_at(secret, totp.current_step()))
    for change in ({"installation_id": uuid4()}, {"revision": revision+1}, {"policy_id": other.id},
                   {"version": rule.version+1}, {"password": "invalid"}, {"code": "invalid"}):
        with pytest.raises(ConflictException):
            await retire_blocking_policy(db, **{**inputs, **change})
    test_analyst.role = "admin"
    test_analyst.local_recovery_ready = True
    await db.flush()
    with pytest.raises(ConflictException, match="session_local_path_available"):
        await retire_blocking_policy(db, **inputs)
    test_analyst.role = "analyst"
    await db.flush()
    result = await retire_blocking_policy(db, **inputs)
    assert result["revision"] == revision+1 and result["families_revoked"] == 1
    await db.commit()
    await db.refresh(family)
    assert family.revoked and rule.phase == "retired" and other.phase == "enforced"
    with pytest.raises(ConflictException):
        await retire_blocking_policy(db, **inputs)


async def test_bound_job_rechecks_session_without_exposing_receipt(db_session, test_admin):
    from app.api.v1.routers.jobs import _to_response
    from app.core.exceptions import ForbiddenException
    from app.models.job import Job, JobType
    from app.services.job_service import JobService
    from app.services.legacy_effects import verify_work
    from app.services.session_receipts import consume_receipt, issue_local_receipt
    from app.services.access_sessions import SessionBinding

    db = db_session
    async with closed(db) as client:
        secret, fid = await regulated(db, test_admin, client)
        now = datetime.now(timezone.utc)
        uid = test_admin.id
        epoch = test_admin.access_version
        expires = int((now + timedelta(minutes=10)).timestamp())
        binding = SessionBinding(uid, fid, epoch, "password", expires)
        target = "b" * 64
        token, deadline = await issue_local_receipt(db, binding, "sensitive", target,
                                                   "TestPass123!", totp.code_at(secret, totp.current_step()))
        row = await db.get(FamilyAssurance, fid)
        revision = (await db.get(AccessPolicy, 1)).revision
        receipt = await consume_receipt(db, row=row, user_id=uid, purpose="sensitive", target_hash=target,
                                        revision=revision, token=token, at=datetime.now(timezone.utc))
        db.info["legacy_authority"] = {
            "operation": "POST /breaches/scan", "family": str(fid), "version": epoch,
            "user": str(uid), "installation": str(row.installation_id), "method": "password",
            "expires": expires, "deadline": deadline.isoformat(), "revision": revision,
            "receipt": receipt.receipt_hash, "purpose": "sensitive", "target": target,
        }
        job = await JobService(db).create_job(job_type=JobType.report_generate, created_by=uid)
        db.info.pop("legacy_authority")
        await db.commit()
        job = await db.get(Job, job.id, populate_existing=True)
        assert job.session_authority and job.session_authority["user"] == str(uid)
        assert "session_authority" not in _to_response(job).model_dump()
        await verify_work(db, job.session_authority, uid)
        await verify_work(db, None, None)
        for changed in ({"user": str(uuid4())}, {"revision": revision+1},
                        {"deadline": now.isoformat()}, {"receipt": None}):
            with pytest.raises(ForbiddenException):
                await verify_work(db, {**job.session_authority, **changed}, uid)
        family = await db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == fid))
        family.revoked = True
        await db.commit()
        with pytest.raises(ForbiddenException):
            await verify_work(db, job.session_authority, uid)


@pytest.mark.parametrize("fixture", ["test_admin", "test_analyst", "test_viewer"])
async def test_shared_archive_needs_exact_fresh_download_confirmation(
    db_session, test_admin, test_analyst, test_viewer, fixture, tmp_path, monkeypatch,
):
    from app.core.config import settings
    from app.models import Report

    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    user = {"test_admin": test_admin, "test_analyst": test_analyst, "test_viewer": test_viewer}[fixture]
    rid = uuid4()
    content = b"%PDF-1.4\nSynthetic archive marker\n%%EOF"
    filename = f"{rid}.pdf"
    (tmp_path / filename).write_bytes(content)
    db_session.add(Report(id=rid, created_by=test_admin.id, report_name="Synthetic",
                          status="completed", file_path=filename))
    await db_session.commit()
    async with closed(db_session) as client:
        secret, _ = await regulated(db_session, user, client)
        url = f"reports/{rid}/download"
        headers = await confirm(client, await client.get(url), secret)
        assert (await client.get(f"reports/{uuid4()}/download", headers=headers)).status_code == 403
        delivered = await client.get(url, headers=headers)
        assert delivered.status_code == 200 and delivered.content == content
        assert (await client.get(url, headers=headers)).status_code == 403


@pytest.mark.parametrize("flag", [False, True])
@pytest.mark.parametrize("roles", ["", "admin", "analyst, viewer", "viewer,admin,analyst"])
def test_free_role_union_is_preserved(flag, roles, monkeypatch):
    from app.core.config import settings
    from app.core.mfa_policy import mfa_required_by_policy

    monkeypatch.setattr(settings, "REQUIRE_MFA_FOR_ADMINS", flag)
    monkeypatch.setattr(settings, "REQUIRE_MFA_ROLES", roles)
    for role in ("viewer", "analyst", "admin"):
        expected = role in roles.replace(" ", "").split(",") or (role == "admin" and flag)
        assert mfa_required_by_policy(role, None) is expected
        assert not mfa_required_by_policy(role, datetime.now(timezone.utc))
