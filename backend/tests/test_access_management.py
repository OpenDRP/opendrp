"""Internal EAM operation and HTTP-contract tests. No production route is installed."""
import asyncio
from datetime import timedelta
from uuid import uuid4

import pytest
from fastapi import Depends, FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from app.api.deps import require_admin
from app.core import database
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException
from app.licensing.service import LicenseService
from app.models.access import AccessAssignment, AccessPolicy, AccessRole, AccessUserGroupMember
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.installation_license import InstallationLicense
from app.models.user import User
from app.schemas.access import ApplyRequest, PreviewRequest
from app.services.access_management import AccessManagement
from tests.test_licensing import NOW, _claims, _document


class Harness:
    def __init__(self, db, admin_id, signer):
        self.db = db
        self.admin_id = admin_id
        self.now = NOW
        self.signer = signer
        self.license = LicenseService(db, {"test-only": signer.public_key()}, lambda: self.now)
        self.service = AccessManagement(db, self.license)

    async def activate(self, edition="enterprise"):
        row = await self.db.get(InstallationLicense, 1)
        doc = _document(self.signer, _claims(row.deployment_id, edition=edition,
                                             limits={"max_tenants": 2} if edition == "mssp" else {}))
        preview = await self.license.preview(doc)
        await self.license.activate(doc, row.version, preview["fingerprint"], user_id=self.admin_id, ip_address="127.0.0.1")

    async def preview(self, command, revision=None):
        admin = await self.db.get(User, self.admin_id)
        policy = await self.db.get(AccessPolicy, 1)
        request = PreviewRequest(revision=policy.revision if revision is None else revision, change=command)
        return await self.service.preview(admin, request)

    async def apply(self, plan, **overrides):
        request = ApplyRequest(**({"revision": plan["revision"], "change": plan["command"],
                                   "preview_digest": plan["preview_digest"]} | overrides))
        return await self.service.apply(await self.db.get(User, self.admin_id), request)

    async def change(self, command):
        plan = await self.preview(command)
        await self.apply(plan)
        return plan


@pytest.fixture
async def harness(db_session, test_admin):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    test_admin.local_recovery_ready = True
    await db_session.commit()
    return Harness(db_session, test_admin.id, Ed25519PrivateKey.generate())


def role(id=None, actions=("assets.read", "findings.read"), name="Reader", **kwargs):
    return {"kind": "role", "id": id or uuid4(), "name": name, "actions": actions, "create": True} | kwargs


def group(kind, members, name, **kwargs):
    return {"kind": kind, "id": uuid4(), "name": name, "members": members, "create": True} | kwargs


def assignment(role_id, scope_id, **kwargs):
    return {"kind": "assignment", "id": uuid4(), "role_id": role_id,
            "asset_group_id": scope_id, "create": True} | kwargs


async def asset(db, name):
    row = Asset(asset_type="domain", asset_value=name, normalized_value=name)
    db.add(row)
    await db.commit()
    return row.id


async def test_preview_atomic_grants_overlap_and_expired_revocation(harness, db_session, test_viewer, test_analyst):
    user, other = test_viewer.id, test_analyst.id
    await harness.activate()
    for subject in (user, other):
        plan = await harness.change({"kind": "convert", "id": subject})
        assert plan["affected"][str(subject)]["after"]["mode"] == "managed"
        assert "view_platform" in plan["affected"][str(subject)]["global_lost"]
        assert plan["affected"][str(subject)]["after"]["global_capabilities"] == ["self_service"]
    north, south, shared = [await asset(db_session, f"{name}.example.invalid") for name in ("north", "south", "shared")]
    reader = role()
    analyst = role(name="Analyst", actions=("assets.read", "findings.read", "findings.triage"))
    n = group("asset_group", [north, shared], "North")
    s = group("asset_group", [south, shared], "South")
    people = group("user_group", [user, other], "SOC")
    for command in (reader, analyst, n, s, people):
        await harness.change(command)
    one = assignment(reader["id"], n["id"], user_id=user)
    two = assignment(analyst["id"], s["id"], user_group_id=people["id"])
    await harness.change(one)
    plan = await harness.preview(two)
    user_plan = plan["affected"][str(user)]
    assert user_plan["added"]["findings.read"] == [str(south)]
    assert set(user_plan["added"]["findings.triage"]) == {str(south), str(shared)}
    assert await db_session.get(AccessAssignment, two["id"]) is None
    assert (await db_session.get(AccessPolicy, 1)).revision == plan["revision"]
    await harness.apply(plan)
    with pytest.raises(ConflictException):
        await harness.apply(plan)
    with pytest.raises(ConflictException):
        await harness.preview(two | {"id": uuid4()})
    effective = await harness.service.effective(await db_session.get(User, harness.admin_id), user)
    assert set(effective["effective_actions"]["findings.read"]) == {str(north), str(south), str(shared)}
    assert len(effective["configured"]["sources"]) == 2
    removal = await harness.preview({"kind": "remove", "target": "role", "id": analyst["id"]})
    assert removal["dependencies"] == [str(two["id"])]
    with pytest.raises(ConflictException):
        await harness.apply(removal)
    harness.now = NOW + timedelta(days=95)
    expired = await harness.service.effective(await db_session.get(User, harness.admin_id), user)
    assert not expired["entitlement_available"] and expired["effective_actions"] == {}
    with pytest.raises(ForbiddenException):
        await harness.change(role(name="New"))
    removal = await harness.change({"kind": "remove", "target": "assignment", "id": two["id"]})
    assert removal["affected"][str(user)]["lost"]["findings.read"] == [str(south)]
    assert set(removal["affected"][str(user)]["after"]["actions"]["findings.read"]) == {str(north), str(shared)}
    assert removal["affected"][str(other)]["after"]["actions"] == {}
    await harness.change({"kind": "remove", "target": "role", "id": analyst["id"]})
    assert await db_session.get(AccessRole, analyst["id"]) is None
    events = await db_session.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == "access.policy.change"))
    assert events == 11


async def test_current_actor_preview_binding_and_audit_rollback(harness, db_session, test_viewer, monkeypatch):
    await harness.activate("mssp")
    now = harness.now
    command = role()
    plan = await harness.preview(command)
    with pytest.raises(ConflictException):
        await harness.apply(plan, change=command | {"name": "Different"})
    with pytest.raises(ConflictException):
        await harness.apply(plan, preview_digest="0" * 64)
    harness.now = NOW + timedelta(days=95)
    with pytest.raises(ForbiddenException):
        await harness.apply(plan)
    harness.now = now
    async def fail(*args, **kwargs):
        raise AuditPersistenceError("synthetic")
    with monkeypatch.context() as patch:
        patch.setattr(AuditLogger, "emit", fail)
        with pytest.raises(AuditPersistenceError):
            await harness.apply(plan)
    assert await db_session.get(AccessRole, command["id"]) is None
    assert (await db_session.get(AccessPolicy, 1)).revision == plan["revision"]
    admin = await db_session.get(User, harness.admin_id)
    admin.must_change_password = True
    await db_session.commit()
    with pytest.raises(ForbiddenException):
        await harness.apply(plan)
    admin = await db_session.get(User, harness.admin_id)
    admin.must_change_password = False
    await db_session.commit()
    await harness.apply(plan)
    log = (await db_session.scalars(select(AuditLog).where(AuditLog.action == "access.policy.change"))).one()
    assert log.details["target_id"] == str(command["id"])
    assert log.details["preview_digest"] == plan["preview_digest"]
    with pytest.raises(ConflictException):
        await harness.preview(role(name="  READER  "))
    with monkeypatch.context() as patch:
        patch.setattr(settings, "DEMO_MODE", True)
        with pytest.raises(ForbiddenException):
            await harness.preview(role(name="Blocked"))


async def test_subject_conversion_and_structural_expansion(harness, db_session, test_viewer, test_analyst):
    user, other = test_viewer.id, test_analyst.id
    await harness.activate()
    with pytest.raises(ForbiddenException):
        await harness.preview({"kind": "convert", "id": harness.admin_id})
    admin = await db_session.get(User, harness.admin_id)
    admin.local_recovery_ready = False
    await db_session.commit()
    with pytest.raises(ConflictException):
        await harness.preview({"kind": "convert", "id": user})
    admin = await db_session.get(User, harness.admin_id)
    admin.local_recovery_ready = True
    await db_session.commit()
    with pytest.raises(HTTPException) as error:
        await harness.preview(group("user_group", [user], "Unconverted"))
    assert error.value.status_code == 422
    await harness.change({"kind": "convert", "id": user})
    await harness.change({"kind": "convert", "id": other})
    target = await db_session.get(User, other)
    target.is_active = False
    await db_session.commit()
    with pytest.raises(HTTPException) as error:
        await harness.preview(group("user_group", [other], "Inactive"))
    assert error.value.status_code == 422
    with pytest.raises(ForbiddenException):
        await harness.preview(group("user_group", [harness.admin_id], "Self"))
    reader, analyst = role(), role(name="Another", actions=("assets.read",))
    first, second = group("asset_group", [], "Empty"), group("asset_group", [], "Empty2")
    people = group("user_group", [user], "People")
    for command in (reader, analyst, first, second, people):
        await harness.change(command)
    page = await harness.service.list_objects(await db_session.get(User, harness.admin_id), "role", limit=1)
    assert len(page["items"]) == 1 and page["has_more"] and page["items"][0]["name"]
    second_page = await harness.service.list_objects(await db_session.get(User, harness.admin_id), "role", offset=1, limit=1)
    assert not second_page["has_more"] and second_page["items"][0]["id"] != page["items"][0]["id"]
    actions = await harness.service.actions(await db_session.get(User, harness.admin_id))
    assert next(item["requires"] for item in actions if item["action"] == "findings.triage") == ["assets.read", "findings.read"]
    grant = assignment(reader["id"], first["id"], user_group_id=people["id"])
    await harness.change(grant)
    replace = grant | {"create": False, "role_id": analyst["id"], "asset_group_id": second["id"]}
    plan = await harness.preview(replace)
    assert plan["requires_entitlement"]
    await harness.apply(plan)
    grant = replace
    plan = await harness.preview(grant | {"create": False, "role_id": reader["id"], "asset_group_id": first["id"]})
    harness.now = NOW + timedelta(days=95)
    with pytest.raises(ForbiddenException):
        await harness.apply(plan)
    await harness.change(grant | {"create": False, "is_active": False})
    await harness.change(people | {"create": False, "members": []})
    assert not (await db_session.get(AccessAssignment, grant["id"])).is_active
    assert await db_session.scalar(select(func.count()).select_from(AccessUserGroupMember)) == 0


async def test_isolated_http_contract_and_production_absence(
    harness, client, db_session, auth_headers_admin, auth_headers_viewer,
):
    scratch = FastAPI()

    @scratch.post("/access/preview")
    async def preview(request: PreviewRequest, actor: User = Depends(require_admin)):
        return await harness.service.preview(actor, request)

    @scratch.post("/access/apply")
    async def apply(request: ApplyRequest, actor: User = Depends(require_admin)):
        return await harness.service.apply(actor, request)

    from app.api.deps import get_db
    async def db_override():
        yield db_session
    scratch.dependency_overrides[get_db] = db_override
    async with AsyncClient(transport=ASGITransport(app=scratch), base_url="http://testserver") as isolated:
        payload = PreviewRequest(revision=1, change=role()).model_dump(mode="json")
        assert (await isolated.post("/access/preview", json=payload)).status_code == 401
        assert (await isolated.post("/access/preview", json=payload, headers=auth_headers_viewer)).status_code == 403
        assert (await isolated.post("/access/preview", json=payload | {"revision": 999}, headers=auth_headers_admin)).status_code == 409
        malformed = payload | {"change": payload["change"] | {"actions": ["settings.write"]}}
        assert (await isolated.post("/access/preview", json=malformed, headers=auth_headers_admin)).status_code == 422
        malformed = payload | {"change": payload["change"] | {"actions": ["findings.triage"]}}
        assert (await isolated.post("/access/preview", json=malformed, headers=auth_headers_admin)).status_code == 422
        absent = payload | {"change": payload["change"] | {"create": False}}
        assert (await isolated.post("/access/preview", json=absent, headers=auth_headers_admin)).status_code == 404
        response = await isolated.post("/access/preview", json=payload, headers=auth_headers_admin)
        assert response.status_code == 200, response.text
        assert not response.json()["entitlement_available"]
        assert (await isolated.post("/access/apply", json=payload | {"preview_digest": response.json()["preview_digest"]},
                                    headers=auth_headers_admin)).status_code == 403
    from app.main import app
    assert not any("/access/" in path for path in app.openapi()["paths"])
    assert (await client.post("/api/v1/access/preview", json=payload, headers=auth_headers_admin)).status_code == 404


async def test_concurrent_preview_apply_only_one_wins(harness, db_session):
    if db_session.get_bind().dialect.name != "postgresql":
        pytest.skip("Requires PostgreSQL transaction locks")
    await harness.activate()
    a, b = await harness.preview(role(name="A")), await harness.preview(role(name="B"))
    async def apply(plan):
        async with database.AsyncSessionLocal() as db:
            contender = Harness(db, harness.admin_id, harness.signer)
            try:
                await contender.apply(plan)
                return True
            except ConflictException:
                return False
    assert sorted(await asyncio.gather(apply(a), apply(b))) == [False, True]
    await db_session.rollback()
    assert await db_session.scalar(select(func.count()).select_from(AccessRole)) == 1
    assert (await db_session.get(AccessPolicy, 1)).revision == a["revision"] + 1



async def test_grace_role_scope_updates_and_live_impact(harness, db_session, test_viewer):
    from app.models.job import Job
    from app.models.report import Report
    from app.models.token import RefreshTokenFamily

    user = test_viewer.id
    await harness.activate()
    harness.now = NOW + timedelta(days=42)
    await harness.change({"kind": "convert", "id": user})
    n, s = [await asset(db_session, f"impact-{name}.example.invalid") for name in ("n", "s")]
    reader = role(actions=("assets.read",))
    area = group("asset_group", [n], "Area")
    await harness.change(reader)
    await harness.change(area)
    grant = assignment(reader["id"], area["id"], user_id=user)
    await harness.change(grant)
    db_session.add_all([
        RefreshTokenFamily(user_id=user, family_id=uuid4()),
        Job(job_type="report.generate", status="pending", created_by=user),
        Report(report_name="synthetic", file_path="synthetic.pdf", status="completed", created_by=user),
    ])
    await db_session.commit()
    expanded = reader | {"create": False, "actions": ["assets.read", "findings.read", "sensitive.read"]}
    plan = await harness.change(expanded)
    assert plan["requires_entitlement"]
    impact = plan["impact"][str(user)]
    assert impact == {"session_families": 1, "pending_or_running_jobs": 1, "created_reports": 1, "report_recipients": 0}
    plan = await harness.change(area | {"create": False, "members": [n, s]})
    assert plan["affected"][str(user)]["added"]["sensitive.read"] == [str(s)]
    harness.now = NOW + timedelta(days=100)
    reduced = await harness.change(expanded | {"actions": ["assets.read"]})
    assert not reduced["requires_entitlement"]
    assert set(reduced["affected"][str(user)]["lost"]["sensitive.read"]) == {str(s), str(n)}
    await harness.change(area | {"create": False, "members": [n]})
    await harness.change(reader | {"create": False, "is_active": False})
    with pytest.raises(ForbiddenException):
        await harness.change(reader | {"create": False, "is_active": True})
    # A structurally disabled grant can still be removed without a license.
    await harness.change({"kind": "remove", "target": "assignment", "id": grant["id"]})
    await harness.change({"kind": "remove", "target": "asset_group", "id": area["id"]})


async def test_existing_users_form_cannot_restore_global_or_dormant_grants(
    harness, client, db_session, test_viewer, auth_headers_admin,
):
    user = test_viewer.id
    await harness.activate()
    await harness.change({"kind": "convert", "id": user})
    response = await client.put(f"/api/v1/users/{user}", json={"role": "admin"}, headers=auth_headers_admin)
    assert response.status_code == 409
    target = await db_session.get(User, user, populate_existing=True)
    assert target.role.value == "viewer" and target.access_mode == "managed"
    await db_session.rollback()
    # Simulate the existing account-deactivation operation without introducing
    # actual enrollment, mail delivery or a managed runtime data route.
    target = await db_session.get(User, user)
    target.is_active = False
    await db_session.commit()
    response = await client.put(f"/api/v1/users/{user}", json={"is_active": True}, headers=auth_headers_admin)
    assert response.status_code == 409
    response = await client.post("/api/v1/users/bulk", json={"user_ids": [str(user)], "operation": "activate"},
                                 headers=auth_headers_admin)
    assert response.status_code == 409
    assert not (await db_session.get(User, user, populate_existing=True)).is_active


async def test_scope_recreation_does_not_inherit_historical_identity(harness, db_session):
    from app.models.access import AccessReportProof
    from app.models.report import Report

    await harness.activate()
    original = group("asset_group", [], "Original")
    await harness.change(original)
    report = Report(report_name="synthetic", file_path="synthetic.pdf", status="completed")
    db_session.add(report)
    await db_session.flush()
    db_session.add(AccessReportProof(
        report_id=report.id, installation_id=uuid4(), actor_id=harness.admin_id,
        asset_group_id=original["id"], policy_revision=1, format_version=1,
        action="reports.generate", artifact_sha256="a" * 64, source_manifest={"synthetic": True}, sensitive=False,
    ))
    await db_session.commit()
    await harness.change({"kind": "remove", "target": "asset_group", "id": original["id"]})
    with pytest.raises(ConflictException) as error:
        await harness.preview(original)
    assert error.value.detail == "access_historical_scope_id"
    replacement = original | {"id": uuid4()}
    result = await harness.change(replacement)
    assert result["affected"] == {} and result["requires_entitlement"]
