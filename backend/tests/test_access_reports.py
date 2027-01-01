"""Restricted archive contracts exercised through real policy and DB transactions."""
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from io import BytesIO
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from PIL import Image
from sqlalchemy import delete, select

from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.security import decode_token
from app.models.access import AccessReportAsset, AccessReportFile, AccessReportProof, AccessReportRecipient
from app.models.breach import Breach
from app.models.installation_license import InstallationLicense
from app.models.job import Job
from app.models.report import Report
from app.models.token import RefreshTokenFamily
from app.models.user import User, UserRole
from app.services import access_report_data as data
from app.services.access_reports import Archive, Request
from app.services.access_sessions import SessionBinding
from app.services.report_logo import normalize_logo
from tests.test_access_data import N, S, SHARED, world  # noqa: F401
from tests.test_access_lifecycle import bearer
from tests.test_access_management import assignment, role
from tests.test_licensing import NOW, _claims, _document
from tests.test_report_branding import profile  # noqa: F401

PERMISSIONS = ["assets.read", "findings.read", "reports.read", "reports.generate", "exports.create"]


async def signin(client, db, email):
    login = await client.post("/api/v1/auth/login", json={"email": email, "password": "TestPass123!"})
    assert login.status_code == 200
    token = login.json()["access_token"]
    claims = decode_token(token)
    uid = UUID(claims["sub"])
    user = await db.get(User, uid)
    return SessionBinding(uid, UUID(claims["family_id"]), user.access_version, claims["method"], claims["exp"]), token


def logo():
    stream = BytesIO()
    image = Image.new("RGB", (99, 63), "#146454")
    image.paste("#fee49a", (32, 10, 67, 53))
    image.save(stream, "PNG")
    return normalize_logo(stream.getvalue())


@pytest.fixture
async def archive(world, client, profile):  # noqa: F811
    h, who = world.h, world.svc.binding
    writer = role(name="Writer", actions=PERMISSIONS)
    grant = assignment(writer["id"], world.north["id"], user_id=who.user_id)
    for command in (writer, grant):
        await h.change(command)
    admin, token = await signin(client, h.db, "test_admin@example.com")
    row = await h.db.get(Breach, world.samples["breaches"][N])
    row.source_id = "hibp"
    await h.db.commit()
    return SimpleNamespace(
        h=h, db=h.db, world=world, svc=Archive(h.db, h.license), actor=who, admin=admin,
        writer=writer, grant=grant, admin_token=token,
        request=Request(group=world.north["id"], recipients={who.user_id}),
    )


async def complete(a, request=None):
    rid = await a.svc.submit(a.actor, request or a.request)
    await a.svc.execute(rid)
    assert (await a.svc.detail(a.actor, rid)).status == "ready"
    return rid


async def hidden(a, who, rid):
    assert rid not in {entry.id for entry in await a.svc.entries(who)}
    for fn in (a.svc.detail, a.svc.download):
        with pytest.raises(HTTPException) as denied:
            await fn(who, rid)
        assert denied.value.status_code == 404


@pytest.mark.parametrize("template", ["standard", "executive_v1"])
async def test_one_document_across_policy_expansion_retry_and_legacy_archive(archive, client, template):
    a = archive
    rid = await a.svc.submit(a.actor, a.request.model_copy(update={"template": template}))
    assert (await a.svc.detail(a.actor, rid)).status == "queued"
    with pytest.raises(HTTPException):
        await a.svc.download(a.actor, rid)
    await a.h.change(a.world.north | {"create": False, "members": [a.world.ids[k] for k in (N, S, SHARED)]})
    await a.svc.execute(rid)
    document = await a.svc.download(a.actor, rid)
    assert document.startswith(b"%PDF-")
    await a.svc.execute(rid)
    assert await a.svc.download(a.admin, rid) == document
    assert (await a.svc.entries(a.actor))[0].filename == f"restricted-{rid}.pdf"
    proof = await a.db.get(AccessReportProof, rid)
    assert proof.artifact_sha256 == sha256(document).hexdigest()
    assert set(proof.source_manifest["sources"]["assets"]) == {str(a.world.ids[k]) for k in (N, SHARED)}
    assert not await a.db.scalar(select(Job))
    old = Report(status="completed", report_name="Shared", file_path="historical.pdf")
    a.db.add(old)
    await a.db.commit()
    previous = old.id
    await hidden(a, a.actor, previous)
    headers = bearer(a.admin_token)
    reports = (await client.get("/api/v1/reports", headers=headers)).json()
    assert reports["total"] == 1 and reports["items"][0]["id"] == str(previous)
    path = f"/api/v1/reports/{rid}"
    assert (await client.get(path + "/download", headers=headers)).status_code == 404
    assert (await client.delete(path, headers=headers)).status_code == 404
    assert await a.svc.download(a.actor, rid) == document
    await a.svc.remove(a.admin, rid)
    await a.svc.execute(rid)
    assert await a.db.get(AccessReportFile, rid, populate_existing=True) is None
    assert (await a.db.get(Report, previous)).file_path == "historical.pdf"


@pytest.mark.parametrize("when", ["queued", "rendered", "received"])
async def test_revocation_at_each_boundary(archive, when, monkeypatch):
    a = archive
    rid = await a.svc.submit(a.actor, a.request)
    original = a.svc._work

    async def withdraw():
        await a.h.change({"kind": "remove", "target": "assignment", "id": a.grant["id"]})

    if when == "queued":
        await withdraw()
        monkeypatch.setattr(data, "render", lambda *args: pytest.fail("render after revocation"))
    if when == "rendered":
        async def during(key, expected, output=None):
            if output is not None:
                assert output.startswith(b"%PDF-")
                await withdraw()
            return await original(key, expected, output)
        monkeypatch.setattr(a.svc, "_work", during)
    await a.svc.execute(rid)
    if when == "received":
        already = await a.svc.download(a.actor, rid)
        await withdraw()
        assert await a.svc.download(a.admin, rid) == already
    else:
        row = await a.db.get(AccessReportFile, rid)
        assert row.phase == "cancelled" and row.payload is None
    await hidden(a, a.actor, rid)


@pytest.mark.parametrize("change", ["disable", "logout", "expiry", "group", "delete", "cancel"])
async def test_neutral_end_and_no_delivery(archive, change):
    a = archive
    rid = await a.svc.submit(a.actor, a.request)
    if change == "disable":
        (await a.db.get(User, a.actor.user_id)).is_active = False
    elif change == "logout":
        family = await a.db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == a.actor.family_id))
        family.revoked = True
    elif change == "expiry":
        a.h.now = NOW + timedelta(days=61)
    elif change == "group":
        await a.h.change(a.world.north | {"create": False, "members": [a.world.ids[N]]})
    elif change == "delete":
        await a.db.execute(delete(AccessReportAsset).where(AccessReportAsset.report_id == rid))
    else:
        await a.svc.remove(a.admin, rid)
    await a.db.commit()
    await a.svc.execute(rid)
    await a.svc.execute(rid)
    row = await a.db.get(AccessReportFile, rid)
    assert row is None if change == "cancel" else row.phase == "cancelled" and row.payload is None
    with pytest.raises(HTTPException):
        await a.svc.download(a.admin, rid)


@pytest.mark.parametrize("defect", ["payload", "source", "installation", "audience", "version", "mixed"])
async def test_storage_integrity_applies_even_to_admin(archive, defect):
    a = archive
    rid = await complete(a)
    p = await a.db.get(AccessReportProof, rid)
    if defect == "payload":
        (await a.db.get(AccessReportFile, rid)).payload = b"%PDF-foreign"
    elif defect == "source":
        p.source_manifest = p.source_manifest | {"sources": {}}
    elif defect == "installation":
        (await a.db.get(InstallationLicense, 1)).deployment_id = str(uuid4())
    elif defect == "audience":
        await a.db.execute(delete(AccessReportRecipient).where(AccessReportRecipient.report_id == rid))
    elif defect == "version":
        p.format_version = 12
    else:
        a.db.add(AccessReportAsset(report_id=rid, asset_id=a.world.ids[S]))
    await a.db.commit()
    if defect == "installation":
        # The signed document is also bound to the previous deployment.
        for op, args in ((a.svc.entries, ()), (a.svc.detail, (rid,)), (a.svc.download, (rid,))):
            with pytest.raises(HTTPException) as denied:
                await op(a.actor, *args)
            assert denied.value.status_code == 404
    else:
        await hidden(a, a.actor, rid)
    await hidden(a, a.admin, rid)


async def test_actor_is_not_implicitly_a_recipient(archive, test_analyst, client):
    a = archive
    uid = test_analyst.id
    viewer, _ = await signin(client, a.db, test_analyst.email)
    rid = await complete(a)
    with pytest.raises(HTTPException):
        await a.svc.download(viewer, rid)
    await a.h.change({"kind": "convert", "id": uid})
    reader = role(name="Recipient", actions=PERMISSIONS[:3])
    await a.h.change(reader)
    await a.h.change(assignment(reader["id"], a.world.north["id"], user_id=uid))
    recipient, _ = await signin(client, a.db, "test_analyst@example.com")
    await hidden(a, recipient, rid)
    request = Request(group=a.request.group, recipients={uid})
    other = await a.svc.submit(a.actor, request)
    await a.svc.execute(other)
    assert await a.svc.download(recipient, other) == await a.svc.download(a.admin, other)
    await hidden(a, a.actor, other)
    with pytest.raises(HTTPException):
        await a.svc.submit(recipient, request)
    with pytest.raises(HTTPException):
        await a.svc.remove(recipient, other)
    with pytest.raises(HTTPException):
        await a.svc.download(replace(a.admin, family_id=uuid4()), other)
    admin = await a.db.get(User, a.admin.user_id)
    admin.role = UserRole.viewer
    await a.db.commit()
    with pytest.raises(HTTPException):
        await a.svc.download(a.admin, other)


async def test_grace_expiry_and_renewal_preserve_assignments(archive):
    a = archive
    a.h.now = NOW + timedelta(days=31)
    rid = await complete(a, a.request.model_copy(update={"template": "executive_v1"}))
    original = await a.svc.download(a.actor, rid)
    a.h.now = NOW + timedelta(days=61)
    assert await a.svc.download(a.admin, rid) == original
    with pytest.raises(HTTPException):
        await a.svc.download(a.actor, rid)
    for subject in (a.actor, a.admin):
        with pytest.raises(HTTPException):
            await a.svc.submit(subject, a.request.model_copy(update={"template": "executive_v1"}))
    installation = await a.db.get(InstallationLicense, 1)
    doc = _document(a.h.signer, _claims(installation.deployment_id, sequence=2, expires_at="2027-05-01T00:00:00Z"))
    preview = await a.h.license.preview(doc)
    await a.h.license.activate(doc, installation.version, preview["fingerprint"], user_id=a.admin.user_id,
                               ip_address="127.0.0.1")
    assert await a.svc.download(a.actor, rid) == original


async def test_disclosure_is_per_asset_and_live(archive):
    a = archive
    request = a.request.model_copy(update={"sensitive": True})
    with pytest.raises(HTTPException):
        await a.svc.submit(a.actor, request)
    enhanced = a.writer | {"create": False, "actions": PERMISSIONS + ["sensitive.read"]}
    await a.h.change(enhanced)
    rid = await complete(a, request)
    await a.h.change(a.writer | {"create": False})
    await hidden(a, a.actor, rid)
    assert await a.svc.download(a.admin, rid)


async def test_pinned_brand_survives_profile_change(archive):
    a = archive
    admin = await a.db.get(User, a.admin.user_id)
    await a.svc.brand.replace(actor=admin, expected_version=1, display_name="North", accent_color="#146454",
                              normalized_logo_png=logo(), ip_address=None)
    rid = await a.svc.submit(a.actor, a.request.model_copy(update={"template": "executive_v1"}))
    await a.svc.brand.replace(actor=admin, expected_version=2, display_name="Updated", accent_color="#123456",
                              normalized_logo_png=None, ip_address=None)
    await a.svc.execute(rid)
    assert (await a.svc.detail(a.actor, rid)).status == "ready"
    assert (await a.db.get(Report, rid)).branding_version == 2


async def test_publication_and_delivery_require_persistent_audit(archive, monkeypatch):
    a = archive
    rid = await a.svc.submit(a.actor, a.request)
    emit = AuditLogger.emit

    async def broken(*args, **kwargs):
        if kwargs["action"] == "access.report":
            raise AuditPersistenceError("synthetic")
        return await emit(*args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(AuditLogger, "emit", broken)
        with pytest.raises(AuditPersistenceError):
            await a.svc.execute(rid)
    row = await a.db.get(AccessReportFile, rid)
    assert row.phase == "queued" and row.payload is None
    await a.db.commit()
    await a.svc.execute(rid)
    with monkeypatch.context() as m:
        m.setattr(AuditLogger, "emit", broken)
        with pytest.raises(AuditPersistenceError):
            await a.svc.download(a.admin, rid)
    assert (await a.svc.detail(a.actor, rid)).status == "ready"


async def test_source_changes_do_not_retarget_a_completed_document(archive):
    a = archive
    rid = await complete(a)
    row = await a.db.get(Breach, a.world.samples["breaches"][N])
    row.matched_domain = S
    await a.db.commit()
    await hidden(a, a.actor, rid)
    assert await a.svc.download(a.admin, rid)


async def test_no_promotion_from_unattributed_manual_job(db_session, monkeypatch):
    from app.services.report_service import ReportService
    from app.tasks.report_tasks import _generate_report

    report = Report(report_name="Unattributed", status="pending", file_path="")
    db_session.add(report)
    await db_session.commit()
    monkeypatch.setattr(ReportService, "generate_and_save", lambda *a, **k: pytest.fail("missing actor"))
    with pytest.raises(ValueError, match="report_actor_forbidden"):
        await _generate_report(None, report.id, None)
    await db_session.refresh(report)
    assert report.status == "failed" and not report.file_path


async def test_no_common_worker_or_automatic_cleanup_for_private_bytes(archive):
    from datetime import datetime, timezone

    from app.tasks.report_tasks import _generate_report
    from app.tasks.retention_tasks import purge_expired_reports

    a = archive
    rid = await a.svc.submit(a.actor, a.request)
    assert (await _generate_report(None, rid, None))["error"] == "not_found"
    await a.svc.execute(rid)
    document = await a.svc.download(a.actor, rid)
    await purge_expired_reports(a.db, cutoff=datetime.now(timezone.utc) + timedelta(days=2),
                                batch_size=10, max_batches=2)
    assert await a.svc.download(a.actor, rid) == document


async def test_queue_admission_and_empty_or_invalid_audience(archive, monkeypatch):
    from pydantic import ValidationError

    from app.core.config import settings

    a = archive
    with pytest.raises(ValidationError):
        Request(group=a.request.group, recipients=set())
    with pytest.raises(HTTPException):
        await a.svc.submit(a.actor, Request(group=a.request.group, recipients={uuid4()}))
    monkeypatch.setattr(settings, "REPORT_QUEUE_MAX_PENDING", 1)
    await a.svc.submit(a.actor, a.request)
    with pytest.raises(HTTPException) as refused:
        await a.svc.submit(a.actor, a.request)
    assert refused.value.status_code == 429


async def test_breach_csv_credits_only_in_scope(archive):
    from app.services.access_data import Query

    a = archive
    csv = await a.world.svc.export(Query(dataset="breaches"), output="csv")
    assert "Have I Been Pwned https://haveibeenpwned.com/" in csv
    await a.h.change(a.world.north | {"create": False, "members": [a.world.ids[SHARED]]})
    csv = await a.world.svc.export(Query(dataset="breaches"), output="csv")
    assert "Have I Been Pwned" not in csv and "attribution" not in csv


async def test_capabilities_only_show_assigned_groups_and_jobs_are_private(archive):
    a = archive
    caps = await a.svc.capabilities(a.actor)
    assert len(caps) == 1 and caps[0].group == a.request.group
    assert caps[0].generate and caps[0].executive and not caps[0].sensitive
    rid = await a.svc.submit(a.actor, a.request)
    job, = await a.svc.jobs(a.actor, rid)
    assert job.status == "queued" and set(vars(job)) == {"status", "created", "id"}
    await a.svc.execute(rid)
    assert (await a.svc.jobs(a.actor))[0].status == "ready"
    assert await a.svc.jobs(a.admin) == []
    with pytest.raises(HTTPException):
        await a.svc.jobs(a.admin, rid)
    with pytest.raises(HTTPException):
        await a.svc.download(replace(a.admin, method="service"), rid)
    assert await a.svc.download(a.admin, rid)
    await a.h.change(a.grant | {"create": False, "is_active": False})
    assert await a.svc.jobs(a.actor) == []
    with pytest.raises(HTTPException):
        await a.svc.jobs(a.actor, rid)
    with pytest.raises(HTTPException):
        await a.svc.capabilities(a.actor)


async def test_expansion_cannot_name_another_group_or_grant_generation(archive):
    from tests.test_access_management import group
    a = archive
    alias = group("asset_group", [a.world.ids[SHARED]], "Unassigned")
    await a.h.change(alias)
    with pytest.raises(HTTPException):
        await a.svc.submit(a.actor, Request(group=alias["id"], recipients={a.actor.user_id}))
    await a.h.change(a.writer | {"create": False, "actions": PERMISSIONS[:3]})
    cap, = await a.svc.capabilities(a.actor)
    assert not cap.generate and not cap.executive and not cap.sensitive
    with pytest.raises(HTTPException):
        await a.svc.submit(a.actor, a.request)


async def test_delegated_read_cannot_replace_report_rights(archive, monkeypatch):
    from app.services import delegation_sources as src
    from tests.test_delegation import change, hour, issue

    a = archive
    db, actor = a.db, a.actor
    w = SimpleNamespace(db=db, h=a.h, ids={"U": actor.user_id}, b={"admin": a.admin})
    clock = hour(7)
    monkeypatch.setattr(src, "now", lambda: clock)
    delegate_id = uuid4()
    binding = SessionBinding(delegate_id, uuid4(), 1, "password", 4102444800)
    w.b["D"] = binding
    db.add(User(id=delegate_id, role="viewer", email="lead@shift.example",
                access_mode="managed", password_hash="synthetic"))
    await db.flush()
    db.add(RefreshTokenFamily(user_id=delegate_id, family_id=binding.family_id))
    await db.commit()
    basic = role(name="Shift", actions=["assets.read", "findings.read"])
    await a.h.change(basic)
    await a.h.change(assignment(basic["id"], a.world.north["id"], user_id=delegate_id))
    limit = await change(w, "admin", dict(
        kind="approve", delegate_id=delegate_id, people_id=a.world.team["id"], role_id=basic["id"],
        scope_id=a.world.north["id"], starts_at=hour(8), ends_at=hour(17), max_seconds=14400, basis="Cover",
    ))
    clock = hour(8)
    await change(w, "D", issue(w, limit["target_id"]))
    clock = hour(9)
    rid = await complete(a)
    original = await a.svc.download(actor, rid)
    await hidden(a, binding, rid)
    pending = await a.svc.submit(actor, a.request)
    await a.h.change(dict(kind="remove", target="assignment", id=a.grant["id"]))
    await a.svc.execute(pending)
    assert (await db.get(AccessReportFile, pending)).phase == "cancelled"
    await hidden(a, actor, rid)
    assert await a.svc.download(a.admin, rid) == original
    with pytest.raises(HTTPException):
        await a.svc.submit(actor, a.request)
    await a.h.change(assignment(a.writer["id"], a.world.north["id"], user_id=actor.user_id,
                                starts_at=hour(10), ends_at=hour(11), basis="One hour"))
    clock = hour(10)
    assert await a.svc.download(actor, rid) == original
    audit = a.svc._audit

    async def delayed(*args, **kwargs):
        nonlocal clock
        await audit(*args, **kwargs)
        clock = hour(11)

    monkeypatch.setattr(a.svc, "_audit", delayed)
    with pytest.raises(HTTPException):
        await a.svc.download(actor, rid)
    await hidden(a, actor, rid)
    assert await a.svc.download(a.admin, rid) == original


async def test_external_membership_controls_report_delivery(archive, monkeypatch):
    from datetime import datetime, timezone
    from app.core.config import settings
    from app.models.identity import IdentityMapping, IdentityMembership
    from app.models.installation_license import InstallationLicense
    from app.services import identity
    from app.services.identity_admin import IdentityAdministration, IdentityApply, IdentityPreview
    from app.models.access import AccessPolicy
    from tests.test_access_management import group

    a = archive
    monkeypatch.setattr(settings, "OIDC_ISSUER_URL", "https://idp.example.invalid")
    monkeypatch.setattr(settings, "OIDC_CLIENT_ID", "synthetic")
    monkeypatch.setattr(settings, "OIDC_CLIENT_SECRET", "synthetic")
    external = group("user_group", [], "Report group")
    await a.h.change(external)
    await a.h.change({"kind": "remove", "target": "assignment", "id": a.grant["id"]})
    await a.h.change(assignment(a.writer["id"], a.world.north["id"], user_group_id=external["id"]))
    at = datetime.now(timezone.utc)
    user = await a.db.get(User, a.actor.user_id)
    iid = UUID((await a.db.get(InstallationLicense, 1)).deployment_id)
    proof = identity.verified_proof({"iss": settings.OIDC_ISSUER_URL, "sub": "recipient",
        "iat": int(at.timestamp()), "exp": int((at + timedelta(minutes=10)).timestamp()),
        "groups": ["Reports"]}, at)
    link = await identity.new_link(a.db, user, proof)
    link.state = "approved"
    a.db.add(IdentityMapping(installation_id=iid, provider_key=proof.provider, external_group="Reports",
        group_id=external["id"], created_by=a.admin.user_id, created_at=at))
    await a.db.commit()
    await identity.sync_memberships(a.db, link, proof, license_service=a.h.license)
    await a.db.commit()
    ready = await complete(a)
    data_before = await a.svc.download(a.actor, ready)
    assert data_before.startswith(b"%PDF-")
    queued = await a.svc.submit(a.actor, a.request)
    source = await a.db.scalar(select(IdentityMembership))
    source_id = source.id
    admin = IdentityAdministration(a.db, a.admin, a.h.license)
    revision = await a.db.scalar(select(AccessPolicy.revision))
    command = {"kind": "retire_source", "id": source_id}
    review = await admin.preview(IdentityPreview(revision=revision, change=command))
    await admin.apply(IdentityApply(revision=revision, change=command, preview_digest=review["preview_digest"]))
    await a.svc.execute(queued)
    assert (await a.db.get(AccessReportFile, queued)).phase == "cancelled"
    await hidden(a, a.actor, ready)
    assert await a.svc.download(a.admin, ready) == data_before



@pytest.mark.parametrize("expired", [False, True])
async def test_report_worker_is_bound_to_consumed_confirmation(archive, expired):
    from datetime import datetime, timezone
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.session_policy import Evidence, Factor
    from app.models.access import AccessPolicy
    from app.models.session_policy import SessionPolicy, SessionProofReceipt
    from app.services.family_assurance import stage_new_family
    from app.services.session_receipts import issue_local_receipt
    from app.services.access_reports import report_confirmation_target, download_confirmation_target

    a = archive
    user = await a.db.get(User, a.actor.user_id, populate_existing=True)
    installed = await a.db.get(InstallationLicense, 1)
    install = UUID(installed.deployment_id)
    now = datetime.now(timezone.utc)
    secret = totp.generate_secret()
    user.totp_secret = encrypt_value(secret)
    user.totp_enabled_at = now - timedelta(minutes=1)
    fid = uuid4()
    a.db.add_all([
        SessionPolicy(installation_id=install, selector="user", selector_id=user.id,
                      phase="enforced", idle_minutes=30, absolute_hours=8, proof_minutes=10,
                      factors=["local_totp"], operations=["restricted_report"],
                      effective_at=now, transition_end=now, created_by=a.h.admin_id, created_at=now),
        RefreshTokenFamily(user_id=user.id, family_id=fid, created_at=now, last_issued_at=now, revoked=False),
    ])
    await a.db.flush()
    await stage_new_family(a.db, user=user, family_id=fid, installation_id=install, method="password",
                           authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now))
    await a.db.commit()
    binding = SessionBinding(user.id, fid, user.access_version, "password", int((now + timedelta(minutes=15)).timestamp()))
    revision = (await a.db.get(AccessPolicy, 1)).revision
    initial_step = totp.current_step()
    token, _ = await issue_local_receipt(a.db, binding, "restricted_report",
                                         report_confirmation_target(a.request, revision), "TestPass123!",
                                         totp.code_at(secret, initial_step))
    rid = await a.svc.submit(binding, a.request, revision=revision, receipt_token=token)
    proof = await a.db.get(AccessReportProof, rid)
    confirmation_hash = proof.source_manifest["confirmation_hash"]
    assert confirmation_hash and confirmation_hash != token
    # A worker opens its own transaction after the admission/read completes.
    await a.db.rollback()
    if expired:
        receipt = await a.db.get(SessionProofReceipt, confirmation_hash)
        receipt.created_at = now - timedelta(minutes=6)
        receipt.consumed_at = now - timedelta(minutes=5)
        receipt.expires_at = now - timedelta(seconds=1)
        await a.db.commit()
    await a.svc.execute(rid)
    stored = await a.db.get(AccessReportFile, rid, populate_existing=True)
    if expired:
        assert stored.phase == "cancelled" and stored.payload is None
    else:
        assert stored.phase == "ready" and stored.payload.startswith(b"%PDF-")
        with pytest.raises(HTTPException) as denial:
            await a.svc.download(binding, rid)
        assert denial.value.status_code == 403
        token, _ = await issue_local_receipt(a.db, binding, "restricted_report",
                                             download_confirmation_target(rid), "TestPass123!",
                                             totp.code_at(secret, max(initial_step + 1, totp.current_step())))
        assert (await a.svc.download(binding, rid, receipt_token=token)).startswith(b"%PDF-")


async def test_restricted_index_rechecks_each_proof_and_shared_source(archive):
    from app.core.access import AccessContext
    from app.models.asset import Asset

    a = archive
    first = await complete(a)
    second = await complete(a, a.request.model_copy(update={"template": "executive_v1"}))
    proof = await a.db.get(AccessReportProof, first)
    context = AccessContext(proof.installation_id, proof.policy_revision, True)
    both = {first, second}

    async def visible(uid):
        return await a.svc._page_proofs(both, uid, context)

    shown = await visible(a.actor.user_id)
    assert set(shown) == both
    assert shown[first][1] == proof.artifact_sha256
    assert not await visible(a.admin.user_id)
    assert not await a.svc._page_proofs(both, a.actor.user_id, AccessContext(uuid4(), proof.policy_revision, True))
    file = await a.db.get(AccessReportFile, first)
    file.payload = b"%PDF-altered"
    await a.db.commit()
    assert set(await visible(a.actor.user_id)) == {second}
    asset = await a.db.get(Asset, a.world.ids[N])
    asset.updated_at += timedelta(seconds=10)
    await a.db.commit()
    assert not await visible(a.actor.user_id)
