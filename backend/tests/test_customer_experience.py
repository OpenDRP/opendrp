"""Customer contracts exercised with synthetic local test trust."""

from datetime import timedelta
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4
import pytest
from fastapi import HTTPException
from sqlalchemy import select
from app.core import totp
from app.core.crypto import decrypt_value
from app.models import customer as c, mssp as m
from app.models.evidence import now
from app.models.user import User
from app.services.mssp import delivery
from app.services.customer_experience import admin, security, support
from tests import test_mssp as mf

registry = mf.registry
operations = mf.operations
ready = mf.ready
harness = mf.harness


@pytest.fixture
async def customer(registry, monkeypatch):
    db, b, host, p, _ = registry
    rt = await db.get(m.Runtime, 1)
    rt.mode = "customer"
    p = replace(p, installation=rt.deployment, incarnation=rt.incarnation)
    host = replace(host, mode="customer", peers=(p,))
    link = m.Link(
        id=p.link,
        customer=p.customer,
        provider=host.provider,
        installation=p.installation,
        incarnation=p.incarnation,
        epoch=p.epoch,
        profile=p.profile,
        version=1,
        status="connected",
        confirmed=now(),
        accepted=now(),
    )
    db.add(link)
    await db.flush()
    db.add(delivery.peer_row(p))
    observation = security.Observation(
        p.installation, p.link, p.epoch, "active", now(), p.until, True
    )
    workspace = security.Workspace(host, lambda: observation)
    secret = decrypt_value((await db.get(User, b.user_id)).totp_secret)
    await db.commit()
    step = totp.current_step()
    version = 1

    async def command(op, **kwargs):
        nonlocal step, version
        cmd = admin.Command(key=uuid4(), op=op, version=version, **kwargs)
        pr = await admin.execute(db, b, workspace, cmd)
        step += 1
        monkeypatch.setattr(totp, "current_step", lambda at=None: step)
        ctx = await security.enter(
            db, b, workspace, admin=True, setup=op == "open_period"
        )
        receipt, _ = await admin.confirm(
            ctx,
            admin.Confirm(
                purpose="identity",
                challenge=pr["challenge"],
                password="TestPass123!",
                code=totp.code_at(secret, step),
            ),
        )
        result = await admin.execute(db, b, workspace, cmd, pr["preview"], receipt)
        version = result["version"]
        return result

    return db, b, workspace, command


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_local_authority(customer):
    db, b, workspace, command = customer
    first = await command("open_period")
    assert first["version"] == 2
    await command("publish_package", package="support", reaction=3600, result=7200)
    await command(
        "record_mandate",
        category="service",
        digest="1" * 64,
        ref=uuid4(),
        until=now() + timedelta(days=1),
    )
    result = await command("invite", email="client@example.org")
    assert result["invitation"]
    user = await db.get(User, result["ref"])
    assert (
        user.cx_only
        and user.must_enrol_mfa
        and not user.mf_only
        and user.access_mode == "managed"
    )
    assert not await db.scalar(select(c.Member.id))
    with pytest.raises(HTTPException):
        await command("invite", email="CLIENT@example.org")
    await db.rollback()


@pytest.mark.parametrize(
    "local", ["active", "grace", "expired", "invalid", "unavailable"]
)
@pytest.mark.parametrize(
    "peer", ["active", "grace", "expired", "invalid", "unavailable"]
)
def test_intersection(local, peer):
    from datetime import datetime, timezone
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.licensing.policy import state_at, allows_feature, MF_FEATURES
    from app.licensing.verifier import verify, LicenseError

    def side(expected, slots, feature):
        identifier = str(uuid4())
        key = Ed25519PrivateKey.generate()
        keys = {"test-only": key.public_key()}
        expiry = (
            "2026-12-31T00:00:00Z"
            if expected in {"expired", "grace"}
            else "2027-02-01T00:00:00Z"
        )
        doc = mf._document(
            key,
            mf._claims(
                identifier,
                edition="mssp",
                limits={"max_tenants": slots},
                expires_at=expiry,
                grace_period_days=0 if expected == "expired" else 30,
            ),
        )
        if expected == "unavailable":
            return "unavailable"
        try:
            claims = verify(
                doc, identifier if expected != "invalid" else str(uuid4()), keys
            )
        except LicenseError:
            assert expected == "invalid"
            return "invalid"
        status = state_at(claims, datetime(2027, 1, 1, tzinfo=timezone.utc))
        assert claims.limits["max_tenants"] == slots
        assert allows_feature(claims, status, feature, MF_FEATURES) == (
            expected in ("active", "grace")
        )
        return status

    assert local == side(local, 1, "mssp.customer_portal")
    assert peer == side(peer, 2, "mssp.registry")
    valid = local in ("active", "grace") and peer in ("active", "grace")
    assert security.eligibility(local, peer, True) == valid
    assert security.eligibility(local, peer, True, expansion=True) == (
        local == peer == "active"
    )
    assert not security.eligibility(local, peer, False)
    assert security.eligibility(local, peer, False, history=True) == valid


def test_support_transitions():
    ticket = SimpleNamespace(state="assigned", version=1, previous=None)
    for op, role in [
        ("ask", "coordinator"),
        ("clarify", "member"),
        ("handover", "coordinator"),
        ("respond", "coordinator"),
        ("propose", "coordinator"),
        ("dispute", "member"),
        ("respond", "coordinator"),
        ("propose", "coordinator"),
        ("accept", "member"),
    ]:
        with pytest.raises(HTTPException):
            support.transition(
                ticket, "member" if role == "coordinator" else "coordinator", op
            )
        support.transition(ticket, role, op)
    assert ticket.state == "accepted" and ticket.version == 10
    for action, (role, _, _) in support.TRANSITIONS.items():
        with pytest.raises(HTTPException):
            support.transition(ticket, role, action)


def test_deadline_edges():
    at = now()
    goal = SimpleNamespace(due=at, target_seconds=100, achieved=None)
    tick = timedelta(microseconds=1)
    assert support.evaluate(goal, at - timedelta(seconds=20) - tick) == "running"
    assert support.evaluate(goal, at - timedelta(seconds=20)) == "warning"
    assert support.evaluate(goal, at) == "due"
    assert support.evaluate(goal, at + tick) == "late"
    goal.achieved = at
    assert support.evaluate(goal, at + tick) == "achieved"
    goal.achieved = at + tick
    assert support.evaluate(goal, at + tick) == "late"


@pytest.fixture
async def member(customer):
    from app.models.token import RefreshTokenFamily
    from app.models.session_policy import FamilyAssurance
    from app.services.access_sessions import SessionBinding

    db, b, ws, command = customer
    await command("open_period")
    await command("publish_package", package="support", reaction=120, result=1200)
    await command(
        "record_mandate",
        category="service",
        digest="a" * 64,
        ref=uuid4(),
        until=now() + timedelta(hours=2),
    )
    profile = await command("invite", email="new@example.org")
    person = await db.get(User, profile["ref"])
    person.must_enrol_mfa = False
    person.invitation_expires_at = person.invitation_token_hash = None
    person.totp_secret = (await db.get(User, b.user_id)).totp_secret
    person.totp_enabled_at = now()
    family = uuid4()
    db.add(RefreshTokenFamily(family_id=family, user_id=person.id))
    await db.flush()
    db.add(
        FamilyAssurance(
            family_id=family,
            installation_id=ws.host.evidence.installation,
            method="password",
            authenticated_at=now(),
            last_activity=now(),
            access_version=person.access_version,
            verified_at=now(),
            factor="local_totp",
        )
    )
    await db.commit()
    local = SessionBinding(
        person.id, family, person.access_version, "password", b.expires
    )
    allowed = await command(
        "admit", ref=person.id, category="member", until=now() + timedelta(hours=1)
    )
    return db, local, ws, command, allowed["ref"]


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_transport_and_revocation(member):
    from celery import Celery
    from fastapi import FastAPI
    from httpx import AsyncClient, ASGITransport
    from app.api.v1.routers import auth, access, evidence, operations as workflow
    from app.api.v1.routers.customer import attach_customer_experience
    from app.api.deps import get_db
    from app.core.security import create_access_token

    db, b, ws, command, ref = member
    app = FastAPI()
    with pytest.raises(RuntimeError):
        attach_customer_experience(app, ws)
    access.attach_access(app, Celery("isolated", broker="memory://"))
    evidence.attach_evidence(app, ws.host.evidence)
    workflow.attach_operations(app)
    app.include_router(auth.router, prefix="/api/v1")
    mf.attach_mssp(app, ws.host)
    assert not any("/customer/" in p for p in app.openapi()["paths"])
    attach_customer_experience(app, ws)
    assert "/api/v1/customer/me" in app.openapi()["paths"]
    with pytest.raises(RuntimeError):
        attach_customer_experience(app, ws)

    async def dep():
        try:
            yield db
        finally:
            await db.rollback()

    app.dependency_overrides[get_db] = dep
    from app.services.access_sessions import session_data

    token, _ = create_access_token(
        dict(
            session_data(await db.get(User, b.user_id), "password"),
            family_id=str(b.family_id),
        )
    )
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="https://local.invalid/api/v1/customer/",
        headers={"Authorization": "Bearer " + token},
    ) as web:
        who = await web.get("me")
        assert who.status_code == 200, who.text
        assert who.json()["role"] == "member"
        assert (await web.get("notifications")).json() == []
        assert "no-store" in who.headers["Cache-Control"]
        overview = await web.get("overview")
        assert overview.json()["counts"] == {"asset": 0, "finding": 0, "case": 0}
        assert (await web.get("me?tenant=elsewhere")).status_code == 422
        body = dict(key=str(uuid4()), category="verify")
        original = await web.post("tickets", json=body)
        assert original.status_code == 201, original.text
        replay = await web.post("tickets", json=body)
        assert replay.status_code == 200 and replay.json()["repeated"]
        assert replay.json()["ref"] == original.json()["ref"]
        assert len((await web.get("tickets")).json()["items"]) == 1
        assert (await web.get("overview")).json()["outcomes"]["result"]["pending"] == 1
        assert (await web.get("tickets?cursor=invalid")).status_code == 422
        assert (await web.get("tickets?limit=1&limit=20")).status_code == 422
        assert (
            await web.post("tickets", json=dict(body, category="scope"))
        ).status_code == 409
        assert len((await web.get("tickets")).json()["items"]) == 1
        second = await web.post(
            "tickets", json=dict(key=str(uuid4()), category="scope")
        )
        assert second.status_code == 201
        first_page = (await web.get("tickets?limit=1")).json()
        assert first_page["items"][0]["ref"] == second.json()["ref"]
        q = dict(limit=1, cursor=first_page["next"])
        last = (await web.get("tickets", params=q)).json()
        assert not last["next"] and last["items"][0]["ref"] == original.json()["ref"]
        assert (await web.get("tickets", params={**q, "limit": 2})).status_code == 409
        await command("revoke", ref=ref)
        assert (await web.get("me")).status_code in (401, 403)


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_denied_context(member):
    db, b, ws, _, _ = member
    await security.enter(db, b, ws)
    await db.rollback()
    for changes in (
        {"epoch": 2},
        {"link": uuid4()},
        {"installation": uuid4()},
        {"expires": now()},
        {"state": "invalid"},
        {"connected": False},
    ):
        with pytest.raises(HTTPException):
            await security.enter(
                db, b, replace(ws, observe=lambda: replace(ws.observe(), **changes))
            )
        await db.rollback()
    offline = replace(ws, observe=lambda: replace(ws.observe(), connected=False))
    local = await security.enter(db, b, offline, history=True)
    assert local.member.person == b.user_id
    await db.rollback()


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_audit_failure_aborts_ticket(member, monkeypatch):
    from app.api.v1.routers.customer import process

    db, b, ws, _, _ = member

    async def fault(*a, **k):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(security, "audit", fault)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        await process(
            await security.enter(db, b, ws),
            support.Request(key=uuid4(), category="scope"),
        )
    await db.rollback()
    for cls in (c.Ticket, c.Event, c.Goal, c.Intent):
        assert not await db.scalar(select(cls.id))


def test_restore_rejects_gaps_and_motion():
    from app.services.customer_experience.recovery import Inventory

    snap = Inventory(
        uuid4(),
        uuid4(),
        uuid4(),
        1,
        2,
        7,
        9,
        ((8, "a" * 64), (9, "b" * 64)),
        uuid4(),
        3,
        uuid4(),
        uuid4(),
        True,
        True,
        True,
        True,
        now() + timedelta(hours=1),
    )
    assert snap.digest() != replace(snap, witness=uuid4()).digest()
    for patch in (
        dict(upper=10),
        dict(sequence=((8, "a" * 64), (8, "b" * 64))),
        dict(sequence=()),
        dict(old_stopped=False),
        dict(complete=False),
        dict(reductions_applied=False),
        dict(holds_verified=False),
        dict(expires=now()),
    ):
        with pytest.raises(HTTPException):
            replace(snap, **patch).digest()


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_restore_fence(member):
    from app.services.mssp.host import quarantine
    from app.models.token import RefreshTokenFamily

    db, b, ws, _, ref = member
    await quarantine(db, ws.host, customer_workspace=ws)
    assert (await db.get(c.State, 1)).frozen
    assert (await db.get(c.Member, ref)).revoked
    assert not (await db.get(User, b.user_id)).is_active
    assert await db.scalar(
        select(RefreshTokenFamily.revoked).where(
            RefreshTokenFamily.family_id == b.family_id
        )
    )


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_projection_requires_live_assignment(member):
    from app.models import access
    from app.models.asset import Asset
    from app.services.customer_experience import publications

    db, b, ws, command, ref = member
    aid = await db.scalar(select(Asset.id).where(Asset.asset_value == "ops.example"))
    assert aid
    role, group = uuid4(), uuid4()
    db.add_all(
        [
            access.AccessRole(id=role, name="Read", name_key="read"),
            access.AccessAssetGroup(id=group, name="Local", name_key="local"),
        ]
    )
    await db.flush()
    assignment = access.AccessAssignment(
        asset_group_id=group, user_id=b.user_id, role_id=role
    )
    db.add_all(
        [
            assignment,
            access.AccessAssetGroupMember(asset_id=aid, group_id=group),
            access.AccessRoleAction(role_id=role, action="assets.read"),
        ]
    )
    await db.commit()
    ctx = await security.enter(db, b, ws)
    assert await publications.listing(ctx, "asset") == []
    digest, _, _ = await publications.source(ctx, "asset", aid, ctx.actor)
    await db.commit()
    right = await command(
        "record_mandate",
        category="source",
        digest=digest,
        ref=uuid4(),
        until=now() + timedelta(hours=2),
    )
    published = await command(
        "publish_card",
        category="asset",
        recipient=ref,
        ref=aid,
        right=right["ref"],
        until=now() + timedelta(minutes=30),
    )
    ctx = await security.enter(db, b, ws)
    _, card, _ = await publications.visible(ctx, published["ref"])
    assert [card] == await publications.listing(ctx, "asset")
    assert set(card) == {
        "ref",
        "alias",
        "monitoring",
        "kind",
    } and "ops.example" not in str(card)
    ticket = await support.create(
        ctx, support.Request(key=uuid4(), category="verify", card=card["ref"])
    )
    await db.flush()
    assert await support.visible_tickets(ctx, [ticket]) == [ticket]
    assert (await support.outcomes(ctx))["reaction"]["pending"] == 1
    assignment.is_active = False
    await db.commit()
    ctx = await security.enter(db, b, ws)
    assert not await support.visible_tickets(ctx, [ticket])
    assert (await support.outcomes(ctx))["reaction"]["pending"] == 0
    assert not await publications.listing(ctx, "asset")
    with pytest.raises(HTTPException):
        await publications.visible(ctx, published["ref"])


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_customer_tick_is_scoped(member):
    from app.services.customer_experience import jobs
    from app.api.v1.routers.customer import process

    db, b, ws, _, _ = member
    assert await jobs.deliver(db, ws, ("other", "other", 1)) == "stale"
    await process(
        await security.enter(db, b, ws), support.Request(key=uuid4(), category="scope")
    )
    assert await jobs.deliver(db, ws, jobs.identity(ws.host)) == "checked"
    assert not await db.scalar(select(c.Inbox.id))


def test_reject_cross_command_and_unrestricted_text():
    from pydantic import ValidationError

    for fields in (
        dict(op="invite", email="one@example.org", recipient=uuid4()),
        dict(op="open_period", ref=uuid4()),
        dict(op="revoke"),
        dict(
            op="record_mandate",
            category="asset",
            digest="0" * 64,
            ref=uuid4(),
            until=now() + timedelta(days=1),
        ),
    ):
        with pytest.raises(ValidationError):
            admin.Command(key=uuid4(), version=1, **fields)
    with pytest.raises(ValidationError):
        support.Request.model_validate(
            dict(key=uuid4(), category="verify", message="https://example.invalid")
        )


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_scoped_preview_replay(customer):
    db, b, ws, command = customer
    await command("open_period")
    cmd = admin.Command(op="set_contact", key=uuid4(), version=2, contact="local_desk")
    preview = await admin.execute(db, b, ws, cmd)
    again = await admin.execute(db, b, ws, cmd)
    assert (
        preview["preview"] == again["preview"]
        and preview["challenge"] == again["challenge"]
    )
    with pytest.raises(HTTPException):
        await admin.execute(
            db, b, ws, cmd.model_copy(update={"contact": "coordinator"})
        )
    await db.rollback()
    with pytest.raises(HTTPException):
        await admin.execute(db, b, ws, cmd, preview["preview"], "wrong")
    await db.rollback()
    assert not (await db.scalar(select(c.Period))).contact_code


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_participant_rollup_and_cancel(member):
    from app.api.v1.routers.customer import process
    from app.services.customer_experience import jobs

    db, b, ws, command, _ = member
    coord = User(
        id=uuid4(),
        email="local@example.invalid",
        password_hash="unused",
        access_mode="legacy",
        role="analyst",
        is_active=True,
        totp_enabled_at=now(),
        must_change_password=False,
        must_enrol_mfa=False,
    )
    db.add(coord)
    await db.commit()
    contact = await command(
        "admit", category="coordinator", ref=coord.id, until=now() + timedelta(hours=2)
    )
    entry = await process(
        await security.enter(db, b, ws), support.Request(key=uuid4(), category="verify")
    )
    await command("assign_coordinator", recipient=contact["ref"], ref=entry["ref"])
    ctx = await security.enter(db, b, ws)
    counts = await support.outcomes(ctx)
    assert counts["reaction"]["pending"] == 1 and counts["result"]["closed"] == 0
    assert (await db.scalar(select(c.Intent))).status == "pending"
    await db.commit()
    await command("revoke", ref=contact["ref"])
    assert (await db.scalar(select(c.Intent))).status == "cancelled"
    assert not (await db.scalar(select(c.Ticket))).coordinator
    assert await jobs.deliver(db, ws, jobs.identity(ws.host)) == "checked"
    assert not await db.scalar(select(c.Inbox.id))


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_theme_requires_two_independent_mandates(member):
    import base64
    from hashlib import sha256
    from io import BytesIO
    from PIL import Image
    from app.api.v1.routers.customer import appearance
    from app.services.report_logo import normalize_logo

    db, b, ws, command, _ = member
    logos = {}
    rights = {}
    for slot, color in [("brand", "blue"), ("client", "red")]:
        buf = BytesIO()
        Image.new("RGB", (64, 48), color).save(buf, format="PNG")
        payload = buf.getvalue()
        logos[slot] = normalize_logo(payload)
        approval = await command(
            "record_mandate",
            category="brand",
            digest=sha256(logos[slot]).hexdigest(),
            ref=uuid4(),
            until=now() + timedelta(hours=1),
        )
        rights[slot] = approval["ref"]
        await command(
            "publish_theme",
            name="Local Lab",
            slot=slot,
            palette="forest",
            right=rights[slot],
            logo=base64.b64encode(payload).decode(),
        )
    ctx = await security.enter(db, b, ws)
    assert (await appearance(ctx))["slots"] == ["brand", "client"]
    for slot, content in logos.items():
        assert (await appearance(ctx, slot)).body == content
    (await db.get(c.Mandate, rights["brand"])).revoked_at = now()
    await db.commit()
    ctx = await security.enter(db, b, ws)
    with pytest.raises(HTTPException):
        await appearance(ctx)


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_case_list_matches_detail_and_closes_on_withdrawal(member, operations):
    from app.models import access
    from app.models.operations import Permit, Scope
    from app.services.customer_experience import publications

    db, b, ws, command, ref = member
    incident = await mf.eo.create(operations)
    assets = set(
        await db.scalars(select(Scope.asset).where(Scope.incident == incident))
    )
    assert assets
    subject = await db.get(User, b.user_id)
    role, group = uuid4(), uuid4()
    db.add_all(
        [
            access.AccessRole(id=role, name="Cases", name_key="cases"),
            access.AccessAssetGroup(id=group, name="Scope", name_key="scope"),
        ]
    )
    await db.flush()
    permits = [
        Permit(
            person=subject.id,
            asset=asset,
            action="incidents.read",
            mode="managed",
            employment=subject.access_version,
        )
        for asset in assets
    ]
    db.add_all(
        [
            *permits,
            access.AccessAssignment(
                asset_group_id=group, user_id=subject.id, role_id=role
            ),
            *[
                access.AccessAssetGroupMember(asset_id=asset, group_id=group)
                for asset in assets
            ],
            *[
                access.AccessRoleAction(role_id=role, action=k)
                for k in ("assets.read", "findings.read")
            ],
        ]
    )
    await db.commit()
    ctx = await security.enter(db, b, ws)
    digest, _, _ = await publications.source(ctx, "case", incident, ctx.actor)
    await db.commit()
    right = await command(
        "record_mandate",
        category="source",
        digest=digest,
        ref=uuid4(),
        until=now() + timedelta(hours=1),
    )
    card = await command(
        "publish_card",
        category="case",
        recipient=ref,
        ref=incident,
        right=right["ref"],
        until=now() + timedelta(minutes=20),
    )
    ctx = await security.enter(db, b, ws)
    _, item, _ = await publications.visible(ctx, card["ref"])
    assert set(item) == {"ref", "stage", "priority", "nextDueUtc"}
    assert await publications.listing(ctx, "case") == [item]
    permits[0].revoked = True
    await db.commit()
    ctx = await security.enter(db, b, ws)
    assert not await publications.listing(ctx, "case")
    with pytest.raises(HTTPException):
        await publications.visible(ctx, card["ref"])


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_priority_uses_original_package_and_no_orphan_disclosure(
    member, customer, monkeypatch
):
    from app.api.v1.routers.customer import process
    from app.services.customer_experience import jobs
    from app.models.operations import Incident
    from sqlalchemy import func

    db, b, ws, command, _ = member
    _, admin_binding, _, _ = customer
    cases = await db.scalar(select(func.count()).select_from(Incident))
    await db.commit()
    await command("publish_package", package="support", reaction=120, highReaction=30)
    entry = await process(
        await security.enter(db, b, ws), support.Request(key=uuid4(), category="verify")
    )
    await command(
        "publish_package", package="support", reaction=500, highReaction=90, result=600
    )
    ticket = await db.scalar(select(c.Ticket).where(c.Ticket.ref == entry["ref"]))
    origin = ticket.created
    initial = await db.scalar(select(c.Goal).where(c.Goal.ticket == ticket.id))
    assert initial.due == origin + timedelta(seconds=120)
    await db.commit()
    for priority in ("high", "normal"):
        await command("set_priority", ref=entry["ref"], priority=priority)
        await db.refresh(initial)
        assert initial.target_seconds == 30 and initial.due == origin + timedelta(
            seconds=30
        )
        assert await db.scalar(select(func.count()).select_from(c.Goal)) == 1
        await db.commit()
    assert list(await db.scalars(select(c.Event.code).order_by(c.Event.seq))) == [
        "registered",
        "priority_high",
        "priority_normal",
    ]
    from app.core.session_policy import utc
    from app.models.audit import AuditLog

    admin_ctx = await security.enter(db, admin_binding, ws, admin=True, safety=True)
    for offset, expected in [(0, 0), (1, 1), (1, 1)]:
        stamp = utc(initial.due) + timedelta(microseconds=offset)
        with monkeypatch.context() as clock:
            clock.setattr(support, "now", lambda: stamp)
            clock.setattr(jobs, "now", lambda: stamp)
            await jobs.reminders(db, admin_ctx.period, admin_ctx.state)
            await db.flush()
            assert await support.routing_alerts(admin_ctx) == expected
    await db.commit()
    assert not await db.scalar(select(c.Inbox.id))
    # Only the two explicit priority changes notify the author. No alert
    # about internal routing may escape into a participant's delivery queue.
    queued = (await db.scalars(select(c.Intent))).all()
    assert len(queued) == 2
    assert {item.stage for item in queued} == {"priority_high", "priority_normal"}
    assert all(
        item.goal_id is None and item.recipient == ticket.author for item in queued
    )
    assert await db.scalar(select(func.count()).select_from(Incident)) == cases
    logs = await db.scalars(
        select(AuditLog).where(AuditLog.action == "customer.support")
    )
    assert sum(row.details.get("operation") == "unassigned" for row in logs) == 1
    with pytest.raises(HTTPException):
        await support.routing_alerts(await security.enter(db, b, ws))


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_priority_cannot_relax_or_add_a_missing_target(member):
    db, _, _, command, _ = member
    for payload in [
        {"highReaction": 1},
        {"reaction": 20, "highReaction": 21},
        {"highResult": 3},
    ]:
        with pytest.raises(HTTPException) as exc:
            await command("publish_package", package="support", **payload)
        assert exc.value.status_code == 422
        await db.rollback()


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_routed_assignments_never_union_people_or_roles(member):
    from app.models import access
    from app.models.asset import Asset
    from app.services.customer_experience import publications

    db, b, ws, command, _ = member
    admin_id = (await db.scalar(select(c.Member))).approved_by
    role = access.AccessRole(id=uuid4(), name="Portal", name_key="portal")
    area = access.AccessAssetGroup(id=uuid4(), name="Portal", name_key="portal")
    group = access.AccessUserGroup(id=uuid4(), name="Portal", name_key="portal")
    asset = Asset(
        id=uuid4(),
        asset_type="domain",
        asset_value="demo.invalid",
        normalized_value="demo.invalid",
    )
    db.add_all([role, area, group, asset])
    await db.flush()
    membership = access.AccessUserGroupMember(group_id=group.id, user_id=b.user_id)
    db.add_all(
        [
            membership,
            access.AccessRoleAction(role_id=role.id, action="assets.read"),
            access.AccessAssetGroupMember(group_id=area.id, asset_id=asset.id),
            access.AccessAssignment(
                asset_group_id=area.id, role_id=role.id, user_group_id=group.id
            ),
        ]
    )
    await db.commit()
    for allowed in [True, False]:
        ctx = await security.enter(db, b, ws)
        result = await publications._manual_set(ctx, {b.user_id, admin_id}, now())
        assert result[b.user_id] == await publications.manual(ctx, b.user_id)
        assert (
            publications.covers(result[b.user_id], ["assets.read"], {asset.id})
            == allowed
        )
        assert not result[admin_id]
        if allowed:
            await db.delete(membership)
        await db.commit()


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_support_read_enforces_retained_floor_at_disclosure(member):
    from app.core.session_policy import Factor, Limits
    from app.models.session_policy import FamilyAssurance
    from app.services.family_assurance import encode_limits

    db, binding, workspace, _, _ = member
    ctx = await security.read_context(db, binding, workspace, history=True)
    assurance = await db.get(FamilyAssurance, binding.family_id)
    assurance.floor = encode_limits(
        Limits(5, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset())
    )
    assurance.authenticated_at = now() - timedelta(minutes=15)
    assurance.last_activity = now() - timedelta(minutes=6)
    await db.flush()
    with pytest.raises(HTTPException):
        await ctx.finish("view", ctx.period.id, "tickets")
    await db.rollback()


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_support_read_proofs_and_authority(member):
    from app.models.session_policy import FamilyAssurance
    from app.models.token import RefreshTokenFamily

    db, binding, workspace, _, ref = member
    for cls, key, field, value in (
        (User, binding.user_id, "is_active", False),
        (User, binding.user_id, "access_version", binding.version + 1),
        (FamilyAssurance, binding.family_id, "valid_until", now()),
        (FamilyAssurance, binding.family_id, "absolute_until", now()),
        (FamilyAssurance, binding.family_id, "access_version", binding.version + 1),
        (RefreshTokenFamily, binding.family_id, "revoked", True),
        (c.Member, ref, "revoked", now()),
        (c.State, 1, "frozen", True),
    ):
        row = (
            await db.scalar(select(cls).where(cls.family_id == key))
            if cls is RefreshTokenFamily
            else await db.get(cls, key)
        )
        setattr(row, field, value)
        await db.flush()
        with pytest.raises(HTTPException):
            await security.read_context(db, binding, workspace, history=True)
        await db.rollback()
    for fault in (
        dict(epoch=2),
        dict(link=uuid4()),
        dict(expires=now()),
        dict(state="expired"),
    ):
        other = replace(
            workspace, observe=lambda: replace(workspace.observe(), **fault)
        )
        with pytest.raises(HTTPException):
            await security.read_context(db, binding, other, history=False)
        await db.rollback()
    ctx = await security.read_context(db, binding, workspace, history=False)
    await ctx.finish("view", ctx.period.id, "overview")


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_terminal_period_requires_new_pair_and_fenced_transfer(customer, harness):
    from app.services.legacy_effects import legacy_target
    from app.services.mssp import host
    from app.services.session_receipts import issue_local_receipt

    db, b, ws, command = customer
    await command("open_period")
    await command("end_period")
    with pytest.raises(HTTPException) as refused:
        await command("open_period")
    assert refused.value.status_code == 409
    await db.rollback()
    origin = ws.host
    old = origin.peers[0]
    previous = await db.get(m.Link, old.link)
    previous.status, previous.closed = "transferred", now()
    (await db.scalar(select(m.Peer))).status = "retired"
    new = replace(
        old, customer=uuid4(), link=uuid4(), incarnation=uuid4(), pin="b" * 64, epoch=2
    )
    target = replace(
        origin, provider=uuid4(), incarnation=new.incarnation, peers=(new,), epoch=2
    )
    runtime = await db.get(m.Runtime, 1)
    version = (await harness.license.row(lock=True)).version
    witness = host.Handover(
        runtime.deployment, old.link, new.link, uuid4(), uuid4(), uuid4(), version, True, True
    )
    digest = host.handover_target(origin, target, witness, runtime.revision)
    key = decrypt_value((await db.get(User, b.user_id)).totp_secret)
    state = await db.get(c.State, 1)
    revision = state.revision
    state.frozen = True
    await db.commit()
    receipt, _ = await issue_local_receipt(
        db, b, "identity", legacy_target(digest), "TestPass123!",
        totp.code_at(key, totp.current_step() + 1),
    )
    with pytest.raises(HTTPException):
        await host.handover(db, origin, target, b, lambda: witness, receipt)
    await db.rollback()
    assert (await db.get(m.Runtime, 1)).provider == origin.provider
    state = await db.get(c.State, 1)
    assert state.frozen and state.incarnation == old.incarnation
    state.frozen = False  # Independent fixture after reconciliation.
    await db.commit()
    await host.handover(db, origin, target, b, lambda: witness, receipt)
    state = await db.get(c.State, 1, populate_existing=True)
    assert state.incarnation == new.incarnation and state.epoch == 2
    assert state.revision == revision + 1
    assert not await db.get(m.Link, new.link)
    assert not await db.scalar(select(c.Period.id).where(c.Period.ended.is_(None)))
    with pytest.raises(HTTPException):
        await security.enter(db, b, ws, admin=True, setup=True)
