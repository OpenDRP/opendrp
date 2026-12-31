"""Operations composition, using the same signed synthetic Foundation fixture as EAC."""

from datetime import timedelta, date
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI, HTTPException
from sqlalchemy import select, func
from app.models.evidence import now, Scope as AuditScope
from app.models.operations import (
    State,
    Permit,
    Policy,
    Incident,
    Cycle,
    Fact,
    Intent,
    Scope,
)
from app.models.access import AccessUserGroup, AccessUserGroupMember
from app.models.asset import Asset
from app.models.breach import Breach
from app.services.operations import (
    security,
    service,
    signals,
    jobs,
    reporting,
    commands,
)
from app.services.operations.dto import Change, Declare, Query, Plan, Target, Apply
from app.services.operations.workflow import decide
from app.services.evidence import control
from tests import test_evidence

harness = test_evidence.harness
ready = test_evidence.ready


@pytest.fixture
async def operations(ready, monkeypatch):
    db, b, rt, _, _ = ready
    monkeypatch.setattr(security, "LicenseService", control.LicenseService)
    monkeypatch.setattr(jobs, "LicenseService", control.LicenseService)
    if db.get_bind().dialect.name == "postgresql":
        from app.services.operations.read_window import install_read_fence

        await install_read_fence(db)
    team, aid = uuid4(), uuid4()
    policy = Policy(
        id=uuid4(),
        version=1,
        effective=now() - timedelta(seconds=10),
        author=b.user_id,
        levels=[[60, 120, 600, 300]] * 4,
    )
    asset = Asset(
        id=aid,
        asset_type="domain",
        asset_value="ops.example",
        normalized_value="ops.example",
        created_at=now() - timedelta(days=2),
        updated_at=now() - timedelta(days=1),
    )
    db.add_all(
        [
            policy,
            asset,
            AuditScope(id=1, installation=rt.installation, epoch=rt.epoch),
            AccessUserGroup(id=team, name="Ops", name_key="ops"),
        ]
    )
    await db.flush()
    db.add_all(
        [
            State(
                id=1,
                installation=rt.installation,
                epoch=rt.epoch,
                frozen=False,
                policy=policy.id,
            ),
            AccessUserGroupMember(group_id=team, user_id=b.user_id),
        ]
    )
    for name in [
        "read",
        "work",
        "create",
        "coordinate",
        "verify",
        "risk",
        "prioritize",
        "metrics",
        "export",
    ]:
        db.add(
            Permit(
                person=b.user_id,
                mode="legacy",
                employment=b.version,
                asset=aid,
                action="incidents." + name,
            )
        )
    row = Breach(
        source_id="synthetic",
        breach_name="test",
        domain="ops.example",
        title="synthetic",
        breach_date=date(2026, 1, 1),
        matched_domain="ops.example",
    )
    db.add(row)
    await db.commit()
    g = await security.open_gate(db, b, rt)
    refs = await signals.signals(g, "breaches")
    assert set(refs) == {row.id}
    body = Declare(
        signals=[refs[row.id][0]],
        team=team,
        priority=2,
        reason="exposure",
        impact="high",
        urgency="routine",
    )
    await g.finish()
    return db, b, rt, body


async def create(operations):
    db, b, rt, body = operations
    g = await security.open_gate(db, b, rt)
    uid = uuid4()

    async def declare():
        return await service.declare(g, body)

    result = await service.once(g, uid, body.model_dump(mode="json"), declare, "create")
    assert result["version"] == 1
    g = await security.open_gate(db, b, rt)
    assert (
        await service.once(g, uid, body.model_dump(mode="json"), declare, "create")
        == result
    )
    assert await db.scalar(select(func.count()).select_from(Incident)) == 1
    return UUID(result["id"])


async def test_private_lifecycle(operations):
    db, b, rt, body = operations
    uid = await create(operations)
    version = 1
    for kind in ["ack", "start", "wait", "resume", "pause", "resume", "submit"]:
        g = await security.open_gate(db, b, rt)
        cmd = Change(
            version=version,
            kind=kind,
            reason="confirmed",
            proof=uuid4(),
            next_check=now() + timedelta(hours=1),
        )
        result = await service.change(g, uid, cmd, uuid4())
        await g.finish()
        version += 1
        assert result["version"] == version
    case = await db.get(Incident, uid)
    current = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    assert case.phase == "verifying" and current.ack and current.started
    p = Plan(
        kind="verify_and_close",
        targets=[Target(id=uid, version=version)],
        reason="manual",
        proof=uuid4(),
    )
    with pytest.raises(HTTPException):
        decide(case, current, p, b.user_id, now(), [])
    decide(case, current, p, uuid4(), now(), [])
    assert (
        case.phase == "closed"
        and current.outcome == "verified"
        and current.accepted == current.submitted
    )
    assert len(list(await db.scalars(select(Fact)))) == version


async def test_unavailable_after_scope_loss(operations):
    db, b, rt, body = operations
    uid = await create(operations)
    g = await security.open_gate(db, b, rt)
    assert (await reporting.metrics(g, Query()))["values"]["K01"] == 1
    db.add(Scope(incident=uid, asset=uuid4()))
    await db.flush()
    assert not await db.scalar(select(Incident.id).where(signals.visible(g)))
    assert (await reporting.metrics(g, Query()))["values"]["K01"] == 0


async def test_fenced_local_inbox(operations):
    db, b, rt, _ = operations
    await create(operations)
    batch = await jobs.reserve(db, rt)
    assert len(batch) == 1
    await jobs.deliver(db, rt, *batch[0])
    await jobs.deliver(db, rt, *batch[0])
    assert await db.scalar(select(func.count()).select_from(jobs.Inbox)) == 1
    assert (
        await db.scalar(select(Intent.status).where(Intent.id == UUID(batch[0][1])))
        == "done"
    )


async def test_receipt_is_required(operations):
    db, b, rt, _ = operations
    uid = await create(operations)
    g = await security.open_gate(db, b, rt)
    key = uuid4()
    cmd = Plan(
        kind="priority",
        targets=[Target(id=uid, version=1)],
        rating=dict(priority=1, impact="high", urgency="soon", reason="confirmed"),
        reason="confirmed",
    )
    preview = await commands.preview(g, cmd, key, "priorities")
    g = await security.open_gate(db, b, rt)
    from app.core.exceptions import ForbiddenException

    with pytest.raises(ForbiddenException):
        await commands.apply(
            g,
            Apply(ref=preview["ref"], digest=preview["digest"]),
            None,
            key,
            "priorities",
        )
    await db.rollback()
    assert (await db.get(Incident, uid)).version == 1


def test_closed_routing():
    from celery import Celery
    from app.api.v1.routers.access import attach_access
    from app.api.v1.routers.operations import attach_operations
    from app.services.session_policy_routes import classified

    app = FastAPI()
    with pytest.raises(RuntimeError):
        attach_operations(app)
    attach_access(app, Celery(broker="memory://"))
    app.state.evidence = object()
    attach_operations(app)
    paths = {k: v for k, v in app.openapi()["paths"].items() if "/operations/" in k}
    assert len(paths) >= 32
    for path, schema in paths.items():
        for method in schema:
            assert classified(method.upper(), path)


async def test_current_scope_over_http(operations):
    from celery import Celery
    from httpx import AsyncClient, ASGITransport
    from app.api.v1.routers.access import attach_access
    from app.api.v1.routers.operations import attach_operations
    from app.core.security import create_access_token
    from sqlalchemy import update

    db, b, rt, body = operations
    api = FastAPI()
    attach_access(api, Celery(broker="memory://"))
    api.state.evidence = rt
    attach_operations(api)
    token, _ = create_access_token(
        {
            "sub": str(b.user_id),
            "family_id": str(b.family_id),
            "method": "password",
            "access_version": b.version,
        }
    )
    async with AsyncClient(
        transport=ASGITransport(app=api),
        base_url="https://test.invalid/api/v1/operations/",
        headers={"Authorization": f"Bearer {token}"},
    ) as client:
        status = await client.get("status")
        assert status.status_code == 200 and "read" in status.json()["actions"]
        headers = {"Idempotency-Key": str(uuid4())}
        data = body.model_dump(mode="json")
        resp = await client.post("incidents", json=data, headers=headers)
        assert resp.status_code == 201, resp.text
        uid = resp.json()["id"]
        assert (
            await client.post("incidents", json=data, headers=headers)
        ).json() == resp.json()
        for name in ("queries", "queue", "reports", "metrics"):
            r = await client.post(name, json={})
            assert r.status_code == 200 and "no-store" in r.headers["Cache-Control"]
            if "values" in r.json():
                assert set(r.json()["values"]) == {f"K{k:02d}" for k in range(1, 15)}
            else:
                assert r.json()["total"] == 1
        detail = await client.get("incidents/" + uid)
        assert detail.status_code == 200 and detail.headers["ETag"] == '"1"'
        assert (await client.post("incidents/" + uid + "/timeline", json={})).json()[
            "items"
        ][0]["seq"] == 1
        # A required subtask blocks its parent and the incident submission.
        version = 1

        async def act(kind, task=None, *, reject=False, **params):
            nonlocal version
            suffix = f"tasks/{task}/commands" if task else "tasks" if kind == "create" else "commands"
            response = await client.post(
                f"incidents/{uid}/{suffix}",
                headers={"If-Match": f'"{version}"', "Idempotency-Key": str(uuid4())},
                json={"version": version, "kind": kind, "reason": "review", **params},
            )
            if reject:
                assert response.status_code == 409
                assert (await client.get(f"incidents/{uid}")).headers["ETag"] == f'"{version}"'
                return None
            assert response.status_code == (201 if kind == "create" else 200), response.text
            version += 1
            assert response.json()["version"] == version
            return response.json()["task"]

        await act("ack")
        await act("start")
        deadline = (now() + timedelta(hours=1)).isoformat()
        parent = await act("create", due=deadline)
        child = await act("create", parent=parent, due=deadline)
        await act("cancel", child, task_version=1, reject=True)
        await act("take", parent, task_version=1, reject=True)
        await act("submit", proof=str(uuid4()), reject=True)
        for task in [child, parent]:
            await act("take", task, task_version=1)
            await act("complete", task, task_version=2, proof=str(uuid4()))
        complete = (await client.get(f"incidents/{uid}")).json()
        assert complete["phase"] == "working"
        assert len(complete["tasks"]) == 2 and all(t["status"] == "done" for t in complete["tasks"])
        await act("return", child, task_version=3)
        await act("submit", proof=str(uuid4()), reject=True)
        reopened = (await client.get(f"incidents/{uid}")).json()
        assert {t["status"] for t in reopened["tasks"]} == {"todo"}
        facts = (await client.post(f"incidents/{uid}/timeline", json={})).json()["items"]
        assert [f["seq"] for f in facts] == list(range(version, 0, -1))
        await db.execute(
            update(Permit).where(Permit.action == "incidents.read").values(revoked=True)
        )
        await db.commit()
        assert (await client.post("queries", json={})).json()["total"] == 0
        denied = await client.get("incidents/" + uid)
        assert denied.status_code == 404 and uid not in denied.text


async def test_confirmed_priority_and_replay(operations, test_admin):
    from app.core import totp
    from app.core.crypto import decrypt_value
    from app.services.session_receipts import issue_local_receipt
    from app.services.legacy_effects import legacy_target

    db, b, rt, _ = operations
    uid = await create(operations)
    key = uuid4()
    cmd = Plan(
        kind="priority",
        targets=[Target(id=uid, version=1)],
        rating=dict(priority=1, impact="high", urgency="soon", reason="confirmed"),
        reason="confirmed",
    )
    preview = await commands.preview(
        await security.open_gate(db, b, rt), cmd, key, "priorities"
    )
    proof = Apply(ref=preview["ref"], digest=preview["digest"])
    from app.services.family_assurance import encode_limits
    from app.core.session_policy import Factor, Limits
    from app.models.session_policy import FamilyAssurance

    assurance = await db.get(FamilyAssurance, b.family_id)
    assurance.floor = encode_limits(
        Limits(15, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset({"sensitive"}))
    )
    assurance.factor = Factor.LOCAL_TOTP.value
    assurance.verified_at = assurance.authenticated_at
    await db.commit()
    secret = decrypt_value(test_admin.totp_secret)
    token, _ = await issue_local_receipt(
        db,
        b,
        preview["purpose"],
        legacy_target(proof.digest),
        "TestPass123!",
        totp.code_at(secret, totp.current_step()),
    )
    for receipt in (token, None):
        result = await commands.apply(
            await security.open_gate(db, b, rt), proof, receipt, key, "priorities"
        )
        assert result["applied"]
    case = await db.get(Incident, uid)
    assert case.version == 2 and case.priority == 1
    assert await db.scalar(select(func.count()).select_from(Fact)) == 2


async def test_audit_rollback_and_restore_fence(operations, ready, monkeypatch):
    from dataclasses import replace
    from app.services.operations import recovery

    db, b, rt, body = operations
    with monkeypatch.context() as ctx:

        async def unavailable(*args, **kwargs):
            raise RuntimeError("audit unavailable")

        ctx.setattr(service, "event", unavailable)
        with pytest.raises(RuntimeError, match="audit unavailable"):
            await service.declare(await security.open_gate(db, b, rt), body)
        await db.rollback()
    for table in (Incident, Intent, Fact):
        assert not await db.scalar(select(func.count()).select_from(table))
    await create(operations)
    reservation = await jobs.reserve(db, rt)
    fresh = replace(rt, epoch=uuid4())
    await recovery.quarantine(db, fresh)
    await jobs.deliver(db, fresh, *reservation[0])
    assert not await db.scalar(select(func.count()).select_from(jobs.Inbox))
    assert not await db.scalar(select(Permit.id).where(~Permit.revoked))
    with pytest.raises(HTTPException):
        await security.open_gate(db, b, rt)
    await db.rollback()
    from app.models.operations import Reconciliation
    from cryptography.exceptions import InvalidSignature

    with pytest.raises(HTTPException):
        await recovery.inventory(db, fresh)
    audit = await db.get(AuditScope, 1)
    audit.epoch = fresh.epoch
    await db.commit()
    s = await db.get(State, 1)
    domain = await recovery.inventory(db, fresh)
    fact = await db.scalar(select(Fact))
    checkpoint = dict(
        installation=str(rt.installation),
        epoch=str(fresh.epoch),
        freeze=str(s.freeze),
        revision=s.revision,
        domain=domain,
        records=[
            dict(
                position=1,
                fact=str(fact.id),
                incident=str(fact.incident),
                cycle=str(fact.cycle),
                version=fact.seq,
                kind=fact.kind,
                decision=control.digest(fact.decision),
            )
        ],
        through=1,
        complete=True,
    )
    checkpoint["from"] = 0

    def signature(data):
        return ready[-1].sign(control.canonical(["operations-checkpoint-v1", data]))

    def attest(n):
        return ready[-1].sign(
            control.canonical(
                [
                    "operations-v2",
                    str(rt.installation),
                    str(fresh.epoch),
                    str(s.freeze),
                    s.revision,
                    domain,
                    control.digest(checkpoint),
                    n,
                ]
            )
        )

    for change in [
        dict(complete=False),
        dict(through=2),
        dict(through=0, records=[]),
        {"from": 1, "through": 1, "records": []},
        dict(revision=s.revision + 1),
        dict(records=[]),
        dict(records=[dict(checkpoint["records"][0], position=2)]),
    ]:
        bad = {**checkpoint, **change}
        with pytest.raises(HTTPException):
            await recovery.compare_checkpoint(db, fresh, bad, signature(bad))
    args = dict(checkpoint=checkpoint, signature=signature(checkpoint))
    with pytest.raises(InvalidSignature):
        await recovery.attest(db, fresh, attest(1), attest(1), **args)
    uid = await recovery.attest(db, fresh, attest(1), attest(2), **args)
    assert uid == await recovery.attest(db, fresh, attest(1), attest(2), **args)
    assert await db.scalar(select(func.count()).select_from(Reconciliation)) == 1
    assert s.frozen
    audit.revision += 1
    await db.flush()
    with pytest.raises(HTTPException):
        await recovery.compare_checkpoint(db, fresh, **args)


@pytest.mark.parametrize("operation", ["priority", "assign"])
async def test_atomic_batch(operations, test_admin, operation):
    from app.core import totp
    from app.core.crypto import decrypt_value
    from app.services.session_receipts import issue_local_receipt
    from app.services.legacy_effects import legacy_target
    from app.services.family_assurance import encode_limits
    from app.core.session_policy import Factor, Limits
    from app.models.session_policy import FamilyAssurance
    from app.models.audit import AuditLog
    from app.models.operations import Responsibility
    from sqlalchemy import event

    db, b, rt, body = operations
    first = await create(operations)
    breaches = [
        Breach(
            source_id="synthetic",
            breach_name=f"group-{n}",
            domain="ops.example",
            title="synthetic",
            breach_date=date(2026, 1, 1),
            matched_domain="ops.example",
        )
        for n in range(49)
    ]
    db.add_all(breaches)
    await db.commit()
    gate = await security.open_gate(db, b, rt)
    refs = await signals.signals(gate, "breaches")
    ids = [first]
    for row in breaches:
        declare = body.model_copy(
            update={"signals": [type(body.signals[0])(**refs[row.id][0])]}
        )
        ids.append(UUID((await service.declare(gate, declare))["id"]))
    await gate.finish()

    fields = (
        dict(team=body.team, person=b.user_id)
        if operation == "assign"
        else dict(
            rating=dict(priority=1, impact="high", urgency="soon", reason="confirmed")
        )
    )
    cmd = Plan(
        kind=operation,
        targets=[Target(id=uid, version=1) for uid in ids],
        reason="confirmed",
        **fields,
    )
    for replacement, status in [
        (Target(id=uuid4(), version=1), 404),
        (Target(id=ids[25], version=2), 412),
    ]:
        altered = list(cmd.targets)
        altered[25] = replacement
        invalid = cmd.model_copy(update={"targets": altered})
        with pytest.raises(HTTPException) as error:
            await commands.preview(
                await security.open_gate(db, b, rt), invalid, uuid4(), "batches"
            )
        assert error.value.status_code == status
        await db.rollback()
        assert await db.scalar(select(func.count()).select_from(Fact)) == 50
    assurance = await db.get(FamilyAssurance, b.family_id)
    assurance.floor = encode_limits(
        Limits(
            15, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset({"sensitive", "grant"})
        )
    )
    assurance.factor = Factor.LOCAL_TOTP.value
    assurance.verified_at = assurance.authenticated_at
    await db.refresh(test_admin)
    secret = decrypt_value(test_admin.totp_secret)
    await db.commit()
    key = uuid4()
    engine = db.get_bind()
    count = 0

    def statements(*args):
        nonlocal count
        count += 1

    event.listen(engine, "before_cursor_execute", statements)
    try:
        preview = await commands.preview(
            await security.open_gate(db, b, rt), cmd, key, "batches"
        )
        before = count
        assert preview["count"] == 50
        proof = Apply(ref=preview["ref"], digest=preview["digest"])
        token, _ = await issue_local_receipt(
            db,
            b,
            preview["purpose"],
            legacy_target(proof.digest),
            "TestPass123!",
            totp.code_at(secret, totp.current_step()),
        )
        with pytest.raises(HTTPException):
            await commands.apply(
                await security.open_gate(db, b, rt),
                proof.model_copy(update={"digest": "f" * 64}),
                token,
                key,
                "batches",
            )
        await db.rollback()
        count = 0
        response = await commands.apply(
            await security.open_gate(db, b, rt), proof, token, key, "batches"
        )
        applied = count
        assert response["applied"]
        assert (
            await commands.apply(
                await security.open_gate(db, b, rt), proof, None, key, "batches"
            )
            == response
        )
    finally:
        event.remove(engine, "before_cursor_execute", statements)
    if db.get_bind().dialect.name == "postgresql":
        print("batch_sql", operation, before, applied)
        assert 0 < before <= 65
        assert 0 < applied <= 95
    assert await db.scalar(select(func.count()).select_from(Fact)) == 100
    assert (
        await db.scalar(
            select(func.count()).select_from(Incident).where(Incident.version == 2)
        )
        == 50
    )
    assert (
        await db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.action == "operation." + operation)
        )
        == 50
    )
    assert (
        await db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.action == "operation.batch")
        )
        == 1
    )
    if operation == "assign":
        assert (
            await db.scalar(
                select(func.count())
                .select_from(Responsibility)
                .where(
                    Responsibility.person == b.user_id,
                    Responsibility.until_at.is_(None),
                )
            )
            == 50
        )


async def test_reconcile_lost_owner_and_observed_change(operations):
    from app.models.operations import Link, Responsibility
    from sqlalchemy import update

    db, b, rt, body = operations
    uid = await create(operations)
    await service.change(
        await security.open_gate(db, b, rt),
        uid,
        Change(kind="ack", reason="received", version=1),
        uuid4(),
    )
    source = await db.get(Breach, body.signals[0].id)

    async def sweep():
        await db.execute(update(Link).values(checked=now() - timedelta(minutes=1)))
        await db.commit()
        assert await jobs.inspect_incidents(db, rt) == 1

    source.title = "cosmetic"
    await sweep()
    case = await db.get(Incident, uid)
    assert not case.review and case.owner == b.user_id
    version = case.version
    source.severity = "critical"
    await db.execute(
        update(Permit).where(Permit.action == "incidents.work").values(revoked=True)
    )
    await sweep()
    assert case.orphan and case.owner is None and case.review
    assert case.version == version + 2
    assert not await db.scalar(
        select(Responsibility.id).where(
            Responsibility.subject == uid, Responsibility.until_at.is_(None)
        )
    )
    await db.execute(update(Permit).values(revoked=False))
    await sweep()
    assert case.owner is None and case.version == version + 2
    assert (
        len(list(await db.scalars(select(Fact).where(Fact.kind == "occurrence")))) == 1
    )
    await db.delete(source)
    await db.commit()
    gate = await security.open_gate(db, b, rt)
    assert not list(await db.execute(reporting.query(gate, Query(), now())))
    await gate.finish()
    await sweep()
    assert await db.scalar(select(Link.missing).where(Link.incident == uid))
    assert case.phase == "acknowledged"


async def test_independent_decision_cycle_and_candidate(
    operations, test_inactive_admin
):
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.session_policy import Factor, Limits
    from app.models.audit import AuditLog
    from app.models.operations import Link
    from app.models.session_policy import FamilyAssurance
    from app.models.token import RefreshTokenFamily
    from app.services.family_assurance import encode_limits
    from app.services.session_receipts import issue_local_receipt
    from app.services.legacy_effects import legacy_target
    from app.services.access_sessions import SessionBinding
    from sqlalchemy import update

    db, b, rt, body = operations
    uid = await create(operations)
    source_id = body.signals[0].id
    evidence_id = uuid4()
    for version, kind in enumerate(("ack", "start", "submit"), 1):
        gate = await security.open_gate(db, b, rt)
        await service.change(
            gate,
            uid,
            Change(kind=kind, version=version, reason="confirmed", proof=evidence_id),
            uuid4(),
        )
        await gate.finish()
    verifier = test_inactive_admin
    verifier.is_active = True
    verifier.totp_enabled_at = now()
    secret = totp.generate_secret()
    verifier.totp_secret = encrypt_value(secret)
    second = SessionBinding(
        verifier.id, uuid4(), verifier.access_version, "password", b.expires
    )
    db.add(RefreshTokenFamily(family_id=second.family_id, user_id=second.user_id))
    asset = await db.scalar(select(Scope.asset).where(Scope.incident == uid))
    for action in ["read", "verify", "coordinate"]:
        db.add(
            Permit(
                person=second.user_id,
                mode="legacy",
                employment=second.version,
                action="incidents." + action,
                asset=asset,
            )
        )
    await db.flush()
    db.add(
        FamilyAssurance(
            family_id=second.family_id,
            installation_id=rt.installation,
            method="password",
            authenticated_at=now(),
            last_activity=now(),
            access_version=second.version,
            factor=Factor.LOCAL_TOTP.value,
            verified_at=now(),
            floor=encode_limits(
                Limits(
                    15, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset({"sensitive"})
                )
            ),
        )
    )
    await db.commit()
    key = uuid4()
    action = Plan(
        kind="verify_and_close",
        reason="independent_check",
        targets=[Target(id=uid, version=4)],
        proof=uuid4(),
    )
    gate = await security.open_gate(db, second, rt)
    preview = await commands.preview(gate, action, key, "decisions")
    proof = Apply(ref=preview["ref"], digest=preview["digest"])
    token, _ = await issue_local_receipt(
        db,
        second,
        "sensitive",
        legacy_target(proof.digest),
        "TestPass123!",
        totp.code_at(secret, totp.current_step()),
    )
    with pytest.raises(HTTPException):
        await commands.apply(
            await security.open_gate(db, b, rt), proof, token, key, "decisions"
        )
    await db.rollback()
    await commands.apply(
        await security.open_gate(db, second, rt), proof, token, key, "decisions"
    )
    records = list(
        await db.scalars(
            select(AuditLog).where(
                AuditLog.action.in_(["operation.close", "operation.verify"])
            )
        )
    )
    assert len(records) == 2 and all(r.user_id == second.user_id for r in records)
    cycle = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    case = await db.get(Incident, uid)
    assert cycle.outcome == "verified" and case.phase == "closed"
    old = (cycle.verified, cycle.first, cycle.ended, cycle.accepted)
    for severity in ("high", "high"):
        await db.execute(
            update(Breach).where(Breach.id == source_id).values(severity=severity)
        )
        await db.execute(update(Link).values(checked=now() - timedelta(minutes=1)))
        await db.commit()
        await jobs.inspect_incidents(db, rt)
    assert case.phase == "closed" and case.review and case.ordinal == 1
    assert (
        await db.scalar(
            select(func.count()).select_from(Fact).where(Fact.kind == "occurrence")
        )
        == 1
    )
    assert old == (cycle.verified, cycle.first, cycle.ended, cycle.accepted)
    assert await db.scalar(select(func.count()).select_from(Cycle)) == 1


async def test_timer_thresholds_lost_lease_and_attempt_cap(operations, monkeypatch):
    from app.models.audit import AuditLog
    from app.models.operations import Inbox

    db, b, rt, body = operations
    await create(operations)
    cycle = await db.scalar(select(Cycle))
    from app.core.session_policy import utc

    opened = utc(cycle.opened)
    at = opened + timedelta(seconds=47, microseconds=999999)
    monkeypatch.setattr(jobs, "now", lambda: at)
    (intro,) = await jobs.reserve(db, rt)
    for attempt in range(8):
        await jobs.failed(db, rt, *intro)
        job = await db.get(Intent, UUID(intro[1]), populate_existing=True)
        if attempt < 7:
            assert job.status == "ready"
            assert at < utc(job.due) <= at + timedelta(seconds=jobs.DELAYS[attempt])
            job.due = at
            await db.commit()
            (intro,) = await jobs.reserve(db, rt)
    assert job.status == "failed" and job.attempts == 8
    at = opened + timedelta(seconds=48)
    (one,) = await jobs.reserve(db, rt)
    await jobs.deliver(db, rt, *one)
    intent = await db.get(Intent, UUID(one[1]), populate_existing=True)
    assert intent.level == 1
    at = opened + timedelta(seconds=60)
    assert not await jobs.reserve(db, rt)
    at += timedelta(microseconds=1)
    (due,) = await jobs.reserve(db, rt)
    at += timedelta(seconds=61)
    later = await jobs.reserve(db, rt)
    new = next(r for r in later if r[1] == due[1])
    assert due[2] != new[2]
    await jobs.deliver(db, rt, *due)
    await jobs.deliver(db, rt, *new)
    await jobs.deliver(db, rt, *new)
    assert await db.scalar(select(Intent.level).where(Intent.id == UUID(one[1]))) == 3
    assert (
        await db.scalar(
            select(func.count()).select_from(Inbox).where(Inbox.intent == UUID(one[1]))
        )
        == 1
    )
    assert (
        await db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.action == "operation.timer")
        )
        == 3
    )


async def test_list_and_detail_use_same_current_projection(operations):
    """An edited source or a missing historical anchor must remove even counts."""
    db, b, rt, _ = operations
    uid = await create(operations)
    g = await security.open_gate(db, b, rt, read=True)
    link = (await db.scalars(select(signals.Link))).one()
    source = (await db.scalars(select(Breach))).one()
    asset = (await db.scalars(select(Asset))).one()

    async def compare(expected):
        await db.flush()
        for predicate in (signals.visible, signals.collection_visible):
            assert set(await db.scalars(select(Incident.id).where(predicate(g)))) == expected
        for queue in (False, True):
            rows = await db.scalars(reporting.query(g, Query(), now(), queue=queue))
            assert {row.id for row in rows} == expected

    await compare({uid})
    link.missing = True
    await compare(set())
    link.missing = False
    link.kind = "unknown"
    await compare(set())
    link.kind = "breaches"
    source.matched_domain = "another.example"
    await compare(set())
    source.matched_domain = asset.asset_value
    await compare({uid})
    db.add(Scope(incident=uid, asset=uuid4()))
    await compare(set())
    await db.rollback()


async def test_operation_time_regression_has_no_business_effect(operations, monkeypatch):
    db, b, rt, _ = operations
    uid = await create(operations)
    gate = await security.open_gate(db, b, rt)
    case = await db.get(Incident, uid)
    previous = service.utc(case.changed)
    monkeypatch.setattr(service, "now", lambda: previous - timedelta(microseconds=1))
    with pytest.raises(HTTPException) as error:
        await service.change(gate, uid, Change(kind="ack", version=1, reason="test"), uuid4())
    assert error.value.status_code == 503
    await db.rollback()
    case = await db.get(Incident, uid)
    assert case.version == 1 and case.phase == "declared"
    assert await db.scalar(select(func.count()).select_from(Fact)) == 1


@pytest.mark.parametrize("kind", ["breaches", "findings", "dns", "exposure", "phishing"])
async def test_manual_declaration_and_loss_of_anchor(operations, kind):
    """Neither a technical result nor another job creates or closes a case."""
    from app.models.module import Module
    from celery import Celery
    from httpx import AsyncClient, ASGITransport
    from app.api.v1.routers.access import attach_access
    from app.api.v1.routers.operations import attach_operations
    from app.core.security import create_access_token

    db, b, rt, body = operations
    server = FastAPI()
    attach_access(server, Celery(broker="memory://"))
    server.state.evidence = rt
    attach_operations(server)
    token, _ = create_access_token({
        "sub": str(b.user_id), "family_id": str(b.family_id),
        "method": "password", "access_version": b.version,
    })
    name = "ops.example"
    obs = dict(observation_key="one", source="synthetic", subject=name,
               first_seen_at=now(), last_seen_at=now())
    if kind == "breaches":
        row = await db.get(Breach, body.signals[0].id)
        row.status = "resolved"
    else:
        if kind == "findings":
            db.add(Module(id="eo", label="EO", finding_kind="eo_test"))
            await db.flush()
        fields = {
            "findings": dict(module="eo", title="Synthetic", finding_kind="eo_test",
                             connector_name="fake", dedup_key="one", matched_asset=name,
                             payload={"job": "success"}),
            "dns": dict(**obs, observation_type="record", value=name),
            "phishing": dict(phishing_domain="lookalike.example", original_domain=name,
                             matched_asset=name, detection_source="local", status="taken_down"),
            "exposure": dict(**obs, module="exposure", matched_asset=name),
        }
        row = signals.MODELS[kind](**fields[kind])
        db.add(row)
    await db.commit()
    await db.refresh(row)
    original = {col.key: getattr(row, col.key) for col in row.__mapper__.column_attrs}
    async with AsyncClient(
        transport=ASGITransport(app=server), base_url="https://test.invalid/api/v1/operations/",
        headers={"Authorization": f"Bearer {token}"},
    ) as client:
        refs = (await client.post("signals", json={"kind": kind})).json()["items"]
        assert len(refs) == 1 and refs[0]["id"] == str(row.id)
        assert not await db.scalar(select(func.count()).select_from(Incident))
        data = body.model_dump(mode="json") | {"signals": refs}
        headers = {"Idempotency-Key": str(uuid4())}
        resp = await client.post("incidents", json=data, headers=headers)
        assert resp.status_code == 201, resp.text
        result = resp.json()
        assert result["phase"] == "declared"
        assert (await client.post("incidents", json=data, headers=headers)).json() == result
        conflict = await client.post(
            "incidents", json=data, headers={"Idempotency-Key": str(uuid4())}
        )
        assert conflict.status_code == 409
        assert result["id"] not in conflict.text
        assert (await client.post("queries", json={})).json()["total"] == 1
        await db.refresh(row)
        assert original == {key: getattr(row, key) for key in original}
        assert await db.scalar(select(func.count()).select_from(Fact)) == 1
        if kind == "phishing":
            db.add(signals.MODELS["exposure"](
                **obs, module="phishing", matched_asset="different.example", candidate_id=row.id
            ))
        elif kind == "dns":
            row.value = None
        elif kind == "findings":
            await db.delete(row)
        else:
            asset = await db.scalar(select(Asset).where(Asset.asset_value == name))
            previous = asset.id
            await db.delete(asset)
            await db.flush()
            substitute = Asset(asset_type="domain", asset_value=name, normalized_value=name)
            db.add(substitute)
            await db.flush()
            assert substitute.id != previous
            db.add(Permit(person=b.user_id, mode="legacy", employment=b.version,
                          asset=substitute.id, action="incidents.read"))
        await db.commit()
        assert (await client.get("incidents/" + result["id"])).status_code == 404
        for path in ("queries", "queue"):
            denial = await client.post(path, json={})
            assert denial.status_code == 200 and denial.json()["total"] == 0, path
        metrics = await client.post("metrics", json={})
        if kind in ("breaches", "exposure"):
            assert metrics.status_code == 403 and "values" not in metrics.json()
        else:
            assert metrics.json()["values"]["K01"] == 0
        assert (await client.post("incidents", json=data, headers=headers)).status_code == 404
        assert await db.scalar(select(func.count()).select_from(Fact)) == 1
        from app.models.audit import AuditLog

        assert await db.scalar(select(func.count()).select_from(AuditLog).where(
            AuditLog.action == "operation.denied", AuditLog.user_id == b.user_id
        )) >= 2

async def test_visible_metrics_reference_population(operations, monkeypatch):
    """Closed cohort plus a later cycle. Durations are prescribed in seconds."""
    from app.models.operations import Task
    db, b, rt, _ = operations
    g = await security.open_gate(db, b, rt)
    at = now()
    monkeypatch.setattr(reporting, "now", lambda: at)
    period = Query(start=at - timedelta(days=50), end=at, audience="technical")
    empty = (await reporting.metrics(g, period))["values"]
    assert empty["K01"] == 0 and empty["K09"]["fraction"]["value"] is None
    assert empty["K05"]["median"] is None and empty["K14"]["value"] is None
    await g.finish()
    uid = await create(operations)
    i = await db.get(Incident, uid)
    c = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    base = at - timedelta(days=40)
    i.created = c.opened = base
    i.ordinal = 2
    c.seen = base - timedelta(seconds=30)
    c.ack = base + timedelta(seconds=60)
    c.started = base + timedelta(seconds=121)
    c.first = base + timedelta(seconds=200)
    c.accepted = c.submitted = base + timedelta(seconds=250)
    c.ended = c.verified = base + timedelta(seconds=600)
    c.outcome, c.rejects = "verified", 1
    await db.flush()
    opened = at - timedelta(days=15)
    second = Cycle(id=uuid4(), incident=i.id, ordinal=2, opened=opened, peak=1)
    db.add(second)
    await db.flush()
    db.add(Task(cycle=second.id, required=True, code="review", due=at, owner=b.user_id))
    await db.commit()
    g = await security.open_gate(db, b, rt)
    report = await reporting.metrics(g, period)
    m = report["values"]
    assert set(m) == {f"K{n:02d}" for n in range(1, 15)}
    assert report["cohort"] == 2 and m["K01"] == 1
    assert m["K02"] == {"current": {2: 1}, "peak": {1: 1}}
    assert m["K03"]["cycle"]["p95"] == 15 * 86400
    assert m["K03"]["total"]["median"] == 40 * 86400
    for key, late in zip(("ack", "start", "fix", "verify"), (0, 1, 0, 1)):
        assert m["K04"][key]["ratio"] == {"n": late, "total": 1, "value": late}
    for value, expected in [(m["K05"], 60), (m["K06"], 121),
                            (m["K07"]["first"], 200), (m["K07"]["accepted"], 250)]:
        assert value == dict(n=1, p95=expected, median=expected, pending=1)
    assert m["K08"]["first"]["median"] == 400
    assert m["K08"]["accepted"]["p95"] == 350 and m["K08"]["rejected"] == 1
    assert m["K09"]["reopened"] == m["K09"]["fraction"]["value"] == 1
    assert m["K10"] == dict(my_cases=0, my_tasks=1, assigned_cases=0,
                            assigned_tasks=1, queue=1, task_queue=0)
    assert m["K11"][opened.date().isoformat()]["reopened"] == 1
    assert m["K11"][base.date().isoformat()]["declared"] == 1
    assert m["K11"][c.ended.date().isoformat()]["verified"] == 1
    assert m["K12"] == dict(active=0, expired=0)
    assert m["K13"] == dict(n=1, median=30, p95=30, unknown=1)
    assert m["K14"] == dict(n=1, total=2, value=0.5)
    period.audience = "management"
    assert "my_tasks" not in (await reporting.metrics(g, period))["values"]["K10"]
    await g.finish()


async def test_audit_savepoint_and_outer_cancellation(operations, monkeypatch):
    from app.core import audit
    from app.models.audit import AuditLog

    db, b, rt, body = operations
    published = []
    monkeypatch.setattr(audit, "_publish_audit_event", published.append)
    gate = await security.open_gate(db, b, rt)
    async with db.begin_nested():
        await service.declare(gate, body)
    assert not published
    assert await db.scalar(select(func.count()).select_from(Fact)) == 1
    await db.rollback()
    assert not published
    for table in (Fact, Incident, Intent):
        assert await db.scalar(select(func.count()).select_from(table)) == 0
    assert not await db.scalar(select(AuditLog.id).where(AuditLog.action == "operation.declare"))
    gate = await security.open_gate(db, b, rt)
    await security.event(db, "control", b.user_id, rt.installation)
    with pytest.raises(RuntimeError, match="cancel"):
        async with db.begin_nested():
            await service.declare(gate, body)
            raise RuntimeError("cancel")
    assert not published
    await gate.finish()
    assert len(published) == 1 and published[0]["action"] == "operation.control"
    assert not await db.scalar(select(Incident.id))
    assert not await db.scalar(select(AuditLog.id).where(AuditLog.action == "operation.declare"))


async def test_cursor_hidden_population_and_revoke(operations):
    from app.api.v1.routers.operations import _routes
    from fastapi import Request
    from sqlalchemy import update

    db, b, rt, body = operations
    first = await create(operations)
    row = Breach(source_id="local", breach_name="other", domain="ops.example",
                 title="hidden_marker", breach_date=date(2026, 1, 1), matched_domain="ops.example")
    db.add(row)
    await db.commit()
    gate = await security.open_gate(db, b, rt)
    ref = (await signals.signals(gate, "breaches", [row.id]))[row.id][0]
    second = await service.declare(
        gate, body.model_copy(update={"signals": [type(body.signals[0])(**ref)]})
    )
    await gate.finish()
    listing = next(r.endpoint for r in _routes(rt).routes if r.path.endswith("/queries"))
    request = Request({"type": "http", "path": "/queries", "headers": []})

    async def page(**fields):
        return await listing(db, b, Query(size=1, **fields), request)

    start = await page()
    assert start["total"] == 2 and start["cursor"]
    end = await page(cursor=start["cursor"])
    assert end["total"] == 2 and end["items"][0]["id"] == str(first)
    with pytest.raises(HTTPException):
        await page(cursor=start["cursor"], priority=1)
    await db.rollback()
    db.add(Scope(incident=UUID(second["id"]), asset=uuid4()))
    await db.commit()
    result = await page()
    assert result["total"] == 1 and result["items"] == end["items"]
    assert "hidden_marker" not in str(result)
    assert (await page(code=second["code"]))["total"] == 0
    with pytest.raises(HTTPException):
        await page(cursor=start["cursor"])
    await db.rollback()
    await db.execute(update(Permit).values(revoked=True))
    await db.commit()
    assert not (await page())["total"]


async def test_csv_limit_and_permission_change(operations):
    import csv
    import io
    from app.models.operations import Command
    from sqlalchemy import update

    db, b, rt, body = operations
    uid = await create(operations)
    c = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    t = service.utc(c.opened)
    query = Query(start=t - timedelta(days=2), end=t + timedelta(microseconds=1))
    base = dict(incident=uid, opened=t - timedelta(days=1), peak=2,
                ended=t, outcome="false_positive")
    db.add_all(Cycle(**base, ordinal=n) for n in range(2, 1001))
    await db.commit()
    gate = await security.open_gate(db, b, rt)
    rows = await reporting.export_rows(gate, query)
    raw = reporting.encode(rows)
    assert len(rows) == 1000 and len(raw) <= 2 * 1024 * 1024
    assert len(list(csv.DictReader(io.StringIO(raw.decode())))) == 1000
    assert not any(key in rows[0] for key in ("note", "owner", "proof", "payload"))
    for word in (" =A1", " -x", "+A", "@X", "a\nB", "a\rB"):
        with pytest.raises(HTTPException):
            reporting.encode([{"code": word}])
    assert next(csv.DictReader(io.StringIO(reporting.encode([{"code": "Тест, запись"}]).decode())))["code"] == "Тест, запись"
    await gate.finish()
    key = uuid4()
    preview = await commands.preview(
        await security.open_gate(db, b, rt),
        Plan(kind="csv", reason="manual", query=query), key, "exports",
    )
    apply = Apply(ref=preview["ref"], digest=preview["digest"])
    await db.execute(update(Permit).where(Permit.action == "incidents.export").values(revoked=True))
    await db.commit()
    with pytest.raises(HTTPException):
        await commands.apply(await security.open_gate(db, b, rt), apply, None, key, "exports")
    await db.rollback()
    assert not (await db.get(Command, apply.ref)).result
    await db.execute(update(Permit).values(revoked=False))
    db.add(Cycle(**base, ordinal=1001))
    await db.commit()
    with pytest.raises(HTTPException) as exc:
        await reporting.export_rows(await security.open_gate(db, b, rt), query)
    assert exc.value.status_code == 422


async def test_false_positive_is_distinct_and_reopen_keeps_history(
    operations, test_inactive_admin
):
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.session_policy import Factor, Limits
    from app.models.audit import AuditLog
    from app.models.operations import Link
    from app.models.session_policy import FamilyAssurance
    from app.models.token import RefreshTokenFamily
    from app.services.family_assurance import encode_limits
    from app.services.session_receipts import issue_local_receipt
    from app.services.legacy_effects import legacy_target
    from app.services.access_sessions import SessionBinding

    db, b, rt, body = operations
    uid = await create(operations)
    gate = await security.open_gate(db, b, rt)
    await service.change(gate, uid, Change(kind="propose", version=1,
                         reason="incorrect", outcome="false_positive"), uuid4())
    await gate.finish()
    action = Plan(kind="accept_false_positive", reason="manual",
                  targets=[Target(id=uid, version=2)])
    with pytest.raises(HTTPException):
        await commands.execute(await security.open_gate(db, b, rt),
                               await db.get(Incident, uid),
                               await db.scalar(select(Cycle).where(Cycle.incident == uid)),
                               action, now())
    await db.rollback()
    await db.refresh(test_inactive_admin)
    verifier = test_inactive_admin
    verifier.is_active = True
    verifier.totp_enabled_at = now()
    secret = totp.generate_secret()
    verifier.totp_secret = encrypt_value(secret)
    second = SessionBinding(
        verifier.id, uuid4(), verifier.access_version, "password", b.expires
    )
    db.add(RefreshTokenFamily(family_id=second.family_id, user_id=second.user_id))
    asset = await db.scalar(select(Scope.asset).where(Scope.incident == uid))
    for permit_name in ["read", "verify", "coordinate"]:
        db.add(
            Permit(
                person=second.user_id,
                mode="legacy",
                employment=second.version,
                action="incidents." + permit_name,
                asset=asset,
            )
        )
    await db.flush()
    db.add(
        FamilyAssurance(
            family_id=second.family_id,
            installation_id=rt.installation,
            method="password",
            authenticated_at=now(),
            last_activity=now(),
            access_version=second.version,
            factor=Factor.LOCAL_TOTP.value,
            verified_at=now(),
            floor=encode_limits(
                Limits(
                    15, 8, 5, frozenset({Factor.LOCAL_TOTP}), frozenset({"sensitive"})
                )
            ),
        )
    )
    await db.commit()
    key = uuid4()
    gate = await security.open_gate(db, second, rt)
    preview = await commands.preview(gate, action, key, "decisions")
    proof = Apply(ref=preview["ref"], digest=preview["digest"])
    token, _ = await issue_local_receipt(
        db,
        second,
        "sensitive",
        legacy_target(proof.digest),
        "TestPass123!",
        totp.code_at(secret, totp.current_step()),
    )
    with pytest.raises(HTTPException):
        await commands.apply(
            await security.open_gate(db, b, rt), proof, token, key, "decisions"
        )
    await db.rollback()
    await commands.apply(
        await security.open_gate(db, second, rt), proof, token, key, "decisions"
    )
    i = await db.get(Incident, uid)
    c = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    assert i.phase == "closed" and c.outcome == "false_positive"
    assert not c.verified and not c.accepted
    assert not await db.scalar(select(AuditLog.id).where(AuditLog.action == "operation.close"))
    assert not await db.scalar(select(Link.id).where(Link.incident == uid, Link.active))
    gate = await security.open_gate(db, b, rt)
    m = (await reporting.metrics(gate, Query()))["values"]
    assert m["K01"] == m["K08"]["first"]["n"] == 0
    assert sum(day["false_positive"] for day in m["K11"].values()) == 1
    await gate.finish()
    first_end = c.ended
    for kind in ("archive", "unarchive", "reopen"):
        gate = await security.open_gate(db, second, rt)
        plan = Plan(kind=kind, reason="corrected", targets=[Target(id=uid, version=i.version)])
        ((i, current),) = await service.rows(gate, plan.targets, "coordinate")
        await commands.execute(gate, i, current, plan, now())
        await gate.finish()
        with pytest.raises(HTTPException) as stale:
            await service.rows(await security.open_gate(db, second, rt), plan.targets)
        assert stale.value.status_code == 412
        await db.rollback()
        i = await db.get(Incident, uid)
    assert i.ordinal == 2 and not i.archived and i.phase == "declared"
    await db.refresh(c)
    assert c.outcome == "false_positive" and service.utc(c.ended) == service.utc(first_end)
    assert await db.scalar(select(func.count()).select_from(Cycle)) == 2


async def test_historical_exception_only_after_grace(operations, harness):
    from app.models.installation_license import InstallationLicense
    from app.api.v1.routers.operations import _routes

    db, b, rt, _ = operations
    await create(operations)
    claims = harness.license.current(await db.get(InstallationLicense, 1))
    status = next(r.endpoint for r in _routes(rt).routes if r.path.endswith("/status"))
    harness.now = claims.start - timedelta(microseconds=1)
    before = await status(db, b)
    assert not before["available"] and not before["actions"]
    with pytest.raises(HTTPException) as denied:
        await security.open_gate(db, b, rt, read=True)
    assert denied.value.status_code == 403
    await db.rollback()

    for tick in (claims.start, claims.end, claims.grace_end - timedelta(microseconds=1)):
        harness.now = tick
        current = await status(db, b)
        assert current["available"] and "work" in current["actions"]
    harness.now = claims.grace_end
    expired = await status(db, b)
    assert not expired["available"] and expired["actions"] == ["read"]
    g = await security.open_gate(db, b, rt, read=True)
    assert g.assets()
    await g.finish()
    with pytest.raises(HTTPException):
        await security.open_gate(db, b, rt)
    await db.rollback()


async def test_read_window_respects_live_projection_and_moving_boundaries(operations):
    """A repeated authorized read must observe raw changes and expiry."""
    from sqlalchemy import text
    from fastapi import Request
    from app.api.v1.routers.operations import _routes
    from app.services.operations.read_window import lookup

    db, binding, rt, _ = operations
    uid = await create(operations)
    endpoints = {r.path.rsplit("/", 1)[-1]: r.endpoint for r in _routes(rt).routes}

    async def check(n):
        for name in ("queries", "queue"):
            data = await endpoints[name](
                db, binding, Query(), Request({"type": "http", "path": "/" + name, "headers": []})
            )
            assert data["total"] == len(data["items"]) == n
            assert not n or data["items"][0]["id"] == str(uid)
        data = await endpoints["metrics"](db, binding, Query())
        assert data["cohort"] == data["values"]["K01"] == n

    await check(1)
    g = await security.open_gate(db, binding, rt, actions=("read",), read=True)
    at = now()
    first = await lookup(g, Query(), "registry", at)
    if db.get_bind().dialect.name == "postgresql":
        assert first and first.hit and first.hit["total"] == 1
        first.hit["items"].clear()
        assert (await lookup(g, Query(), "registry", at)).hit["items"]
        assert not (await lookup(g, Query(), "registry", at + timedelta(seconds=31))).hit
        assert not (await lookup(g, Query(), "registry", at - timedelta(seconds=30))).hit
        assert not (await lookup(g, Query(audience="technical"), "registry", at)).hit
        assert not (await lookup(g, Query(), "queue", at)).hit
        g.rights["read"].clear()
        assert not (await lookup(g, Query(), "registry", at)).hit
    else:
        assert first is None
    await g.finish()
    await check(1)
    await db.execute(text("UPDATE ops_link SET missing = true"))
    await db.rollback()
    await check(1)
    await db.execute(text("UPDATE drp_breaches SET matched_domain='changed.invalid'"))
    await db.commit()
    await check(0)
    await db.execute(text("UPDATE drp_breaches SET matched_domain='ops.example'"))
    await db.commit()
    await check(1)
    await db.execute(text("DELETE FROM ops_scope"))
    await db.commit()
    await check(0)


@pytest.mark.parametrize("seconds", [2, 6])
async def test_rolling_panel_does_not_reuse_crossing_bucket(operations, monkeypatch, seconds):
    db, binding, rt, _ = operations
    uid = await create(operations)
    cycle = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    instant = now()
    cycle.opened = instant - timedelta(days=30) + timedelta(seconds=seconds)
    await db.commit()
    gate = await security.open_gate(db, binding, rt)
    monkeypatch.setattr(reporting, "now", lambda: instant)
    assert (await reporting.metrics(gate, Query()))["cohort"] == 1
    instant += timedelta(seconds=seconds)
    assert (await reporting.metrics(gate, Query()))["cohort"] == 1
    instant += timedelta(microseconds=1)
    assert (await reporting.metrics(gate, Query()))["cohort"] == 0
    await gate.finish()


async def test_invalid_transitions_and_note_boundaries_over_http(operations):
    from celery import Celery
    from httpx import AsyncClient, ASGITransport
    from app.api.v1.routers.access import attach_access
    from app.api.v1.routers.operations import attach_operations
    from app.core.security import create_access_token
    from sqlalchemy import update

    db, b, rt, body = operations
    api = FastAPI()
    attach_access(api, Celery(broker="memory://"))
    api.state.evidence = rt
    attach_operations(api)
    token, _ = create_access_token(
        {
            "sub": str(b.user_id),
            "family_id": str(b.family_id),
            "method": "password",
            "access_version": b.version,
        }
    )
    async with AsyncClient(
        transport=ASGITransport(app=api),
        base_url="https://test.invalid/api/v1/operations/",
        headers={"Authorization": f"Bearer {token}"},
    ) as client:
        status = await client.get("status")
        assert status.status_code == 200 and "read" in status.json()["actions"]
        headers = {"Idempotency-Key": str(uuid4())}
        data = body.model_dump(mode="json")
        resp = await client.post("incidents", json=data, headers=headers)
        assert resp.status_code == 201, resp.text
        uid = resp.json()["id"]
        assert (
            await client.post("incidents", json=data, headers=headers)
        ).json() == resp.json()
        for name in ("queries", "queue", "reports", "metrics"):
            r = await client.post(name, json={})
            assert r.status_code == 200 and "no-store" in r.headers["Cache-Control"]
            if "values" in r.json():
                assert set(r.json()["values"]) == {f"K{k:02d}" for k in range(1, 15)}
            else:
                assert r.json()["total"] == 1
        detail = await client.get("incidents/" + uid)
        assert detail.status_code == 200 and detail.headers["ETag"] == '"1"'
        assert (await client.post("incidents/" + uid + "/timeline", json={})).json()[
            "items"
        ][0]["seq"] == 1
        version = 1

        async def act(kind, task=None, *, reject=False, **params):
            nonlocal version
            suffix = f"tasks/{task}/commands" if task else "tasks" if kind == "create" else "commands"
            response = await client.post(
                f"incidents/{uid}/{suffix}",
                headers={"If-Match": f'"{version}"', "Idempotency-Key": str(uuid4())},
                json={"version": version, "kind": kind, "reason": "review", **params},
            )
            if reject:
                assert response.status_code == 409
                assert (await client.get(f"incidents/{uid}")).headers["ETag"] == f'"{version}"'
                return None
            assert response.status_code == (201 if kind == "create" else 200), response.text
            version += 1
            assert response.json()["version"] == version
            return response.json()["task"]

        async def unchanged(kind, **params):
            before = [
                await db.scalar(select(func.count()).select_from(model))
                for model in (Fact, Intent)
            ]
            await db.commit()
            await act(kind, reject=True, **params)
            assert before == [
                await db.scalar(select(func.count()).select_from(model))
                for model in (Fact, Intent)
            ]
            await db.commit()

        await unchanged("start")
        await act("ack")
        await unchanged("ack")
        await unchanged("submit", proof=str(uuid4()))
        await act("start")
        deadline = (now() + timedelta(hours=1)).isoformat()
        for kind in ["wait", "pause"]:
            await act(kind, next_check=deadline)
            await unchanged("start")
            await unchanged("submit", proof=str(uuid4()))
            await act("resume")
        await unchanged("resume")
        optional = await act("create", due=deadline, required=False)
        await act("take", optional, task_version=1)
        await act("block", optional, task_version=2, next_check=deadline)
        await act("take", optional, task_version=3)
        await act("cancel", optional, task_version=4)
        await act("take", optional, task_version=5, reject=True)
        marker = "PRIVATE OPERATIONS NOTE 482"
        for unsafe in ("<b>unsafe</b>", "https://example.invalid/private"):
            result = await client.post(
                f"incidents/{uid}/commands",
                headers={"If-Match": f'"{version}"', "Idempotency-Key": str(uuid4())},
                json=dict(version=version, kind="comment", note=unsafe, reason="review"),
            )
            assert result.status_code == 422 and unsafe not in result.text
        assert await db.scalar(select(Permit.id).where(Permit.action == "incidents.sensitive")) is None
        db.add(Permit(person=b.user_id, mode="legacy", employment=b.version,
                      asset=await db.scalar(select(Scope.asset)), action="incidents.sensitive"))
        await db.commit()
        await act("comment", note=marker)
        path = f"incidents/{uid}/timeline"
        view = f"incidents/{uid}?include_timeline=true"
        joined = await client.get(view)
        assert joined.status_code == 200
        assert joined.json()["timeline"] == (await client.post(path, json={})).json()
        assert "timeline" not in (await client.get(f"incidents/{uid}")).json()
        assert marker in joined.text
        assert marker in (await client.post(path, json={})).text
        await db.execute(update(Permit).where(Permit.action == "incidents.sensitive").values(revoked=True))
        await db.commit()
        masked = await client.get(view)
        assert masked.status_code == 200 and marker not in masked.text
        assert masked.json()["timeline"] == (await client.post(path, json={})).json()
        assert marker not in (await client.post(path, json={})).text
        for name in ("queries", "queue", "reports"):
            assert marker not in (await client.post(name, json={})).text
        from app.models.audit import AuditLog
        from app.services.evidence import delivery
        audit = list(await db.scalars(select(AuditLog)))
        assert marker not in str([(row.details, row.context) for row in audit])
        assert all(marker.encode() not in delivery.frame(rt, row) for row in audit)
        await db.commit()


async def test_breach_both_anchors_and_live_domain(operations):
    """A missing or conflicting second identity cannot be counted or replayed."""
    db, b, rt, body = operations
    source = await db.get(Breach, body.signals[0].id)
    source.matched_email = "person@ops.example"
    address = Asset(id=uuid4(), asset_type="email_account",
                    asset_value=source.matched_email, normalized_value=source.matched_email,
                    created_at=now()-timedelta(days=3), updated_at=now()-timedelta(days=2))
    db.add(address)
    await db.commit()
    gate = await security.open_gate(db, b, rt)
    assert not await signals.signals(gate, "breaches")
    await gate.finish()
    for action in ["read", "create", "metrics"]:
        db.add(Permit(person=b.user_id, mode="legacy", employment=b.version,
                      asset=address.id, action="incidents." + action))
    await db.commit()
    gate = await security.open_gate(db, b, rt)
    exposed = await signals.signals(gate, "breaches")
    assert len(exposed[source.id][1]) == 2
    ref = type(body.signals[0])(**exposed[source.id][0])
    case = await service.declare(gate, body.model_copy(update={"signals": [ref]}))
    await gate.finish()
    for domain, expected in [("ops.example",1), ("other.example",0), ("ops.example",1)]:
        source.matched_domain = domain
        await db.commit()
        gate = await security.open_gate(db, b, rt, read=True)
        assert (await reporting.metrics(gate, Query()))["cohort"] == expected
        assert bool(await db.scalar(select(Incident.id).where(signals.visible(gate)))) == bool(expected)
        await gate.finish()
    await db.delete(address)
    await db.commit()
    gate = await security.open_gate(db, b, rt, read=True)
    assert not (await reporting.metrics(gate, Query()))["cohort"]
    assert not await db.scalar(select(Incident.id).where(signals.collection_visible(gate)))
    assert await db.get(Incident, UUID(case["id"]))
    await gate.finish()


async def test_versioned_sla_publication_retains_closed_goals(operations, test_inactive_admin):
    from app.services.operations.workflow import tighten
    from app.core.session_policy import utc

    db, b, rt, _ = operations
    uid = await create(operations)
    old = await db.scalar(select(Cycle).where(Cycle.incident == uid))
    saved = list(old.limits)
    old.ack = now()
    old_due = utc(old.opened) + timedelta(seconds=saved[0])
    test_inactive_admin.is_active = True
    await db.commit()
    gate = await security.open_gate(db, b, rt, control=True)
    action = Plan(kind="sla_version", reason="fresh", levels=[[60, 90, 300, 180]] * 4,
                  coordinators=[b.user_id, test_inactive_admin.id])
    await commands.check_plan(gate, action)
    await commands.control(gate, action, now())
    await gate.finish()
    levels = list(await db.scalars(select(Policy).order_by(Policy.version)))
    assert len(levels) == 2 and levels[1].version > levels[0].version
    assert old.policy == levels[0].id and old.limits == saved
    tighten(old, [30, 90, 300, 180])
    assert old.limits == [saved[0], 90, 300, 180]
    tighten(old, [120, 150, 900, 300])
    assert old.limits == [saved[0], 90, 300, 180] and old.original == saved
    assert utc(old.opened) + timedelta(seconds=old.limits[0]) == old_due
    await db.rollback()
