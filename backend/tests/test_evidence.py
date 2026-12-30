"""Isolated evidence lifecycle, real signed claims and local TOTP receipts."""

import io
import json
from base64 import b64encode
from datetime import timedelta
from uuid import UUID, uuid4
from zipfile import ZipFile
import pytest
from fastapi import HTTPException, FastAPI
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from sqlalchemy import select, func
from app.core import totp
from app.core.crypto import encrypt_value
from app.core.audit import AUDIT_ALLOWED_ACTIONS, AuditLogger
from app.core.audit_semantics import classify, result_expression, envelope
from app.models.access import AccessPolicy
from app.models.token import RefreshTokenFamily
from app.models.session_policy import FamilyAssurance
from app.models.audit import AuditLog
from app.models.evidence import Bundle, Delivery, Hold, Disposal, now
from app.services.access_sessions import SessionBinding
from app.services.identity import installation
from app.services.legacy_effects import legacy_target
from app.services.session_receipts import issue_local_receipt
from app.services.evidence import control as c, archive, packages, delivery
from app.services.evidence.retention import prune
from app.licensing.service import LicenseService
from tests import test_access_management

harness = test_access_management.harness


@pytest.fixture
async def ready(harness, monkeypatch, test_admin, tmp_path):
    anchor = tmp_path / "anchor.pem"
    anchor.write_text("synthetic-test")
    await harness.activate()
    monkeypatch.setattr(
        c,
        "LicenseService",
        lambda db: LicenseService(db, harness.license.keys, lambda: harness.now),
    )
    db = harness.db
    iid = UUID((await installation(db)).deployment_id)
    custodian = Key.generate()
    rt = c.Runtime(
        iid,
        uuid4(),
        Key.generate(),
        custodian.public_key(),
        {
            "internal": c.Destination(
                "synthetic.invalid", "192.0.2.20", 6514, str(anchor)
            )
        },
    )
    family = uuid4()
    secret = totp.generate_secret()
    test_admin.totp_enabled_at = now()
    test_admin.totp_secret = encrypt_value(secret)
    policy = await db.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    db.add(RefreshTokenFamily(family_id=family, user_id=test_admin.id))
    await db.flush()
    db.add(
        FamilyAssurance(
            family_id=family,
            installation_id=iid,
            method="password",
            authenticated_at=now(),
            last_activity=now(),
            access_version=test_admin.access_version,
        )
    )
    await db.commit()
    binding = SessionBinding(
        test_admin.id,
        family,
        test_admin.access_version,
        "password",
        int(now().timestamp()) + 300,
    )
    first = totp.current_step()

    async def approve(cmd, step=0):
        preview = await c.preview(db, binding, rt, cmd)
        proof = c.Apply(preview_ref=preview["preview_ref"], digest=preview["digest"])
        monkeypatch.setattr(totp, "current_step", lambda at=None: first + step)
        token, _ = await issue_local_receipt(
            db,
            binding,
            "policy",
            legacy_target(proof.digest),
            "TestPass123!",
            totp.code_at(secret, first + step),
        )
        return proof, token

    return db, binding, rt, approve, custodian


async def test_expression_matches_catalog(db_session):
    rows = []
    for action in [*sorted(AUDIT_ALLOWED_ACTIONS), "unknown.event"]:
        for detail in (
            [{}, {"outcome": "ok"}, {"outcome": "refused"}]
            if action == "scim.directory"
            else [{}]
        ):
            rows.append(
                AuditLog(action=action, ip_address="", timestamp=now(), details=detail)
            )
    db_session.add_all(rows)
    await db_session.flush()
    result = dict(
        (await db_session.execute(select(AuditLog.id, result_expression()))).all()
    )
    assert all(result[r.id] == classify(r.action, r.details) for r in rows)
    assert classify("authz.denied", {}) == "denied"
    assert classify("auth.password.change_failed", {}) == "failed"


def test_closed_and_strict():
    from app.api.v1.routers.evidence import attach_evidence
    from app.main import app

    rt = c.Runtime(uuid4(), uuid4(), Key.generate(), Key.generate().public_key())
    assert not any("/audit/evidence" in url for url in app.openapi()["paths"])
    isolated = FastAPI()
    with pytest.raises(RuntimeError):
        attach_evidence(isolated, rt)
    isolated.state.access_queue = object()
    attach_evidence(isolated, rt)
    assert len(isolated.openapi()["paths"]) == 16
    for data in [
        {"kind": "hold"},
        {"kind": "resume", "target": uuid4()},
        {"kind": "destination", "destination": "http://example.invalid"},
        {
            "kind": "case",
            "selector": {"start": now(), "end": now() + timedelta(days=35)},
        },
    ]:
        with pytest.raises(ValueError):
            c.Command.model_validate(data)


def sample(at):
    fields = {"opaque": "NEVER_EXPORT", "target_id": str(uuid4())}
    return AuditLog(
        id=uuid4(),
        action="authz.denied",
        timestamp=at,
        ip_address="192.0.2.1",
        details=fields,
        **envelope("authz.denied", fields, uuid4(), True),
    )


async def test_case_and_single_download(ready):
    db, b, rt, approve, _ = ready
    row = sample(now())
    db.add(row)
    await db.commit()
    case = c.Command(
        kind="case",
        selector=c.Selector(
            start=now() - timedelta(hours=1), end=now(), outcome="denied"
        ),
    )
    body, proof = await approve(case)
    result = await c.apply(db, b, rt, body, proof, expected="case")
    assert result["state"] == "queued"
    assert (await c.apply(db, b, rt, body, proof, expected="case"))["replay"]
    await archive.publish(db, rt, body.preview_ref)
    download, token = await approve(
        c.Command(kind="download", target=body.preview_ref), 1
    )
    payload = await c.apply(db, b, rt, download, token, expected="download")
    assert (
        isinstance(payload, bytes)
        and b"NEVER_EXPORT" not in payload
        and str(row.id).encode() not in payload
    )
    assert packages.verify(payload, rt.trusted)["count"] == 1
    with pytest.raises(HTTPException):
        await c.apply(db, b, rt, download, token, expected="download")
    with pytest.raises(ValueError):
        packages.verify(payload, (Key.generate().public_key(),))
    buf = io.BytesIO(payload)
    with ZipFile(buf, "a") as z:
        z.writestr("../extra", "unexpected")
    with pytest.raises(ValueError):
        packages.verify(buf.getvalue(), rt.trusted)
    damaged = payload.replace(b"denied", b"changed", 1)
    with pytest.raises(ValueError):
        packages.verify(damaged, rt.trusted)


async def test_holds_and_transaction(ready):
    db, b, rt, approve, _ = ready
    old = now() - timedelta(days=400)
    row = sample(old)
    other = sample(old - timedelta(days=5))
    db.add_all([row, other])
    await db.commit()
    cmd = c.Command(
        kind="hold",
        selector=c.Selector(
            start=old - timedelta(hours=1), end=old + timedelta(hours=1)
        ),
    )
    body, token = await approve(cmd)
    await c.apply(db, b, rt, body, token, expected="control")
    rid = row.id
    assert await prune(db, now() - timedelta(days=365), 500) == 1
    await db.rollback()
    assert await db.scalar(select(func.count()).select_from(Disposal)) == 0
    assert await prune(db, now() - timedelta(days=365), 500) == 1
    await db.commit()
    assert await db.get(AuditLog, rid, populate_existing=True)
    assert await db.scalar(select(Disposal.count)) == 1
    release = c.Command(kind="release", target=body.preview_ref)
    first, token = await approve(release, 1)
    assert (await c.apply(db, b, rt, first, token, expected="control"))[
        "state"
    ] == "second_admin_required"
    assert not (await db.get(Hold, body.preview_ref)).released


async def test_fencing_and_minimal_wire(ready):
    db, b, rt, _, _ = ready
    scope = await c.locked(db, rt)
    scope.since = now() - timedelta(seconds=3)
    scope.destination = rt.destinations["internal"].pin(
        "internal", (await installation(db)).version
    )
    scope.paused = False
    db.add(sample(now()))
    await db.commit()
    batch = await delivery.reserve(db, rt)
    assert batch and await delivery.permitted(db, rt, batch)
    for packet in batch.frames.values():
        length, msg = packet.split(b" ", 1)
        assert int(length) == len(msg) and msg.startswith(b"<134>1 ")
        assert b"NEVER_EXPORT" not in msg
    for item in await db.scalars(select(Delivery)):
        item.available = now() - timedelta(seconds=1)
    await db.commit()
    second = await delivery.reserve(db, rt)
    assert await delivery.finish(db, rt, batch, "transport_written") == 0
    assert await delivery.finish(db, rt, second, "trust") > 0
    assert (await c.status(db, b, rt))["paused"]
    assert not await delivery.reserve(db, rt)


async def test_custody_and_restore(ready):
    db, b, rt, _, custodian = ready
    s = await c.locked(db, rt)
    s.archive = True
    await db.commit()
    ref = await archive.seal(db, rt)
    assert ref and await archive.seal(db, rt) == ref
    bundle = await db.get(Bundle, ref)
    msg = c.canonical(
        dict(
            kind="checkpoint",
            epoch=str(rt.epoch),
            installation=str(rt.installation),
            bundle=str(ref),
            number=1,
            previous=None,
            sha256=bundle.digest,
        )
    )
    cmd = c.Command(
        kind="checkpoint",
        statement=json.dumps(
            {
                "payload": b64encode(msg).decode(),
                "signature": b64encode(custodian.sign(msg)).decode(),
            }
        ),
    )
    await archive.accept(db, s, rt, cmd)
    await db.commit()
    assert s.number == 1
    new = c.Runtime(rt.installation, uuid4(), Key.generate(), rt.custodian)
    await archive.freeze(db, new)
    with pytest.raises(HTTPException):
        await c.locked(db, rt)
    assert await prune(db, now(), 500) == 0
    assert (await c.status(db, b, new))["frozen"]


async def test_missing_mandatory_row_rolls_back(db_session, monkeypatch):
    from app.core import audit

    async def unavailable(*args, **kwargs):
        raise RuntimeError("synthetic storage failure")

    monkeypatch.setattr(audit, "_persist_audit_row", unavailable)
    db_session.add(sample(now()))
    with pytest.raises(audit.AuditPersistenceError):
        await AuditLogger.emit(
            db_session,
            action="evidence.applied",
            ip_address=None,
            user_id=None,
            details={},
            require_persistence=True,
            commit=False,
        )
    assert not await db_session.scalar(
        select(AuditLog.id).where(AuditLog.action == "authz.denied")
    )


async def test_log_publication_follows_root_commit(db_session, monkeypatch):
    from app.core import audit

    db = db_session
    messages = []
    monkeypatch.setattr(audit, "_publish_audit_event", messages.append)

    async def log():
        await AuditLogger.emit(
            db,
            user_id=None,
            ip_address=None,
            action="authz.denied",
            details={
                "outer": {
                    "token": "SYNTHETIC_MARK",
                    "password": "SYNTHETIC_MARK",
                    "receipt": "SYNTHETIC_MARK",
                }
            },
            commit=False,
            require_persistence=True,
        )

    await log()
    async with db.begin_nested():
        await log()
    assert not messages
    await db.rollback()
    await db.commit()
    assert not messages
    await log()
    with pytest.raises(RuntimeError):
        async with db.begin_nested():
            await log()
            raise RuntimeError
    await db.commit()
    assert len(messages) == 1 and "SYNTHETIC_MARK" not in json.dumps(messages)
    assert len(messages[0]) == 5


async def test_package_interval_and_exact_inventory(ready):
    db, b, rt, _, _ = ready
    payload = packages.make(rt, uuid4(), [sample(now())])
    with pytest.raises(ValueError):
        packages.verify(payload + b"suffix", rt.trusted)
    with pytest.raises(ValueError):
        packages.verify(payload, rt.trusted, valid_until=now() - timedelta(days=2))
    other = c.Runtime(
        rt.installation,
        rt.epoch,
        Key.generate(),
        rt.custodian,
        previous_keys=rt.trusted,
    )
    assert (
        packages.verify(payload, other.trusted, valid_from=now() - timedelta(hours=1))[
            "count"
        ]
        == 1
    )
    with ZipFile(io.BytesIO(payload)) as z:
        assert set(z.namelist()) == packages.NAMES
        assert b"denied" in z.read("timeline.csv")
        assert b"Partial coverage" in z.read("index.txt")
        assert b"NEVER_EXPORT" not in payload


async def test_restore_independent_late_hold_and_missing_part(ready):
    db, b, rt, _, key = ready
    s = await c.locked(db, rt)
    s.archive = True
    await db.commit()
    await archive.seal(db, rt)
    current = c.Runtime(
        rt.installation, uuid4(), Key.generate(), rt.custodian, previous_keys=rt.trusted
    )
    await archive.freeze(db, current)
    hold = uuid4()
    start = now() - timedelta(days=2)
    inventory = await archive.validate_inventory(db, current)
    state = dict(
        kind="reconcile",
        installation=str(rt.installation),
        epoch=str(current.epoch),
        revision=s.revision,
        complete=True,
        rights_reconciled=True,
        freeze_closed=True,
        holds=[],
        periods={},
        previous=None,
        inventory=inventory,
        freeze_inventory=inventory,
        protection_digest=await archive.protection_digest(db, s),
        total=2,
        parts=[1, 2],
        late_periods={"identity": 0},
        late_holds=[
            dict(
                id=str(hold),
                start=start.isoformat(),
                end=now().isoformat(),
                category=None,
            )
        ],
    )

    def stmt(**changes):
        msg = c.canonical({**state, **changes})
        return c.Command(
            kind="reconcile",
            statement=json.dumps(
                dict(
                    payload=b64encode(msg).decode(),
                    signature=b64encode(key.sign(msg)).decode(),
                )
            ),
        )

    for diff in (
        {"parts": [1]},
        {"parts": [2, 1]},
        {"freeze_inventory": "wrong"},
        {"freeze_closed": False},
        {"complete": False},
        {"installation": str(uuid4())},
        {"rights_reconciled": False},
        {"protection_digest": "wrong"},
    ):
        with pytest.raises(HTTPException):
            await archive.accept(db, s, current, stmt(**diff))
        assert s.frozen
    await archive.accept(db, s, current, stmt())
    await db.commit()
    assert not s.frozen and s.paused and s.periods["identity"] == 0
    assert not (await db.get(Hold, hold)).released


async def test_target_binding_and_capacity(ready, monkeypatch):
    db, b, rt, _, _ = ready
    scope = await c.locked(db, rt)
    v = (await installation(db)).version
    d = rt.destinations["internal"]
    scope.destination = d.pin("internal", v)
    scope.since = now() - timedelta(seconds=1)
    scope.paused = False
    db.add(sample(now()))
    await db.commit()
    assert not rt.channel(scope.destination, v + 1)
    changed = c.Runtime(
        rt.installation,
        rt.epoch,
        rt.signing_key,
        rt.custodian,
        {"internal": c.Destination(d.host, d.address, 1514, d.ca_file)},
    )
    assert not await delivery.reserve(db, changed) and scope.paused
    scope.paused = False
    await db.commit()
    monkeypatch.setattr(delivery, "BYTES", 2)
    assert not await delivery.reserve(db, rt)
    assert scope.gap and scope.paused
    assert (await db.scalar(select(func.count()).select_from(AuditLog))) > 0


async def test_pagination_immutable_and_foreign_proof(ready):
    db, b, rt, approve, _ = ready
    at = now() - timedelta(seconds=1)
    rows = [sample(at) for i in range(125)]
    db.add_all(rows)
    await db.commit()
    cmd = c.Command(
        kind="query", selector=c.Selector(start=at, end=now(), action="authz.denied")
    )
    body, token = await approve(cmd)
    with pytest.raises(HTTPException):
        await c.apply(db, b, rt, body, token, expected="case")
    await c.apply(db, b, rt, body, token, expected="query")
    first = await c.page(db, b, rt, body.preview_ref, None)
    db.add(sample(at))
    await db.commit()
    second = await c.page(db, b, rt, body.preview_ref, first["next"])
    assert (
        len(first["rows"]) == 100 and len(second["rows"]) == 25 and not second["next"]
    )
    assert {r["event"] for r in first["rows"] + second["rows"]} == {
        str(row.id) for row in rows
    }
    with pytest.raises(HTTPException):
        await c.page(db, b, rt, body.preview_ref, uuid4())


async def test_two_person_release(ready, test_admin, monkeypatch):
    from app.models.user import User

    db, b, rt, approve, _ = ready
    at = now()
    body, token = await approve(
        c.Command(
            kind="hold", selector=c.Selector(start=at - timedelta(days=1), end=at)
        )
    )
    await c.apply(db, b, rt, body, token, expected="control")
    cmd = c.Command(kind="release", target=body.preview_ref)
    first, t = await approve(cmd, 1)
    assert (await c.apply(db, b, rt, first, t, expected="control"))[
        "state"
    ] == "second_admin_required"
    secret = totp.generate_secret()
    actor = User(
        id=uuid4(),
        email="second@example.invalid",
        role=test_admin.role,
        password_hash=test_admin.password_hash,
        totp_secret=encrypt_value(secret),
        totp_enabled_at=now(),
        is_active=True,
        local_recovery_ready=True,
    )
    db.add(actor)
    await db.flush()
    fid = uuid4()
    db.add(RefreshTokenFamily(family_id=fid, user_id=actor.id))
    await db.flush()
    db.add(
        FamilyAssurance(
            family_id=fid,
            installation_id=rt.installation,
            method="password",
            authenticated_at=at,
            last_activity=at,
            access_version=actor.access_version,
        )
    )
    await db.commit()
    b2 = SessionBinding(actor.id, fid, actor.access_version, "password", b.expires)
    p = await c.preview(db, b2, rt, cmd)
    second = c.Apply(preview_ref=p["preview_ref"], digest=p["digest"])
    t2, _ = await issue_local_receipt(
        db,
        b2,
        "policy",
        legacy_target(second.digest),
        "TestPass123!",
        totp.code_at(secret, totp.current_step()),
    )
    assert (await c.apply(db, b2, rt, second, t2, expected="control"))[
        "state"
    ] == "applied"
    assert (await db.get(Hold, body.preview_ref)).released


async def test_community_filters_and_service_collision(
    db_session, client, auth_headers_admin, test_admin
):
    from app.core.audit_semantics import service_actor

    token = service_actor.set(test_admin.id)
    try:
        await AuditLogger.emit(
            db_session,
            user_id=test_admin.id,
            ip_address=None,
            action="authz.denied",
            details={},
        )
    finally:
        service_actor.reset(token)
    for action in [
        "access.denied",
        "auth.password.change_failed",
        "scim.directory",
        "asset.create",
    ]:
        await AuditLogger.emit(
            db_session,
            user_id=test_admin.id,
            ip_address=None,
            action=action,
            details={"outcome": "refused"} if action == "scim.directory" else {},
        )

    async def get(**params):
        res = await client.get(
            "/api/v1/audit/logs", headers=auth_headers_admin, params=params
        )
        assert res.status_code == 200
        return res.json()["items"]

    assert not {
        "authz.denied",
        "access.denied",
        "auth.password.change_failed",
        "scim.directory",
    } & {r["action"] for r in await get(outcome="success")}
    refused = {r["action"]: r for r in await get(outcome="failure", include_stage=True)}
    assert {
        "authz.denied",
        "access.denied",
        "auth.password.change_failed",
        "scim.directory",
    } <= refused.keys()
    assert (
        refused["authz.denied"]["user_email"] is None
        and refused["authz.denied"]["actor_identity_source"] == "technical"
    )
    assert refused["authz.denied"]["details"]["event_outcome"] == "denied"
    assert not await get(action="authz.denied", user_email=test_admin.email)


async def test_projection_rechecks_historical_values(ready):
    from app.core.audit import _redact_detail_value

    _, _, rt, _, _ = ready
    entry = sample(now())
    marker = "SYNTHETIC_SECRET"
    entry.context = {
        "attempt": marker,
        "reason": marker,
        "method": "totp",
        "session_id": str(uuid4()),
    }
    entry.event_class = marker
    value = c.public_row(entry, str)
    assert value["basis"] == {"method": "totp"} and set(value["references"]) == {
        "session_id"
    }
    assert marker not in json.dumps(value)
    assert marker.encode() not in delivery.frame(rt, entry)
    assert marker not in str(
        _redact_detail_value(
            None,
            [
                {"accessToken": marker, "credential": marker},
                {"unclassified": "extra\r\nBearer " + marker},
            ],
        )
    )


async def test_unknown_fields_do_not_cross_the_legacy_log_boundary(db_session, monkeypatch):
    from app.core import audit

    stream = []
    monkeypatch.setattr(audit, "_publish_audit_event", stream.append)
    await AuditLogger.emit(
        db_session,
        action="auth.login.failure",
        ip_address=None,
        details={
            "unregistered": "DO_NOT_FORWARD",
            "items": ({"unexpected": "DO_NOT_FORWARD", "signature": "DO_NOT_FORWARD"},),
            "mfa_secret": "DO_NOT_FORWARD",
            "raw": "DO_NOT_FORWARD",
            "method": "password",
        },
        require_persistence=True,
    )
    row = await db_session.scalar(select(AuditLog).where(AuditLog.action == "auth.login.failure"))
    assert row.details["method"] == stream[0]["details"]["method"] == "password"
    assert row.details["details_truncated"]
    assert "DO_NOT_FORWARD" not in repr([row.details, row.context, stream])

@pytest.mark.parametrize("operation,stage,outcome", [
    ("publish", "published", "success"),
    ("cancel", "terminal", "cancelled"),
    ("submit", "requested", "pending"),
    ("download", "authorized", "pending"),
    ("unexpected", "observed", "unknown"),
])
def test_boundaries_in_case_references(operation, stage, outcome):
    ref = uuid4()
    data = envelope("access.report", {
        "operation": operation, "result": "allowed", "refresh_family_id": str(ref),
        "generation": str(uuid4()), "effective_at": "2026-01-01T01:00:00+01:00",
        "proof_until": "MUST_BE_DROPPED", "identity_link_id": "MUST_BE_DROPPED",
    }, uuid4(), True)
    assert (data["stage"], data["outcome"]) == (stage, outcome)
    entry = sample(now())
    entry.context = data["context"]
    projected = c.public_row(entry, lambda k: "alias" if k else None)
    assert projected["references"]["refresh_family_id"] == "alias"
    assert projected["references"]["generation"] == "alias"
    assert projected["boundaries"] == {"effective_at": "2026-01-01T00:00:00+00:00"}
    assert str(ref) not in repr(projected) and "MUST_BE_DROPPED" not in repr(projected)
    assert envelope("report.generate", {"schedule_ok": False}, ref, False)["outcome"] == "failed"
    assert envelope("report.download", {"delivery_state": "response_started"}, ref, False)["outcome"] == "pending"


async def test_sampling_is_visible_without_keys(db_session, test_admin, monkeypatch):
    from app.core import authorization_audit as authz

    monkeypatch.setattr(authz.RateLimiter, "_get_client", staticmethod(lambda: None))
    before = authz.sampling_status()
    route = "/synthetic/" + str(uuid4())
    for _ in range(2):
        await authz.audit_denied_authorization(
            db_session, user=test_admin, required="role", path=route, method="POST", ip_address="192.0.2.5",
        )
    after = authz.sampling_status()
    assert after["suppressed"] == before["suppressed"] + 1
    assert after["local_windows"] == before["local_windows"] + 2
    assert route not in repr(after)
    row = await db_session.scalar(select(AuditLog).where(AuditLog.action == "authz.denied"))
    assert c.public_row(row, str)["coverage"] == "sampled"
