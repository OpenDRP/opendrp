"""Synthetic operators in an isolated MF composition. No external endpoints."""

from dataclasses import replace
from datetime import timedelta
from uuid import uuid4
import pytest
from fastapi import FastAPI, HTTPException
from sqlalchemy import select
from app.api.v1.routers.mssp import attach_mssp
from app.core import totp
from app.core.crypto import decrypt_value
from app.models import mssp as m
from app.models.evidence import now
from app.models.session_policy import FamilyAssurance
from app.models.user import User
from app.services.mssp import commands, security, delivery
from app.services.mssp.dto import (
    Connection,
    Host,
    Confirmation,
    Proposal,
    Envelope,
    Event,
)
from tests import test_operations_integration as eo
from tests.test_licensing import _claims, _document

harness = eo.harness
ready = eo.ready
operations = eo.operations


@pytest.fixture
async def registry(operations, harness, monkeypatch, request):
    db, b, rt, _ = operations
    row = await harness.license.row(lock=True)
    doc = _document(
        harness.signer,
        _claims(
            row.deployment_id, sequence=2, edition="mssp", limits={"max_tenants": getattr(request, "param", 2)}
        ),
    )
    preview = await harness.license.preview(doc)
    await harness.license.activate(
        doc,
        row.version,
        preview["fingerprint"],
        user_id=b.user_id,
        ip_address="127.0.0.1",
    )
    monkeypatch.setattr(security, "LicenseService", eo.control.LicenseService)
    p = Connection(
        uuid4(), uuid4(), uuid4(), uuid4(), 1, "1" * 64, now() + timedelta(hours=5)
    )
    host = Host(rt, "provider", uuid4(), uuid4(), 1, (p,), lambda *args: True)
    db.add(
        m.Runtime(
            singleton=1,
            mode=host.mode,
            deployment=rt.installation,
            provider=host.provider,
            incarnation=host.incarnation,
            epoch=1,
            revision=1,
            quarantine=False,
            checkpoint=0,
        )
    )
    proof = await db.get(FamilyAssurance, b.family_id)
    proof.factor = "local_totp"
    proof.verified_at = now()
    secret = decrypt_value((await db.get(User, b.user_id)).totp_secret)
    await db.commit()
    first = totp.current_step()
    count = 0

    async def admin(op, version, **data):
        nonlocal count
        c = Proposal(op=op, link=p.link, key=uuid4(), version=version, **data)
        cmd = await commands.preview_or_apply(db, b, host, c)
        count += 1
        monkeypatch.setattr(totp, "current_step", lambda at=None: first + count)
        body = Confirmation(
            command=c,
            preview=cmd["preview"],
            password="TestPass123!",
            code=totp.code_at(secret, first + count),
        )
        proof = await commands.preview_or_apply(
            db, b, host, c, body.preview, reauth=body
        )
        result = await commands.preview_or_apply(
            db, b, host, c, body.preview, proof["receipt"]
        )
        repeat = await commands.preview_or_apply(
            db, b, host, c, body.preview, proof["receipt"]
        )
        assert not db.in_transaction()
        assert repeat["correlation_id"] == body.preview and "secret" not in repeat
        return result

    return db, b, host, p, admin


async def test_mandate():
    with pytest.raises(ValueError):
        Proposal.model_validate(
            dict(
                op="offer",
                version=1,
                link=uuid4(),
                key=uuid4(),
                url="https://invalid.example",
            )
        )


async def test_registry(registry):
    db, b, host, p, apply = registry
    app = FastAPI()
    with pytest.raises(RuntimeError):
        attach_mssp(app, host)
    app.state.operations = host.evidence
    attach_mssp(app, host)
    paths = set(app.openapi()["paths"])
    assert "/api/v1/provider/customers" in paths
    assert not any("/service-" in x or "/control" in x for x in paths)
    assert (await apply("register", 0, ref=uuid4()))["version"] == 1
    offer = await apply("offer", 1)
    assert offer["state"] == "prepared" and await commands.used(db) == 0
    assert (await db.get(m.Offer, p.link)).digest != offer["secret"]
    intent = Envelope(
        nonce=uuid4(),
        epoch=p.epoch,
        link=p.link,
        token=offer["secret"],
        binding=(p.customer, host.provider, p.installation, p.incarnation, p.profile),
    )
    with pytest.raises(HTTPException):
        await delivery.provider(
            db, host, p, "pair", intent.model_copy(update={"epoch": 2})
        )
    await delivery.provider(db, host, p, "pair", intent)
    with pytest.raises(HTTPException):
        await delivery.provider(db, host, p, "pair", intent)
    await db.rollback()
    probe = intent.model_copy(update={"nonce": uuid4()})
    reply = await delivery.provider(db, host, p, "sync", probe)
    assert reply.presented and reply.expires and not reply.allowed
    assert not (reply.ack or reply.event or reply.session or reply.grant)
    assert (await db.get(m.Link, p.link)).version == 3
    assert await commands.used(db) == 0
    wrong = probe.model_dump()
    wrong["token"] = security.one_time()
    with pytest.raises(HTTPException):
        await delivery.provider(db, host, p, "sync", Envelope(**wrong))
    await db.rollback()
    wrong_peer = replace(p, pin="3" * 64)
    with pytest.raises(HTTPException):
        await delivery.provider(db, replace(host, peers=(wrong_peer,)), wrong_peer, "sync", probe)
    await db.rollback()
    assert (await apply("confirm", 3))["state"] == "presented"
    msg = Envelope(
        link=p.link,
        epoch=1,
        nonce=uuid4(),
        event=Event(kind="confirm", id=uuid4(), seq=1),
    )
    for _ in range(2):
        assert (await delivery.provider(db, host, p, "sync", msg)).ack == msg.event.id
    assert (await apply("reserve", 5))["state"] == "reserved"
    assert await commands.used(db) == 1
    idle = Envelope(link=p.link, epoch=1, nonce=uuid4())
    res = await delivery.provider(db, host, p, "sync", idle)
    assert res.event.kind == "activate"
    ack = idle.model_copy(update={"ack": res.event.id, "nonce": uuid4()})
    res = await delivery.provider(db, host, p, "sync", ack)
    assert res.event.kind == "connected"
    assert (await apply("suspend", 7))["state"] == "suspended"
    assert (await apply("terminate", 8))["state"] == "revoked"
    assert await commands.used(db) == 1
    with pytest.raises(HTTPException):
        await apply("release", 9, ref=uuid4())
    assert await commands.used(db) == 1


async def test_inactive_host(registry):
    db, b, host, p, apply = registry
    for bad in (
        replace(host, inventory=lambda *x: False),
        replace(host, epoch=2),
        replace(host, provider=uuid4()),
    ):
        with pytest.raises(HTTPException):
            await security.runtime(db, bad)
    with pytest.raises(HTTPException):
        await apply("register", 1, ref=uuid4())
    assert not await db.scalar(select(m.Link.id))
    assert not await db.scalar(select(m.Outbox.id))


async def test_restore_and_reductions(registry):
    from app.services.mssp import host as recovery
    from app.models.token import RefreshTokenFamily
    from app.services.delegation_sources import ready as eligible

    db, b, host, p, apply = registry
    await apply("register", 0, ref=uuid4())
    await apply("offer", 1)
    from app.models.access import AccessPolicy
    from app.models.evidence import Scope

    previous = (await db.get(AccessPolicy, 1)).revision
    await recovery.quarantine(db, host)
    assert (await db.get(AccessPolicy, 1)).revision == previous + 1
    assert (await db.get(User, b.user_id)).access_version > b.version
    assert (await db.get(Scope, 1)).frozen
    assert (await db.get(m.Runtime, 1)).quarantine
    assert (await db.get(m.Link, p.link)).status == "quarantined"
    assert (await db.get(m.Offer, p.link)).used
    assert await db.scalar(
        select(RefreshTokenFamily.revoked).where(
            RefreshTokenFamily.family_id == b.family_id
        )
    )
    with pytest.raises(HTTPException):
        await security.runtime(db, host)
    u = User(
        email="rep@example.invalid",
        password_hash="unused",
        access_mode="managed",
        role="viewer",
        mf_only=True,
        is_active=True,
        totp_enabled_at=now(),
    )
    assert not eligible(u)


async def test_delivery_version_and_denial(registry):
    db, b, host, p, apply = registry
    await apply("register", 0, ref=uuid4())
    link = await db.get(m.Link, p.link)
    reduction = Event(id=uuid4(), seq=1, kind="suspend")
    await delivery.receive(db, link, reduction, True)
    await delivery.receive(db, link, reduction, True)
    assert link.status == "suspended" and link.version == 2
    for changed in (
        reduction.model_copy(update={"kind": "terminate"}),
        Event(id=uuid4(), seq=3, kind="terminate"),
        Event(id=uuid4(), seq=2, kind="approve"),
    ):
        with pytest.raises(HTTPException):
            await delivery.receive(db, link, changed, True)
    late = Event(id=uuid4(), seq=2, kind="confirm")
    await delivery.receive(db, link, late, True)
    assert link.status == "suspended" and not link.confirmed and not link.accepted


async def test_online_binding(registry, operations):
    from app.services.mssp import sessions
    from app.models.access import AccessPolicy
    from app.models.token import RefreshTokenFamily

    db, b, host, p, apply = registry
    await apply("register", 0, ref=uuid4())
    link = await db.get(m.Link, p.link)
    link.status = "connected"
    db.add(delivery.peer_row(p))
    at = now()
    end = at + timedelta(minutes=2)
    db.add(
        m.Slot(
            link=link.id,
            customer=link.customer,
            installation=link.installation,
            reserved=at,
            version=1,
        )
    )
    op = uuid4()
    db.add(
        m.Assignment(
            link=link.id,
            operator=op,
            person=b.user_id,
            team=operations[-1].team,
            permission="operator",
            starts=at,
            ends=end,
            version=1,
            employment=b.version,
        )
    )
    q = uuid4()
    db.add(
        m.Request(
            id=q,
            link=link.id,
            operator=op,
            epoch=1,
            opened=at,
            ends=end,
            purpose="urgent",
            state="accepted",
            version=1,
            minutes=2,
        )
    )
    await db.flush()
    db.add(
        m.Grant(
            id=q,
            request=q,
            link=link.id,
            operator=op,
            epoch=1,
            person=b.user_id,
            family=b.family_id,
            starts=at,
            ends=end,
            policy=(await db.get(AccessPolicy, 1)).revision,
            credential=b.version,
            version=1,
            status="accepted",
            reason="urgent",
            code=uuid4(),
        )
    )
    await db.commit()
    item = await sessions.meeting(db, host, b, q)
    intent = Envelope(nonce=uuid4(), epoch=1, link=p.link, grant=q, token=item["code"])
    ok = await delivery.provider(db, host, p, "redeem", intent)
    assert ok.session and ok.allowed and ok.expires <= now() + timedelta(seconds=2)
    with pytest.raises(HTTPException):
        await delivery.provider(db, host, p, "redeem", intent)
    await db.rollback()
    live = Envelope(nonce=uuid4(), epoch=1, link=p.link, grant=q, session=ok.session)
    assert (await delivery.provider(db, host, p, "check", live)).allowed
    with pytest.raises(HTTPException):
        await delivery.provider(
            db, host, p, "check", live.model_copy(update={"session": uuid4()})
        )
    await db.rollback()
    family = await db.scalar(
        select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == b.family_id)
    )
    family.revoked = True
    await db.commit()
    from app.core.exceptions import ForbiddenException

    with pytest.raises(ForbiddenException):
        await delivery.provider(db, host, p, "check", live)


async def test_project_exact_local_scope(operations):
    from app.models import access
    from app.models.operations import Scope, Permit
    from app.services.delegation_sources import ready as allowed

    db, b, rt, _ = operations
    case = await eo.create(operations)
    asset = await db.scalar(select(Scope.asset).where(Scope.incident == case))
    rep = User(
        id=uuid4(),
        email="rep@example.invalid",
        password_hash="unused",
        access_mode="managed",
        role="viewer",
        mf_only=True,
        is_active=True,
        totp_enabled_at=now(),
        must_change_password=False,
        must_enrol_mfa=False,
    )
    role, group = uuid4(), uuid4()
    db.add_all(
        [
            rep,
            access.AccessRole(id=role, name="Projection", name_key="projection"),
            access.AccessAssetGroup(id=group, name="Blue", name_key="blue"),
        ]
    )
    await db.flush()
    assert not allowed(rep)
    permit = Permit(
        person=rep.id,
        asset=asset,
        action="incidents.read",
        mode="managed",
        employment=rep.access_version,
    )
    db.add_all(
        [
            permit,
            access.AccessAssignment(asset_group_id=group, user_id=rep.id, role_id=role),
            access.AccessAssetGroupMember(asset_id=asset, group_id=group),
            *[
                access.AccessRoleAction(role_id=role, action=x)
                for x in ("assets.read", "findings.read")
            ],
        ]
    )
    await db.commit()
    gate = await eo.security.open_gate(db, b, rt)
    shape, fields = await security.project(gate, case, rep)
    assert len(shape) == 64 and set(fields) == {"priority", "due", "state"}
    assert fields["priority"] == 2
    permit.revoked = True
    await db.flush()
    with pytest.raises(HTTPException):
        await security.project(gate, case, rep)


def tls_profiles(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization as ser
    from cryptography.x509.oid import ExtendedKeyUsageOID as Usage, NameOID
    from app.services.mssp.transport import Profile
    from hashlib import sha256

    root = ec.generate_private_key(ec.SECP256R1())

    def name(label):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])

    def base(key, label):
        return (
            x509.CertificateBuilder()
            .issuer_name(name("Test"))
            .subject_name(name(label))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now() - timedelta(hours=1))
            .not_valid_after(now() + timedelta(hours=1))
        )

    authority = (
        base(root, "Test")
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root, hashes.SHA256())
    )
    path = tmp_path / "trust.pem"

    def revocations(cert=None):
        issuer = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(name("Test"))
            .last_update(now() - timedelta(minutes=1))
            .next_update(now() + timedelta(minutes=5))
        )
        if cert:
            issuer = issuer.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(cert.serial_number)
                .revocation_date(now())
                .build()
            )
        path.write_bytes(
            authority.public_bytes(ser.Encoding.PEM)
            + issuer.sign(root, hashes.SHA256()).public_bytes(ser.Encoding.PEM)
        )

    revocations()

    def make(label, usage):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            base(key, label)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
            )
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .sign(root, hashes.SHA256())
        )
        (tmp_path / label).write_bytes(cert.public_bytes(ser.Encoding.PEM))
        keyfile = tmp_path / (label + ".key")
        keyfile.write_bytes(
            key.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
            )
        )
        return (
            Profile("localhost", 0, str(tmp_path / label), str(keyfile), str(path)),
            sha256(cert.public_bytes(ser.Encoding.DER)).hexdigest(),
            cert,
        )

    return make("P", Usage.SERVER_AUTH), make("A", Usage.CLIENT_AUTH), revocations


async def test_closed_tls_listener(registry, tmp_path):
    from app.services.mssp import transport
    from contextlib import asynccontextmanager
    import ssl

    db, _, host, p, apply = registry
    (server, server_id, cert), (client, client_id, client_cert), revoke = tls_profiles(tmp_path)

    @asynccontextmanager
    async def local_db():
        yield db

    await apply("register", 0, ref=uuid4())
    result = await apply("offer", 1)
    listener = await transport.listen(
        replace(host, peers=(replace(p, pin=client_id),)), server, "127.0.0.1", local_db
    )
    async with listener:
        client = replace(client, port=listener.sockets[0].getsockname()[1])
        msg = Envelope(
            nonce=uuid4(),
            link=p.link,
            epoch=p.epoch,
            binding=(p.customer, host.provider, p.installation, p.incarnation, 1),
            token=result["secret"],
        )
        with pytest.raises(HTTPException):
            await transport.client(client, p)("pair", msg)
        assert not (await db.get(m.Offer, p.link)).used
        call = transport.client(client, replace(p, pin=server_id))
        revoke(client_cert)
        import asyncio

        with pytest.raises((OSError, asyncio.IncompleteReadError)):
            await call("pair", msg)
        assert not (await db.get(m.Offer, p.link)).used
        revoke()
        answer = await call("pair", msg)
        assert answer.nonce == msg.nonce and not answer.allowed
        assert (await db.get(m.Offer, p.link)).used
        revoke(cert)
        with pytest.raises(ssl.SSLCertVerificationError):
            await call("pair", msg)


async def test_capacity_and_grace(registry, harness):
    """A safety decision never grants a new slot or refreshes commercial rights."""
    from datetime import datetime, timezone
    from app.licensing.verifier import LicenseError

    db, b, host, p, admin = registry
    signed = await harness.license.row(lock=True)
    claims = harness.license.current(signed)
    assert claims and claims.limits["max_tenants"] == 2
    smaller = _document(
        harness.signer,
        _claims(
            signed.deployment_id, sequence=3, edition="mssp", limits={"max_tenants": 1}
        ),
    )
    with pytest.raises(LicenseError):
        await harness.license.preview(smaller)
    assert (await harness.license.row()).sequence == 2
    assert (await security.license_state(db, host, expansion=True))[0] == 2
    unrelated = replace(host, evidence=replace(host.evidence, installation=uuid4()))
    with pytest.raises(HTTPException):
        await security.license_state(db, unrelated)
    harness.now = datetime(2027, 2, 1, tzinfo=timezone.utc)
    assert (await security.license_state(db, host))[0] == 2
    with pytest.raises(HTTPException):
        await security.license_state(db, host, expansion=True)
    harness.now = claims.grace_end
    with pytest.raises(HTTPException):
        await security.license_state(db, host)
    assert (await security.license_state(db, host, safety=True))[0] == 2
    harness.now = claims.start
    signed.document = "bad"
    await db.flush()
    with pytest.raises(LicenseError):
        harness.license.current(signed)
    with pytest.raises(HTTPException):
        await security.license_state(db, host)
    await db.rollback()


async def test_conflicting_retry(registry):
    db, b, host, p, _ = registry
    with pytest.raises(HTTPException):
        await security.event(db, "unknown", p.link)
    key = uuid4()
    cmd = Proposal(key=key, link=p.link, op="register", ref=uuid4(), version=0)
    result = await commands.preview_or_apply(db, b, host, cmd)
    changed = cmd.model_copy(update={"ref": uuid4()})
    with pytest.raises(HTTPException):
        await commands.preview_or_apply(db, b, host, changed, result["preview"])
    await db.rollback()
    assert (await db.get(m.Command, result["preview"])).applied is None
    assert not await db.get(m.Link, p.link)
    assert await commands.used(db) == 0


async def test_outbox_replay_conflict(registry):
    db, _, host, p, admin = registry
    await admin("register", 0, ref=uuid4())
    link = await db.get(m.Link, p.link)
    reduction = Event(kind="suspend", id=uuid4(), seq=1)
    assert await delivery.receive(db, link, reduction, True)
    before = link.version
    assert not await delivery.receive(db, link, reduction, True)
    assert link.version == before
    with pytest.raises(HTTPException):
        await delivery.receive(
            db, link, reduction.model_copy(update={"kind": "isolate"}), True
        )
    with pytest.raises(HTTPException):
        await delivery.receive(
            db, link, reduction.model_copy(update={"id": uuid4(), "seq": 3}), True
        )
    assert link.version == before
    assert link.status == "suspended"


async def test_restore_audit_fault(registry, monkeypatch):
    from app.models.access import AccessPolicy
    from app.models.evidence import Scope
    from app.services.mssp import host as recovery

    db, b, host, p, apply = registry
    await apply("register", 0, ref=uuid4())
    before = (await db.get(AccessPolicy, 1)).revision

    async def reject(*args, **kwargs):
        raise RuntimeError("synthetic persistence failure")

    monkeypatch.setattr(security, "event", reject)
    with pytest.raises(RuntimeError, match="synthetic persistence"):
        await recovery.quarantine(db, host)
    await db.rollback()
    assert (await db.get(AccessPolicy, 1)).revision == before
    assert not (await db.get(Scope, 1)).frozen
    assert not (await db.get(m.Runtime, 1)).quarantine
    assert (await db.get(User, b.user_id)).access_version == b.version
    assert (await db.get(m.Link, p.link)).status == "registered"

async def test_observed_license_loss_closes_service_before_worker(registry, harness):
    from app.services.mssp import sessions

    db, b, host, p, apply = registry
    await apply("register", 0, ref=uuid4())
    link = await db.get(m.Link, p.link)
    link.status = "connected"
    db.add(delivery.peer_row(p))
    db.add(
        m.Slot(
            link=link.id, customer=link.customer, installation=link.installation,
            reserved=now(), version=1,
        )
    )
    clock = harness.now
    row = await harness.license.row(lock=True)
    claims = harness.license.current(row)
    await db.commit()
    harness.now = claims.grace_end
    with pytest.raises(HTTPException):
        await sessions.eligible(db, host, b, uuid4())
    await db.rollback()
    link = await db.get(m.Link, p.link)
    assert link.status == "suspended" and link.version == 2
    assert await commands.used(db) == 1
    harness.now = clock
    assert not await security.suspend_if_unlicensed(db, host)
    assert (await db.get(m.Link, p.link, populate_existing=True)).status == "suspended"
    assert await commands.used(db) == 1


async def test_pair_deadline_and_wrong_destination(registry):
    db, _, host, peer, apply = registry
    await apply("register", 0, ref=uuid4())
    secret = (await apply("offer", 1))["secret"]
    intent = Envelope(
        nonce=uuid4(), epoch=1, link=peer.link, token=secret,
        binding=(peer.customer, host.provider, peer.installation, peer.incarnation, 1),
    )
    for name, body in [
        ("pair", intent.model_copy(update={"binding": (*intent.binding[:-1], 2)})),
        ("pair", intent.model_copy(update={"binding": (
            peer.customer, host.provider, uuid4(), peer.incarnation, 1
        )})),
        ("sync", intent),
        ("redirect", intent),
    ]:
        with pytest.raises(HTTPException):
            await delivery.provider(db, host, peer, name, body)
        await db.rollback()
        assert (await db.get(m.Offer, peer.link)).used is None
    row = await db.get(m.Offer, peer.link, with_for_update=True)
    row.until = now() - timedelta(seconds=1)
    await db.commit()
    with pytest.raises(HTTPException):
        await delivery.provider(db, host, peer, "pair", intent)
    await db.rollback()
    assert not await db.scalar(select(m.Peer.id))
    assert not (await db.get(m.Offer, peer.link)).used
    assert await commands.used(db) == 0


async def test_rotation_requires_fresh_identity_and_two_new_approvals(registry):
    db, b, host, peer, apply = registry
    await apply("register", 0, ref=uuid4())
    link = await db.get(m.Link, peer.link)
    link.status = "connected"
    link.accepted = link.confirmed = now()
    db.add(delivery.peer_row(peer))
    db.add(m.Slot(link=link.id, installation=link.installation, customer=link.customer,
                  reserved=now(), version=1))
    await db.commit()
    candidate = replace(peer, epoch=2, pin="2" * 64)
    cmd = Proposal(link=peer.link, key=uuid4(), version=1, op="rotate")
    for changed in (
        replace(candidate, pin=peer.pin),
        replace(candidate, epoch=peer.epoch),
        replace(candidate, profile=2),
        replace(candidate, until=now()),
        replace(candidate, customer=uuid4()),
    ):
        with pytest.raises(HTTPException):
            await commands.preview_or_apply(db, b, replace(host, peers=(changed,)), cmd)
        await db.rollback()
        assert (await db.get(m.Link, peer.link)).epoch == 1
    new = replace(host, peers=(candidate,))
    preview = await commands.preview_or_apply(db, b, new, cmd)
    secret = decrypt_value((await db.get(User, b.user_id)).totp_secret)
    body = Confirmation(
        command=cmd, preview=preview["preview"], password="TestPass123!",
        code=totp.code_at(secret, totp.current_step()+1),
    )
    proof = await commands.preview_or_apply(db, b, new, cmd, body.preview, reauth=body)
    await commands.preview_or_apply(db, b, new, cmd, body.preview, proof["receipt"])
    saved = await db.get(m.Link, peer.link)
    assert saved.epoch == 2 and saved.status == "registered"
    assert saved.confirmed is None and saved.accepted is None
    assert (await db.scalar(select(m.Peer.status))) == "revoked"
    assert await commands.used(db) == 1
    with pytest.raises(HTTPException):
        await delivery.provider(db,host,peer,"sync",Envelope(link=peer.link,epoch=1,nonce=uuid4()))
    with pytest.raises(HTTPException):
        await security.connected(db, new, saved)


async def test_terminal_and_incident_precedence(registry):
    db, _, _, peer, apply = registry
    await apply("register", 0, ref=uuid4())
    await apply("isolate", 1)
    with pytest.raises(HTTPException):
        await apply("suspend", 2)
    await db.rollback()
    link = await db.get(m.Link, peer.link)
    assert link.status == "incident"
    await delivery.receive(db, link, Event(kind="resume", id=uuid4(), seq=1), True)
    assert link.status == "incident"
    link.closed, link.status = now(), "released"
    await db.flush()
    assert not await delivery.receive(db, link, Event(kind="terminate", id=uuid4(), seq=2), True)
    assert link.status == "released"


async def test_freeze_cannot_skip_retirement_or_acknowledge_changed_journal(registry, harness):
    from app.services.mssp import host as recovery
    from app.services.legacy_effects import legacy_target
    from app.services.session_receipts import issue_local_receipt

    db, b, host, peer, apply = registry
    await apply("register", 0, ref=uuid4())
    link = await db.get(m.Link, peer.link)
    link.status = "quarantined"
    runtime = await db.get(m.Runtime, 1)
    runtime.quarantine = True
    await db.commit()
    candidate = replace(peer, epoch=2, pin="2"*64, incarnation=uuid4())
    target = replace(host, incarnation=uuid4(), epoch=2, peers=(candidate,))
    entry = recovery.JournalEntry(1, peer.link, 1, False)
    signed = await harness.license.row(lock=True)
    snapshot = recovery.Witness(
        runtime.deployment, runtime.incarnation, target.incarnation, 2, 2, uuid4(),
        True, True, frozenset(), frozenset(), 0,
        (entry, replace(entry, seq=2)), signed.version, uuid4(),
    )
    for bad in (
        replace(snapshot, journal=(entry,)), replace(snapshot, old_stopped=False),
        replace(snapshot, journal=(entry,entry)), replace(snapshot, complete=False),
        replace(snapshot, journal=(entry,replace(entry,seq=2,retired=True))),
    ):
        with pytest.raises(HTTPException):
            recovery.recovery_target(target, runtime, bad)
    digest = recovery.recovery_target(target,runtime,snapshot)
    secret = decrypt_value((await db.get(User, b.user_id)).totp_secret)
    token, _ = await issue_local_receipt(
        db,b,"identity",legacy_target(digest),"TestPass123!",
        totp.code_at(secret, totp.current_step()+1),
    )
    sequence = iter([snapshot,replace(snapshot,upper=3)])
    with pytest.raises(HTTPException):
        await recovery.reconcile(db,target,b,lambda:next(sequence),token)
    await db.rollback()
    assert (await db.get(m.Runtime,1)).quarantine
    assert not await db.scalar(select(m.Checkpoint.id))
    await recovery.reconcile(db,target,b,lambda:snapshot,token)
    assert (await db.get(m.Runtime,1)).checkpoint == 2
    assert (await db.get(m.Link,peer.link)).status == "registered"
    assert not await db.scalar(select(m.Grant.id))
    with pytest.raises(HTTPException):
        await security.runtime(db,host)


@pytest.mark.parametrize("registry", [1], indirect=True)
async def test_handover_rechecks_evidence_and_requires_new_pairing(registry, harness):
    from app.services.mssp import host as recovery
    from app.services.legacy_effects import legacy_target
    from app.services.session_receipts import issue_local_receipt

    db, b, provider, peer, _ = registry
    r = await db.get(m.Runtime, 1)
    r.mode = "customer"
    old = replace(peer, installation=r.deployment, incarnation=r.incarnation)
    origin = replace(provider, mode=r.mode, peers=(old,))
    link = m.Link(**commands.pair(origin, old))
    link.closed = now()
    link.status = "transferred"
    db.add(link)
    new = replace(old, customer=uuid4(), link=uuid4(), incarnation=uuid4(), pin="a" * 64, epoch=2)
    target = replace(origin, provider=uuid4(), incarnation=new.incarnation, peers=(new,), epoch=2)
    version = (await harness.license.row(lock=True)).version
    receipt = recovery.Handover(r.deployment, old.link, new.link, uuid4(), uuid4(), uuid4(), version, True, True)
    digest = recovery.handover_target(origin, target, receipt, r.revision)
    secret = decrypt_value((await db.get(User, b.user_id)).totp_secret)
    await db.commit()
    token, _ = await issue_local_receipt(
        db, b, "identity", legacy_target(digest), "TestPass123!",
        totp.code_at(secret, totp.current_step() + 1),
    )
    for bad in (
        replace(receipt, confirmed_by=b.user_id),
        replace(receipt, old_access_closed=False),
        replace(receipt, inventory_checked=False),
        replace(receipt, license_version=version - 1),
        replace(receipt, mandate=receipt.acceptance),
    ):
        with pytest.raises(HTTPException):
            await recovery.handover(db, origin, target, b, lambda: bad, token)
        await db.rollback()
    race = iter((receipt, replace(receipt, inventory_checked=False)))
    with pytest.raises(HTTPException):
        await recovery.handover(db, origin, target, b, lambda: next(race), token)
    await db.rollback()
    assert (await db.get(m.Runtime, 1)).provider == origin.provider
    await recovery.handover(db, origin, target, b, lambda: receipt, token)
    assert (await db.get(m.Runtime, 1)).provider == target.provider
    assert (await db.get(m.Link, old.link)).status == "transferred"
    assert not await db.get(m.Link, new.link)
    assert not await db.scalar(select(m.Peer.id))
    assert not await db.scalar(select(m.Grant.id))
    with pytest.raises(HTTPException):
        await security.runtime(db, origin)


async def test_global_session_requires_current_family_in_mssp(registry):
    from celery import Celery
    from httpx import AsyncClient, ASGITransport
    from app.api.v1.routers import auth, access, evidence, operations as workflow
    from app.api.deps import get_db
    from app.core.security import create_access_token
    from app.models.token import RefreshTokenFamily

    db, b, host, _, _ = registry
    app = FastAPI()
    access.attach_access(app, Celery("isolated", broker="memory://"))
    evidence.attach_evidence(app, host.evidence)
    workflow.attach_operations(app)
    app.include_router(auth.router, prefix="/api/v1")
    attach_mssp(app, host)

    async def dependency():
        yield db

    app.dependency_overrides[get_db] = dependency
    claims = dict(sub=str(b.user_id), method="password", role="admin")
    old, _ = create_access_token(dict(claims, family_id=str(b.family_id)))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://local.invalid") as web:
        async def status(token):
            return (await web.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + token})).status_code

        assert await status(old) == 200
        row = await db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == b.family_id))
        row.revoked = True
        row.revoked_reason = "restore_quarantine"
        row.revoked_at = now()
        await db.commit()
        assert await status(old) == 401
        await db.rollback()
        for forged in (claims, dict(claims, family_id=str(uuid4()))):
            other, _ = create_access_token(forged)
            assert await status(other) == 401
            await db.rollback()
