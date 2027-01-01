"""Isolated host entry points. Never install as remote commands or import into normal workers."""

from dataclasses import dataclass
from uuid import UUID
from sqlalchemy import select, update
from app.core.config import settings
from app.core.session_policy import utc
from app.services.session_receipts import request_digest
from app.models import mssp as m
from app.models.evidence import now
from app.models.session_policy import SessionProofReceipt
from app.models.user import User
from . import security as s
from .dto import require


@dataclass(frozen=True)
class JournalEntry:
    seq: int
    link: UUID
    epoch: int
    retired: bool


@dataclass(frozen=True)
class Witness:
    deployment: UUID
    old_incarnation: UUID
    incarnation: UUID
    epoch: int
    upper: int
    receipt: UUID
    complete: bool
    old_stopped: bool
    holds: frozenset[UUID]
    retired: frozenset[UUID]

    lower: int
    journal: tuple[JournalEntry, ...]
    license_version: int
    freeze: UUID


def recovery_target(host, r, old):
    """Bind approval to the independent frozen journal, the next keys and slot set."""
    require(old.complete and old.old_stopped and old.lower == r.checkpoint)
    require(old.upper > old.lower and len(old.journal) == old.upper - old.lower)
    require(old.freeze and old.receipt and old.license_version > 0)
    for seq, entry in enumerate(old.journal, old.lower + 1):
        require(entry.seq == seq and 0 < entry.epoch < old.epoch)
        if entry.retired:
            require(entry.link in old.retired)
    return request_digest(
        "mf.restore",
        dict(
            witness=str(old.receipt),
            deployment=str(old.deployment),
            provider=str(host.provider),
            previous=str(old.old_incarnation),
            epoch=host.epoch,
            revision=r.revision,
            upper=old.upper,
            lower=old.lower,
            license_version=old.license_version,
            freeze=str(old.freeze),
            holds=sorted(map(str, old.holds)),
            retired=sorted(map(str, old.retired)),
            journal=[[x.seq, str(x.link), x.epoch, x.retired] for x in old.journal],
            peers=sorted((str(x.link), x.pin, x.epoch, str(x.incarnation)) for x in host.peers),
            incarnation=str(host.incarnation),
        ),
    )


@dataclass(frozen=True)
class Handover:
    deployment: UUID
    retired: UUID
    successor: UUID
    mandate: UUID
    acceptance: UUID
    confirmed_by: UUID
    license_version: int
    old_access_closed: bool
    inventory_checked: bool


def handover_target(current, following, record, revision):
    peer = following.peers[0]
    return request_digest("mf.transfer", {"transfer": [
        str(current.provider), str(record.deployment), str(record.retired),
        str(following.provider), str(record.successor), str(peer.customer),
        str(record.mandate), str(record.acceptance), str(record.confirmed_by),
        record.license_version, revision, str(following.incarnation),
        following.epoch, peer.epoch, peer.pin, peer.until.isoformat(),
    ]})


async def handover(db, current, following, b, witness, receipt):
    """Offline local owner action after T20. No trust, grant or place is created."""
    isolated()
    require(current.mode == following.mode == "customer", 403)
    require(current.evidence == following.evidence and current.provider != following.provider)
    record = witness()
    g, r, _ = await s.human(db, b, current, admin=True, expansion=True)
    require(g.actor.local_recovery_ready and record.confirmed_by != b.user_id, 403)
    require(record.old_access_closed and record.inventory_checked)
    require(record.deployment == r.deployment and record.license_version == g.license_version)
    require(record.acceptance and record.mandate and record.confirmed_by)
    previous = await s.locked(db, m.Link, record.retired)
    p = following.peers[0]
    require(previous.provider == r.provider and previous.installation == r.deployment)
    require(previous.closed and previous.status == "transferred")
    require(previous.id == current.peers[0].link and record.successor == p.link)
    require(p.profile == 1 and p.customer != previous.customer and p.installation == r.deployment)
    require(following.incarnation != r.incarnation and following.epoch > r.epoch)
    require(p.epoch > previous.epoch and now() < utc(p.until))
    require(p.pin != current.peers[0].pin and p.incarnation != previous.incarnation)
    require(following.epoch == p.epoch and record.mandate != record.acceptance)
    require(not await db.scalar(select(m.Link.id).where(
        (m.Link.closed.is_(None)) | (m.Link.id == p.link) | (m.Link.provider == following.provider)
    )))
    require(not await db.scalar(select(m.Peer.id).where(
        (m.Peer.status == "active") | (m.Peer.pin == p.pin)
    )))
    s.fence(following)
    await g.confirm("identity", handover_target(current, following, record, r.revision), receipt)
    # This host command owns both generation fences. It cannot silently
    # end a customer period, lift quarantine or establish a new pairing.
    from app.models import customer as cx
    from app.services.customer_experience.security import audit as customer_audit

    state = await db.get(cx.State, 1, with_for_update=True, populate_existing=True)
    if state is not None:
        require(
            not state.frozen
            and state.installation == r.deployment
            and state.incarnation == r.incarnation
            and state.epoch == r.epoch
            and not await db.scalar(select(cx.Period.id).where(cx.Period.ended.is_(None)))
            and not await db.scalar(select(cx.Member.id).where(cx.Member.revoked.is_(None)))
        )
        state.incarnation = following.incarnation
        state.epoch = following.epoch
        state.revision += 1
        state.journal_high += 1
        await customer_audit(db, "recovery", b.user_id, previous.id, "handover", state.revision)
    await s.close_access(db, previous, "transfer", terminal=True)
    r.provider = following.provider
    r.incarnation = following.incarnation
    r.epoch = following.epoch
    r.revision += 1
    g.deadlines.add(utc(p.until))
    await s.event(db, "recovery", previous.id, b.user_id, "handover", revision=r.revision)
    await db.flush()
    require(witness() == record)
    s.fence(following)
    await g.finish()


def isolated():
    require(settings.APP_ENV in {"integration", "test"} and not settings.DEMO_MODE, 403)


async def initialize(db, host):
    isolated()
    s.fence(host)
    await s.license_state(db, host, expansion=True)
    r = await db.get(m.Runtime, 1, with_for_update=True)
    if r:
        await s.runtime(db, host)
        return
    require(
        host.epoch == 1
        and host.peers
        # A successor's fresh local runtime starts at 1. Its independently
        # provisioned peer may already have advanced a customer's trust epoch.
        and all(
            p.profile == 1 and p.epoch >= 1 and now() < utc(p.until)
            and (p.epoch == 1 or host.mode == "provider")
            for p in host.peers
        )
    )
    if host.mode == "provider":
        require(all(p.installation != host.evidence.installation for p in host.peers))
    db.add(
        m.Runtime(
            singleton=1,
            mode=host.mode,
            provider=host.provider,
            deployment=host.evidence.installation,
            incarnation=host.incarnation,
            epoch=1,
            revision=1,
            quarantine=False,
            checkpoint=0,
        )
    )
    await s.event(db, "control", host.incarnation, op="initialize")
    await db.commit()


async def quarantine(db, host, *, customer_workspace=None):
    isolated()
    from app.models.access import AccessPolicy
    from app.services.session_recovery import quarantine_restored_session_state

    # Stop ingress and workers first. Apply the existing EAM, SCIM and EAC
    # restore fence in this very transaction, before disabling the service link.
    policy = await db.get(AccessPolicy, 1, populate_existing=True)
    require(policy, 503)
    await quarantine_restored_session_state(
        db, host.evidence.installation, policy.revision
    )
    r = await s.runtime(db, host, safety=True)
    if customer_workspace is not None:
        require(customer_workspace.host is host and host.mode == "customer", 403)
        from app.services.customer_experience.recovery import quarantine as close_workspace

        await close_workspace(db, host)
    r.quarantine = True
    r.revision += 1
    for link in await db.scalars(
        select(m.Link)
        .where(m.Link.closed.is_(None))
        .order_by(m.Link.id)
        .with_for_update()
    ):
        await s.close_access(db, link, "restore", terminal=True)
        link.status = "quarantined"
        link.confirmed = link.accepted = None
        link.version += 1
    await db.execute(
        update(m.Meeting).where(m.Meeting.used.is_(None)).values(used=now())
    )
    await db.execute(update(m.Offer).where(m.Offer.used.is_(None)).values(used=now()))
    await db.execute(
        update(m.Command)
        .where(m.Command.applied.is_(None))
        .values(until=now(), result="quarantined")
    )
    await db.execute(
        update(SessionProofReceipt)
        .where(SessionProofReceipt.consumed_at.is_(None))
        .values(consumed_at=now())
    )
    await db.execute(
        update(User).values(invitation_token_hash=None, invitation_expires_at=None)
    )
    await s.event(db, "recovery", r.incarnation, op="quarantine", revision=r.revision)
    await db.commit()


async def reconcile(db, host, b, witness, receipt):
    """Witness is supplied by the host, never deserialized from a browser request."""
    isolated()
    old = witness()
    g, r, _ = await s.human(db, b, host, admin=True, safety=True)
    require(
        g.actor.local_recovery_ready
        and r.quarantine
        and old.complete
        and old.old_stopped
    )
    require(
        (r.deployment, r.incarnation, host.incarnation, host.epoch)
        == (old.deployment, old.old_incarnation, old.incarnation, old.epoch)
    )
    require(
        host.epoch > r.epoch
        and old.upper > r.checkpoint
        and old.incarnation != r.incarnation
    )
    held = frozenset(
        await db.scalars(select(m.Slot.link).where(m.Slot.released.is_(None)))
    )
    require(held == old.holds)
    require(old.license_version == g.license_version)
    target = recovery_target(host, r, old)
    known = set(await db.scalars(select(m.Link.id)))
    require(old.retired.issubset(known) and all(e.link in known for e in old.journal))
    s.fence(host)
    await g.confirm("identity", target, receipt)
    for link in await db.scalars(
        select(m.Link).where(m.Link.closed.is_(None)).with_for_update()
    ):
        require(link.status == "quarantined")
        if link.id in old.retired:
            link.status = "revoked"
            link.closed = now()
        else:
            p = host.peer(link.id)
            require(
                p.customer == link.customer
                and p.installation == link.installation
                and p.epoch > link.epoch
            )
            await s.require_fresh_peer(db, host, link)
            require(all(p.epoch > e.epoch for e in old.journal if e.link == link.id))
            # No automatic activation. The old offer cannot be consumed again.
            offer = await db.get(m.Offer, link.id)
            if offer:
                await db.delete(offer)
            link.incarnation = p.incarnation
            link.epoch = p.epoch
            link.profile = p.profile
            link.status = "registered"
            link.confirmed = link.accepted = None
        link.version += 1
    r.incarnation = host.incarnation
    r.epoch = host.epoch
    r.revision += 1
    r.checkpoint = old.upper
    r.quarantine = False
    db.add(
        m.Checkpoint(
            seq=old.upper,
            incarnation=r.incarnation,
            witnessed=old.receipt,
            operator=b.user_id,
            at=now(),
            result="reconciled",
        )
    )
    await s.event(
        db, "recovery", r.incarnation, b.user_id, "reconcile", revision=r.revision
    )
    await db.flush()
    require(witness() == old)
    s.fence(host)
    await g.finish()


async def sweep(db, host):
    """Independent per-installation expiry. Online checks never wait for this sweep."""
    isolated()
    r = await s.runtime(db, host)
    grants = list(
        await db.scalars(
            select(m.Grant)
            .where(m.Grant.ends <= now(), m.Grant.status.not_in(["expired", "revoked"]))
            .order_by(m.Grant.ends, m.Grant.id)
            .limit(50)
            .with_for_update()
        )
    )
    for grant in grants:
        grant.status = "expired"
        grant.version += 1
        grant.reason = "deadline"
        grant.peer_session = None
        await s.event(db, "access", grant.id, op="expired", revision=r.revision)
    await db.execute(
        update(m.Meeting)
        .where(m.Meeting.used.is_(None), m.Meeting.until <= now())
        .values(used=now())
    )
    await db.execute(
        update(m.Request)
        .where(m.Request.ends <= now(), m.Request.state != "revoked")
        .values(state="expired")
    )
    await db.commit()
    return len(grants)
