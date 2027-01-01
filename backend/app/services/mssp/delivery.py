"""Ordered per-link recovery. Only the customer opens a connection."""

import secrets
from datetime import timedelta
from uuid import uuid4
from sqlalchemy import select, func
from app.models import mssp as m
from app.models.evidence import now
from app.core.session_policy import utc
from app.services.session_receipts import request_digest
from . import security as s
from .dto import require, Event, Envelope, Answer
from .commands import pair, send

REDUCE = {"suspend", "revoke", "isolate", "terminate", "transfer"}


async def first(db, link):
    return await db.scalar(
        select(m.Outbox)
        .where(
            m.Outbox.link == link.id,
            m.Outbox.epoch == link.epoch,
            m.Outbox.ack.is_(None),
        )
        .order_by(m.Outbox.seq)
        .limit(1)
        .with_for_update()
    )


async def outgoing(db, link):
    item = await first(db, link)
    if not item:
        return None
    require(request_digest("mf.delivery", item.payload) == item.digest, 503)
    item.attempts += 1
    item.retry_at = now() + timedelta(seconds=min(60, 2 ** min(item.attempts, 6)))
    return Event.model_validate(item.payload)


async def acknowledge(db, link, ref, provider):
    row = await s.locked(db, m.Outbox, ref)
    require(row.link == link.id and row.epoch == link.epoch and row.attempts > 0)
    if row.ack:
        return
    require(row == await first(db, link))
    row.ack = now()
    if provider and row.kind == "activate" and link.status == "reserved":
        link.status = "connected"
        link.version += 1
        await send(db, link, "connected")
    await db.flush()


async def receive(db, link, e, provider):
    digest = request_digest("mf.delivery", e.model_dump(mode="json", exclude_none=True))
    duplicate = await db.get(m.Inbox, e.id)
    if duplicate:
        require(
            (duplicate.link, duplicate.epoch, duplicate.digest)
            == (link.id, link.epoch, digest)
        )
        return False
    seq = await db.scalar(
        select(func.max(m.Inbox.seq)).where(
            m.Inbox.link == link.id, m.Inbox.epoch == link.epoch
        )
    )
    require(e.seq == (seq or 0) + 1)
    k = e.kind
    t = now()
    require(
        k in REDUCE | {"resume"}
        or k
        in (
            {"confirm", "accepted"}
            if provider
            else {"activate", "connected", "approve"}
        ),
        403,
    )
    if k in REDUCE:
        if link.closed:
            # Record the ordered receipt without changing a transfer or released slot.
            db.add(m.Inbox(id=e.id, seq=e.seq, link=link.id, epoch=link.epoch, digest=digest, at=t))
            await db.flush()
            return False
        require((e.operator is not None) == (k == "revoke"))
        await s.close_access(db, link, k, e.operator, k != "suspend")
        if k != "revoke" and link.status not in {"incident", "quarantined"}:
            link.confirmed = link.accepted = None
            link.status = {
                "terminate": "revoked",
                "transfer": "revoked",
                "isolate": "incident",
                "suspend": "suspended",
            }[k]
        if k in {"terminate", "transfer"}:
            link.closed = t
            link.status = "revoked"
    elif k == "resume":
        if link.status == "suspended" and not link.closed:
            link.accepted = t
            if link.confirmed:
                link.status = "connected"
    elif link.closed or link.status in {
        "revoked",
        "incident",
        "suspended",
        "quarantined",
    }:
        pass  # A delayed positive message may be acknowledged, never reactivates the link.
    elif k == "confirm":
        require(link.status == "presented" and not link.accepted)
        link.accepted = t
        if link.confirmed:
            link.status = "paired"
    elif k == "activate":
        require(link.status == "presented" and link.confirmed and not link.accepted)
        link.accepted = t
        link.status = "reserved"
    elif k == "connected":
        require(link.status == "reserved" and link.confirmed and link.accepted)
        link.status = "connected"
    elif k == "approve":
        require(
            link.status == "connected"
            and e.operator
            and e.request
            and e.minutes
            and e.starts
            and e.ends
            and e.purpose
        )
        require(
            e.starts <= t
            and e.starts < e.ends <= e.starts + timedelta(minutes=e.minutes)
        )
        require(e.minutes <= 15 or e.purpose == "review")
        db.add(
            m.Request(
                id=e.request,
                link=link.id,
                operator=e.operator,
                epoch=link.epoch,
                purpose=e.purpose,
                minutes=e.minutes,
                version=1,
                opened=e.starts,
                ends=e.ends,
                state="approved" if t < e.ends else "expired",
            )
        )
    elif k == "accepted":
        grant = await s.locked(db, m.Grant, e.request)
        require(
            link.status == "connected"
            and grant.link == link.id
            and grant.epoch == link.epoch
            and e.ends
            and e.ends <= utc(grant.ends)
        )
        if grant.status == "approved" and t < e.ends:
            q = await s.locked(db, m.Request, e.request)
            grant.status = q.state = "accepted"
            grant.ends = q.ends = e.ends
            grant.version += 1
            q.version += 1
    db.add(
        m.Inbox(id=e.id, seq=e.seq, link=link.id, epoch=link.epoch, digest=digest, at=t)
    )
    link.version += 1
    await db.flush()
    return True


def identity(link, peer):
    return (
        link.customer,
        link.provider,
        link.installation,
        link.incarnation,
        peer.profile,
    )


def peer_row(peer):
    return m.Peer(
        link=peer.link,
        pin=peer.pin,
        epoch=peer.epoch,
        status="active",
        until=peer.until,
        seen=now(),
    )


async def provider(db, host, peer, path, msg):
    require(
        host.mode == "provider"
        and peer == host.peer(msg.link)
        and peer.epoch == msg.epoch
        and peer.profile == 1,
        403,
    )
    if path in {"redeem", "check"}:
        from .sessions import authorize

        return await authorize(db, host, path, msg)
    require(not (msg.grant or msg.session), 422)
    reduction = msg.event and msg.event.kind in REDUCE
    _, _, end = await s.license_state(
        db,
        host,
        expansion=path == "pair" or msg.binding is not None
        or bool(msg.event and msg.event.kind in {"confirm", "resume"}),
        safety=bool(reduction),
    )
    r = await s.runtime(db, host)
    link = await s.locked(db, m.Link, msg.link)
    s.check_peer(host, link)
    out = Answer(nonce=msg.nonce, link=link.id, epoch=link.epoch)
    if path == "sync" and msg.binding:
        # A lost reply can be reconciled only against a committed intent.
        # This probe cannot create, consume, activate or extend a pairing.
        require(
            link.status == "presented"
            and msg.token and not (msg.ack or msg.event)
            and msg.binding == identity(link, peer),
            403,
        )
        row = await s.locked(db, m.Offer, link.id)
        current = await db.scalar(
            select(m.Peer).where(
                m.Peer.link == link.id,
                m.Peer.epoch == peer.epoch,
                m.Peer.status == "active",
                m.Peer.pin == peer.pin,
            )
        )
        require(
            current and row.used
            and now() < min(utc(row.until), utc(current.until))
            and secrets.compare_digest(
                row.digest, s.token_hash(msg.token.get_secret_value())
            ),
            403,
        )
        out.presented = True
        out.expires = min(utc(row.until), utc(current.until), utc(end))
    elif path == "pair":
        require(
            link.status == "prepared"
            and msg.token
            and not (msg.ack or msg.event)
            and msg.binding == identity(link, peer)
        )
        row = await s.locked(db, m.Offer, link.id)
        require(
            not row.used
            and now() < utc(row.until)
            and secrets.compare_digest(
                row.digest, s.token_hash(msg.token.get_secret_value())
            ),
            403,
        )
        require(not await db.scalar(select(m.Peer.id).where(m.Peer.pin == peer.pin)), 403)
        row.used = now()
        link.status = "presented"
        link.version += 1
        db.add(peer_row(peer))
    else:
        require(
            path in {"sync", "ack"}
            and not msg.token
            and not msg.binding
            and (path == "sync" or (msg.ack and not msg.event)),
            422,
        )
        active = await db.scalar(
            select(m.Peer).where(
                m.Peer.link == link.id,
                m.Peer.pin == peer.pin,
                m.Peer.epoch == link.epoch,
            )
        )
        require(
            active
            and now() < utc(active.until)
            and (active.status == "active" or reduction),
            403,
        )
        active.seen = now()
        if link.status == "unreachable" and active.status == "active":
            link.status = "connected"
            link.version += 1
        if msg.event:
            if await receive(db, link, msg.event, True):
                r.revision += 1
            out.ack = msg.event.id
        if msg.ack and not reduction:
            await acknowledge(db, link, msg.ack, True)
        if not reduction and path == "sync":
            out.event = await outgoing(db, link)
            if out.event and out.event.kind in {"activate", "connected", "resume"}:
                await s.license_state(db, host, expansion=True)
    if path == "pair":
        r.revision += 1
    await s.event(db, "sync", link.id, op=path, revision=r.revision)
    require((reduction or now() < utc(end)) and now() < utc(peer.until), 403)
    s.fence(host)
    await db.commit()
    return out


async def local_pair(db, host, secret):
    require(host.mode == "customer", 403)
    p = host.peers[0]
    require(p.profile == 1, 403)
    await s.license_state(db, host, expansion=True)
    await s.runtime(db, host)
    link = await db.get(m.Link, p.link)
    require(not link or (link.status == "registered" and link.epoch == p.epoch))
    intent = m.Link(**pair(host, p))
    s.check_peer(host, intent)
    msg = Envelope(
        nonce=uuid4(),
        link=p.link,
        epoch=p.epoch,
        token=secret,
        binding=identity(intent, p),
    )
    await db.rollback()
    try:
        await exchange(host, "pair", msg)
    except Exception:
        # Only a fresh mTLS response for the exact pair permits a local
        # intent. A timeout or an ordinary sync ACK confers no permission.
        reply = await exchange(host, "sync", msg.model_copy(update={"nonce": uuid4()}))
        require(
            reply.presented and not reply.allowed
            and reply.expires and now() < utc(reply.expires)
            and not (reply.ack or reply.event or reply.session or reply.grant),
            503,
        )
    await s.license_state(db, host, expansion=True)
    r = await s.runtime(db, host)
    link = await db.get(m.Link, p.link)
    if not link:
        link = intent
        db.add(link)
    require(link.status == "registered" and link.epoch == p.epoch)
    s.check_peer(host, link)
    link.status = "presented"
    link.version += 1
    r.revision += 1
    await db.flush()
    db.add(peer_row(p))
    await s.event(db, "sync", link.id, op="presented", revision=r.revision)
    s.fence(host)
    await db.commit()


async def exchange(host, path, msg):
    import asyncio

    require(host.mode == "customer" and callable(host.channel), 503)
    try:
        async with asyncio.timeout(2):
            reply = await host.channel(path, msg)
            require(
                isinstance(reply, Answer)
                and (reply.nonce, reply.link, reply.epoch)
                == (msg.nonce, msg.link, msg.epoch),
                503,
            )
            return reply
    except Exception:
        require(False, 503)


async def sync(db, host):
    require(host.mode == "customer", 403)
    peer = host.peers[0]
    await s.runtime(db, host)
    link = await s.locked(db, m.Link, peer.link)
    require(link.epoch == peer.epoch)
    if not link.closed:
        s.check_peer(host, link)
    ev = await outgoing(db, link)
    if link.closed:
        require(ev and ev.kind in REDUCE and now() < utc(peer.until), 403)
    ack = await db.scalar(
        select(m.Inbox.id)
        .where(m.Inbox.link == link.id, m.Inbox.epoch == link.epoch)
        .order_by(m.Inbox.seq.desc())
        .limit(1)
    )
    msg = Envelope(nonce=uuid4(), link=link.id, epoch=link.epoch, ack=ack, event=ev)
    await db.commit()
    reply = await exchange(host, "sync", msg)
    require(reply.ack == (ev.id if ev else None))
    inbound = reply.event
    if inbound and inbound.kind not in REDUCE:
        await s.license_state(
            db, host, expansion=inbound.kind in {"activate", "connected", "resume"}
        )
    r = await s.runtime(db, host)
    link = await s.locked(db, m.Link, peer.link)
    require(link.epoch == peer.epoch)
    active = await db.scalar(
        select(m.Peer).where(
            m.Peer.link == link.id,
            m.Peer.epoch == link.epoch,
            m.Peer.status == "active",
        )
    )
    if inbound and inbound.kind not in REDUCE:
        s.check_peer(host, link)
        require(active and active.pin == peer.pin and now() < utc(active.until), 403)
    if active:
        active.seen = now()
        if link.status == "unreachable":
            link.status = "connected"
            link.version += 1
    if reply.ack:
        await acknowledge(db, link, reply.ack, False)
    if inbound and await receive(db, link, inbound, False):
        r.revision += 1
    await s.event(db, "sync", link.id, op="sync", revision=r.revision)
    s.fence(host)
    await db.commit()
    return bool(ev or inbound)
