"""Online dual control. A meeting code is never a bearer credential for an incident."""

from datetime import timedelta
from time import monotonic
from uuid import uuid4
from sqlalchemy import select, update
from app.core.session_policy import utc
from app.models import mssp as m
from app.models.evidence import now
from app.models.session_policy import FamilyAssurance
from app.services.access_sessions import SessionBinding
from .dto import require, Envelope, Answer
from .delivery import exchange
from . import security as s


async def eligible(db, host, b, ref):
    from fastapi import HTTPException

    try:
        g, r, _ = await s.human(db, b, host)
    except HTTPException:
        # An authorization refusal is not evidence of a licence change.
        # Re-read the local signed state under its writer lock before acting.
        await db.rollback()
        if not await s.suspend_if_unlicensed(db, host):
            await db.rollback()
        raise
    if host.mode == "provider":
        return await workforce(db, host, g, b, ref)
    grant = await db.get(m.Grant, ref, populate_existing=True, with_for_update=True)
    require(
        grant
        and grant.person == b.user_id
        and grant.credential == b.version
        and grant.policy == g.policy.revision
        and grant.status in {"accepted", "operating"}
        and utc(grant.starts) <= now() < utc(grant.ends),
        404,
    )
    link = await s.locked(db, m.Link, grant.link)
    require(link.epoch == grant.epoch, 404)
    g.deadlines.update((await s.connected(db, host, link), utc(grant.ends)))
    require(
        grant.incident
        and (await s.representative(db, link, grant.operator)).id == b.user_id,
        404,
    )
    return g, link, grant


async def workforce(db, host, g, b, ref):
    """Read the exact intersection once under the policy and service writer locks."""
    from app.models.access import (
        AccessUserGroup as Group,
        AccessUserGroupMember as Member,
    )

    row = (
        await db.execute(
            select(m.Grant, m.Link, m.Peer, m.Assignment)
            .select_from(m.Grant)
            .join(m.Link, m.Link.id == m.Grant.link)
            .join(m.Peer, m.Peer.link == m.Link.id)
            .join(m.Slot, m.Slot.link == m.Link.id)
            .join(m.Assignment, m.Assignment.operator == m.Grant.operator)
            .join(Group, Group.id == m.Assignment.team)
            .join(Member, Member.group_id == Group.id)
            .where(
                m.Grant.id == ref,
                m.Grant.status.in_(["accepted", "operating"]),
                m.Grant.person == b.user_id,
                m.Grant.family == b.family_id,
                m.Grant.credential == b.version,
                m.Grant.policy == g.policy.revision,
                m.Link.status == "connected",
                m.Link.epoch == m.Grant.epoch,
                m.Peer.epoch == m.Link.epoch,
                m.Peer.status == "active",
                m.Slot.released.is_(None),
                m.Slot.customer == m.Link.customer,
                m.Slot.installation == m.Link.installation,
                m.Assignment.link == m.Link.id,
                m.Assignment.person == b.user_id,
                m.Assignment.employment == b.version,
                m.Assignment.permission == "operator",
                m.Assignment.revoked.is_(None),
                Group.is_active,
                Member.user_id == b.user_id,
            )
            .execution_options(populate_existing=True)
            .with_for_update(of=(m.Grant, m.Link, m.Peer, m.Slot, m.Assignment))
        )
    ).one_or_none()
    require(row and g.actor.is_active and not g.actor.mf_only, 404)
    grant, link, active, appointment = row
    peer = s.check_peer(host, link)
    g.deadlines.update(
        utc(t) for t in (grant.ends, appointment.ends, active.until, peer.until)
    )
    require(
        active.pin == peer.pin
        and max(utc(grant.starts), utc(appointment.starts)) <= now() < min(g.deadlines),
        404,
    )
    return g, link, grant


async def meeting(db, host, b, ref):
    require(host.mode == "provider", 403)
    g, link, a = await eligible(db, host, b, ref)
    await db.execute(
        update(m.Meeting)
        .where(m.Meeting.grant_id == ref, m.Meeting.used.is_(None))
        .values(used=now())
    )
    secret = s.one_time()
    end = min(now() + timedelta(minutes=2), *g.deadlines)
    a.peer_session = None
    a.status = "accepted"
    a.version += 1
    db.add(
        m.Meeting(
            grant_id=ref, digest=s.token_hash(secret), until=end, family=b.family_id
        )
    )
    await s.event(db, "access", ref, b.user_id, "meeting", revision=link.version)
    await g.finish()
    return dict(code=secret, expires=end)


async def authorize(db, host, path, msg):
    """Technical check of a previously bound P family. Never refresh or extend it."""
    require(
        host.mode == "provider"
        and msg.grant
        and not (msg.ack or msg.event or msg.binding),
        403,
    )
    # This unlocked lookup supplies only a candidate binding. Revalidate
    # its user, version, family and grant under the effect locks below.
    candidate = (
        await db.execute(
            select(m.Grant, FamilyAssurance)
            .join(FamilyAssurance, FamilyAssurance.family_id == m.Grant.family)
            .where(m.Grant.id == msg.grant, m.Grant.link == msg.link)
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    require(candidate, 403)
    a, proof = candidate
    b = SessionBinding(
        a.person, a.family, a.credential, proof.method, int(utc(a.ends).timestamp())
    )
    g, link, a = await eligible(db, host, b, msg.grant)
    require(link.id == msg.link and link.epoch == msg.epoch, 403)
    if path == "redeem":
        require(msg.token and not msg.session and a.status == "accepted", 403)
        t = await db.scalar(
            select(m.Meeting)
            .where(
                m.Meeting.grant_id == a.id,
                m.Meeting.family == a.family,
                m.Meeting.digest == s.token_hash(msg.token.get_secret_value()),
                m.Meeting.used.is_(None),
            )
            .with_for_update()
        )
        require(t and now() < utc(t.until), 403)
        t.used = now()
        g.deadlines.add(utc(t.until))
        a.peer_session = uuid4()
        a.status = "operating"
        a.version += 1
    else:
        require(
            path == "check"
            and not msg.token
            and msg.session
            and msg.session == a.peer_session
            and a.status == "operating",
            403,
        )
    deadline = min(now() + timedelta(seconds=2), *g.deadlines)
    reply = Answer(
        nonce=msg.nonce,
        link=link.id,
        epoch=link.epoch,
        grant=a.id,
        session=a.peer_session,
        expires=deadline,
        allowed=True,
    )
    await s.event(db, "access", a.id, a.person, path, revision=link.version)
    s.fence(host)
    await g.finish()
    return reply


async def local(db, host, b, ref, code=None):
    require(host.mode == "customer", 403)
    _, link, a = await eligible(db, host, b, ref)
    if code is None:
        require(
            a.family == b.family_id and a.status == "operating" and a.peer_session, 404
        )
    else:
        require(not a.family or a.family == b.family_id, 404)
    version = (link.version, a.version, a.incident, a.shape, a.operator)
    msg = Envelope(
        link=link.id,
        epoch=link.epoch,
        nonce=uuid4(),
        grant=ref,
        token=code,
        session=a.peer_session if code is None else None,
    )
    await db.rollback()
    start = monotonic()
    try:
        reply = await exchange(host, "check" if code is None else "redeem", msg)
    except Exception:
        # No resumption using a cached positive result after loss of contact.
        await db.execute(
            update(m.Grant)
            .where(
                m.Grant.id == ref,
                m.Grant.person == b.user_id,
                m.Grant.version == version[1],
                m.Grant.status.in_(["operating", "accepted"]),
            )
            .values(
                status="revoked",
                reason="unreachable",
                peer_session=None,
                version=m.Grant.version + 1,
            )
        )
        await s.event(db, "denied", ref, b.user_id, "unreachable", "denied")
        await db.commit()
        raise
    require(
        reply.allowed
        and reply.grant == ref
        and reply.expires
        and reply.session
        and (code is not None or reply.session == msg.session)
        and now() < reply.expires
        and monotonic() - start < 2,
        503,
    )
    g, link, a = await eligible(db, host, b, ref)
    require((link.version, a.version, a.incident, a.shape, a.operator) == version, 404)
    deadline = min(*g.deadlines, reply.expires)
    g.deadlines.add(deadline)
    shape, fields = await s.project(g, a.incident, g.actor)
    require(a.shape == shape, 404)
    if code is not None:
        a.peer_session = reply.session
        a.family = b.family_id
        a.status = "operating"
        a.version += 1
        result = dict(state="operating", expires=a.ends)
    else:
        require(a.family == b.family_id and a.peer_session == reply.session, 404)
        result = dict(code=a.code, **fields)
    await s.event(
        db,
        "access",
        ref,
        b.user_id,
        "start" if code is not None else "projection",
        revision=link.version,
    )
    s.fence(host)
    require(monotonic() - start < 2, 503)
    await g.finish()
    require(now() < deadline and monotonic() - start < 2, 503)
    return result
