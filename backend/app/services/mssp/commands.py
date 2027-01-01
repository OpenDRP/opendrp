"""Versioned two-party administration. All mutations share the local EAM transaction."""

from datetime import timedelta
from uuid import uuid4
from sqlalchemy import select, func
from app.core.session_policy import utc
from app.models import mssp as m
from app.models.user import User
from app.models.evidence import now
from app.services.session_receipts import request_digest, issue_local_receipt
from app.services.legacy_effects import legacy_target
from .dto import require, Event
from . import security as s

SAFETY = {"suspend", "revoke", "isolate", "terminate", "release", "transfer"}
P = {"register", "offer", "reserve", "assign", "request", "approve", "release"}
X = {"enroll", "bind", "accept", "transfer"}


def pair(host, p):
    return dict(
        id=p.link,
        customer=p.customer,
        provider=host.provider,
        installation=p.installation,
        incarnation=p.incarnation,
        epoch=p.epoch,
        profile=p.profile,
        status="registered",
        version=1,
    )


async def send(db, link, kind, **fields):
    await db.flush()
    seq = 1 + (
        await db.scalar(
            select(func.max(m.Outbox.seq)).where(
                m.Outbox.link == link.id, m.Outbox.epoch == link.epoch
            )
        )
        or 0
    )
    msg = Event(id=uuid4(), seq=seq, kind=kind, **fields)
    body = msg.model_dump(mode="json", exclude_none=True)
    db.add(
        m.Outbox(
            id=msg.id,
            link=link.id,
            epoch=link.epoch,
            seq=seq,
            kind=kind,
            payload=body,
            digest=request_digest("mf.delivery", body),
            retry_at=now(),
            attempts=0,
        )
    )


async def used(db):
    return await db.scalar(
        select(func.count()).select_from(m.Slot).where(m.Slot.released.is_(None))
    )


async def preview_or_apply(db, b, host, c, preview=None, token=None, reauth=None):
    # A provider employee can stop their own assignment without gaining
    # administrative powers. The candidate is checked again after taking locks.
    own = (
        c.op == "revoke"
        and host.mode == "provider"
        and c.ref
        and await db.scalar(
            select(m.Assignment.id).where(
                m.Assignment.operator == c.ref,
                m.Assignment.link == c.link,
                m.Assignment.person == b.user_id,
            )
        )
    )
    admin = not own and c.op not in {"request", "approve"}
    require(c.op not in (X if host.mode == "provider" else P), 403)
    require((c.email is not None) == (c.op == "enroll"), 422)
    require((c.incident is not None) == (c.op == "accept"), 422)
    g, r, cap = await s.human(
        db,
        b,
        host,
        admin=admin,
        safety=c.op in SAFETY,
        expansion=c.op not in {"request", "approve", "accept"},
    )
    require(not g.actor.mf_only, 403)
    prior = await db.scalar(
        select(m.Command).where(m.Command.actor == b.user_id, m.Command.key == c.key)
    )
    digest = request_digest("mf.command", c.model_dump(mode="json"))
    if prior:
        require(
            prior.family == b.family_id
            and prior.digest == digest
            and prior.epoch == r.epoch
        )
        if prior.applied:
            require(prior.id == preview)
            result = dict(
                correlation_id=prior.id, state="applied", version=prior.version
            )
            await g.finish()
            return result
    link = await db.get(m.Link, c.link, with_for_update=True, populate_existing=True)
    if c.op == "register":
        require(not link and c.version == 0 and c.ref)
        link = m.Link(**pair(host, host.peer(c.link)))
    else:
        require(link and (not link.closed or c.op in {"transfer", "release"}), 404)
    if own:
        current = await s.locked(db, m.Assignment, own)
        require(
            current.link == link.id
            and current.operator == c.ref
            and current.person == g.actor.id
            and current.employment == b.version
            and not current.revoked,
            403,
        )
    elif not admin:
        await s.assignment(
            db, link, g.actor, "supervisor" if c.op == "approve" else "operator"
        )
    require(c.version == (0 if c.op == "register" else link.version))
    if c.op not in SAFETY and c.op != "rotate":
        g.deadlines.add(utc(s.check_peer(host, link).until))
    impact = {
        "revision": r.revision,
        "link": link.version,
        "context": g.context(),
        "command": digest,
        "epoch": r.epoch,
        "state": link.status,
        "capacity": cap,
    }
    if c.op == "rotate":
        await s.require_fresh_peer(db, host, link)
    if c.op == "accept":
        q = await s.locked(db, m.Request, c.ref)
        require(
            q.link == link.id
            and q.state == "approved"
            and q.epoch == link.epoch
            and now() < utc(q.ends)
        )
        person = await s.representative(db, link, q.operator)
        shape, _ = await s.project(g, c.incident, person)
        impact["shape"] = shape
    if c.op not in SAFETY:
        p = host.peer(c.link)
        impact["peer"] = [
            str(p.installation),
            str(p.customer),
            p.pin,
            p.profile,
            p.epoch,
            p.until.isoformat(),
            str(p.incarnation),
        ]
    target = request_digest("mf.target", impact)
    if preview is None:
        require(not prior)
        row = m.Command(
            id=uuid4(),
            actor=b.user_id,
            family=b.family_id,
            link=link.id,
            key=c.key,
            digest=digest,
            target=target,
            epoch=r.epoch,
            revision=r.revision,
            version=link.version,
            license_version=g.license_version,
            until=min(now() + timedelta(minutes=5), *g.deadlines),
            result="pending",
        )
        db.add(row)
        reply = dict(
            preview=row.id,
            version=c.version,
            action=c.op,
            state=link.status,
            expires=row.until,
            impact="withdraw" if c.op in SAFETY else c.op,
            confirmation=legacy_target(target),
        )
    else:
        require(
            prior
            and prior.id == preview
            and prior.target == target
            and now() < utc(prior.until)
        )
        if reauth:
            tok, expires = await issue_local_receipt(
                db,
                b,
                "identity",
                legacy_target(target),
                reauth.password.get_secret_value(),
                reauth.code.get_secret_value(),
            )
            return dict(receipt=tok, expires=expires)
        await g.confirm("identity", target, token)
        if c.op not in SAFETY:
            s.fence(host)
        reply = await mutate(g, r, host, link, c, cap, impact)
        g.deadlines.add(utc(prior.until))
        prior.applied = now()
        prior.result = "applied"
        r.revision += 1
        if c.op != "register":
            link.version += 1
        prior.version = link.version
        reply.update(correlation_id=prior.id, version=link.version, state=link.status)
    await s.event(
        db,
        "control",
        link.id,
        b.user_id,
        c.op if preview else "preview",
        revision=r.revision,
    )
    if c.op not in SAFETY:
        s.fence(host)
    await g.finish()
    return reply


async def mutate(g, r, host, link, c, cap, impact):
    db = g.db
    who = g.actor.id
    at = now()
    op = c.op
    reply = {}
    if op == "register":
        require(link.installation != r.deployment and c.ref)
        db.add(
            m.Customer(
                id=link.customer,
                code=uuid4().hex[:16],
                owner=who,
                mandate=c.ref,
                status="registered",
                version=1,
            )
        )
        db.add(link)
    elif op == "offer":
        require(link.status in {"registered", "prepared"} and not link.accepted)
        old = await db.get(m.Offer, link.id)
        if old:
            require(old.used is None)
            old.version += 1
        else:
            old = m.Offer(link=link.id, version=1)
            db.add(old)
        secret = s.one_time()
        old.digest = s.token_hash(secret)
        old.until = min(at + timedelta(minutes=15), utc(host.peer(link.id).until))
        link.status = "prepared"
        reply.update(secret=secret, expires=old.until)
    elif op == "confirm":
        require(link.status in {"presented", "paired"} and link.confirmed is None)
        if host.mode == "provider":
            offer = await s.locked(db, m.Offer, link.id)
            require(offer.used and at < utc(offer.until))
        else:
            await send(db, link, "confirm")
        link.confirmed = at
        if link.accepted:
            link.status = "paired"
    elif op == "reserve":
        require(link.status == "paired" and link.confirmed and link.accepted)
        require(at < utc((await s.locked(db, m.Offer, link.id)).until))
        slot = await db.scalar(
            select(m.Slot).where(m.Slot.link == link.id, m.Slot.released.is_(None))
        )
        if not slot:
            require(await used(db) < cap)
            db.add(
                m.Slot(
                    link=link.id,
                    installation=link.installation,
                    customer=link.customer,
                    reserved=at,
                    version=1,
                )
            )
        link.status = "reserved"
        await send(db, link, "activate")
    elif op == "enroll":
        from app.core.security import hash_password_async
        from app.services.invitations import issue_invitation

        g.deadlines.add(await s.connected(db, host, link))
        q = await s.locked(db, m.Request, c.ref)
        require(
            q.link == link.id
            and q.epoch == link.epoch
            and q.state == "approved"
            and at < utc(q.ends)
        )
        require(
            not await db.scalar(
                select(User.id).where(func.lower(User.email) == c.email.lower())
            )
        )
        person = User(
            email=c.email.lower(),
            role="viewer",
            access_mode="managed",
            mf_only=True,
            password_hash=await hash_password_async(s.one_time()),
            must_enrol_mfa=True,
            must_change_password=False,
            local_recovery_ready=False,
        )
        db.add(person)
        secret, expiry = issue_invitation(person)
        await db.flush()
        reply.update(person=person.id, secret=secret, expires=expiry)
    elif op in {"assign", "bind", "request", "approve", "accept"}:
        g.deadlines.add(await s.connected(db, host, link))
        reply = await personnel(g, link, c, impact)
    elif op in {"isolate", "suspend", "terminate", "revoke"}:
        require(c.ref is not None if op == "revoke" else c.ref is None, 422)
        if op == "suspend":
            require(link.status in {"connected", "unreachable"})
        if op == "revoke":
            target = m.Assignment if host.mode == "provider" else m.Actor
            require(
                await db.scalar(
                    select(target.id)
                    .where(
                        target.link == link.id,
                        target.operator == c.ref,
                        target.revoked.is_(None),
                    )
                    .with_for_update()
                ),
                404,
            )
        await s.close_access(db, link, op, c.ref, op != "suspend")
        if op != "revoke":
            link.confirmed = link.accepted = None
            link.status = {
                "suspend": "suspended",
                "isolate": "incident",
                "terminate": "revoked",
            }[op]
        if op == "terminate":
            link.closed = at
        await send(db, link, op, operator=c.ref)
    elif op == "resume":
        require(link.status == "suspended" and not link.confirmed)
        require(await db.scalar(
            select(m.Peer.id).where(
                m.Peer.link == link.id, m.Peer.status == "active",
                m.Peer.epoch == link.epoch, m.Peer.until > at,
                m.Peer.pin == host.peer(link.id).pin,
            )
        ), 403)
        link.confirmed = at
        await send(db, link, "resume")
        if link.accepted:
            link.status = "connected"
    elif op == "rotate":
        p = host.peer(link.id)
        require(
            p.epoch > link.epoch
            and (p.installation, p.customer) == (link.installation, link.customer)
            and at < utc(p.until)
        )
        await s.close_access(db, link, "rotate", terminal=True)
        link.incarnation = p.incarnation
        link.epoch = p.epoch
        link.profile = p.profile
        link.confirmed = link.accepted = None
        link.status = "registered"
        g.deadlines.add(utc(p.until))
        offer = await db.get(m.Offer, link.id)
        if offer:
            await db.delete(offer)
    elif op in {"transfer", "release"}:
        require(link.closed and link.status == "revoked" and c.ref)
        require(
            host.retirement
            and host.retirement(link.id, link.epoch, c.ref, who) is True,
            403,
        )
        if op == "release":
            cust = await s.locked(db, m.Customer, link.customer)
            require(cust.owner != who, 403)
            slot = await db.scalar(
                select(m.Slot)
                .where(m.Slot.link == link.id, m.Slot.released.is_(None))
                .with_for_update()
            )
            require(slot)
            slot.released = at
            slot.evidence = c.ref
            slot.version += 1
            cust.status = link.status = "released"
        else:
            link.status = "transferred"
            await send(db, link, "transfer")
    else:
        require(False, 422)
    return reply


async def personnel(g, link, c, impact):
    db = g.db
    at = now()
    who = g.actor.id
    if c.op == "assign":
        require(
            c.person and c.person != who and c.team and c.until and c.until > at, 422
        )
        person = await s.locked(db, User, c.person)
        previous = await db.scalar(
            select(m.Assignment)
            .where(
                m.Assignment.link == link.id,
                m.Assignment.person == person.id,
                m.Assignment.revoked.is_(None),
            )
            .with_for_update()
        )
        if previous:
            require(previous.employment != person.access_version or utc(previous.ends) <= at)
            await s.close_access(db, link, "employment", previous.operator, terminal=True)
            await send(db, link, "revoke", operator=previous.operator)
            await db.flush()
        row = m.Assignment(
            id=uuid4(),
            link=link.id,
            operator=uuid4(),
            person=person.id,
            team=c.team,
            employment=person.access_version,
            permission=c.permission,
            starts=at,
            ends=c.until,
            version=1,
        )
        db.add(row)
        await db.flush()
        await s.assignment(db, link, person, c.permission)
        return dict(operator=row.operator)
    if c.op == "request":
        require(
            c.purpose in {"review", "urgent"}
            and (c.purpose != "urgent" or c.minutes <= 15),
            422,
        )
        row = await s.assignment(db, link, g.actor, "operator")
        end = min(utc(row.ends), at + timedelta(minutes=c.minutes), *g.deadlines)
        q = m.Request(
            id=uuid4(),
            link=link.id,
            epoch=link.epoch,
            operator=row.operator,
            purpose=c.purpose,
            version=1,
            opened=at,
            ends=end,
            state="pending",
            minutes=c.minutes,
        )
        db.add(q)
        await db.flush()
        db.add(
            m.Grant(
                id=q.id,
                request=q.id,
                link=link.id,
                operator=row.operator,
                epoch=link.epoch,
                person=who,
                family=g.binding.family_id,
                starts=at,
                ends=end,
                policy=g.policy.revision,
                credential=g.actor.access_version,
                version=1,
                status="pending",
                reason=q.purpose,
                code=uuid4(),
            )
        )
        return dict(request=q.id)
    require(c.ref, 422)
    q = await s.locked(db, m.Request, c.ref)
    require(q.link == link.id and q.epoch == link.epoch and at < utc(q.ends))
    g.deadlines.add(utc(q.ends))
    if c.op == "bind":
        require(q.state == "approved" and c.person and c.person != who)
        person = await s.locked(db, User, c.person)
        require(
            person.mf_only
            and person.is_active
            and person.access_mode == "managed"
            and not person.local_recovery_ready
            and person.role == "viewer"
            and not person.must_enrol_mfa
            and not person.must_change_password
            and person.totp_enabled_at
        )
        require(not await db.scalar(
            select(m.Actor.id).where(
                (m.Actor.person == person.id)
                | ((m.Actor.link == link.id) & (m.Actor.operator == q.operator))
            )
        ))
        db.add(
            m.Actor(
                link=link.id,
                operator=q.operator,
                person=person.id,
                employment=person.access_version,
                approval=c.key,
                kind="restricted",
            )
        )
        return {}
    if c.op == "approve":
        require(q.state == "pending")
        grant = await s.locked(db, m.Grant, q.id)
        require(grant.person != who and grant.status == "pending", 403)
        team = await s.assignment(db, link, g.actor, "supervisor")
        row = await s.assignment(
            db, link, await s.locked(db, User, grant.person), "operator"
        )
        require(
            team.team == row.team
            and row.operator == q.operator
            and grant.policy == g.policy.revision,
            403,
        )
        q.ends = grant.ends = min(
            utc(q.ends), utc(team.ends), utc(row.ends), *g.deadlines
        )
        q.state = grant.status = "approved"
        await send(
            db,
            link,
            "approve",
            operator=q.operator,
            request=q.id,
            starts=utc(q.opened),
            ends=q.ends,
            purpose=q.purpose,
            minutes=q.minutes,
        )
    else:
        require(c.op == "accept" and q.state == "approved" and c.minutes <= q.minutes)
        person = await s.representative(db, link, q.operator)
        q.ends = min(utc(q.ends), at + timedelta(minutes=c.minutes), *g.deadlines)
        q.state = "accepted"
        db.add(
            m.Grant(
                id=q.id,
                request=q.id,
                link=link.id,
                operator=q.operator,
                epoch=link.epoch,
                person=person.id,
                starts=at,
                ends=q.ends,
                policy=g.policy.revision,
                credential=person.access_version,
                version=1,
                status="accepted",
                incident=c.incident,
                reason=q.purpose,
                shape=impact["shape"],
                code=uuid4(),
            )
        )
        await send(db, link, "accepted", request=q.id, ends=q.ends)
    q.version += 1
    db.add(
        m.Decision(
            request=q.id,
            actor=who,
            stage=c.op,
            version=q.version,
            at=at,
            evidence=c.key,
        )
    )
    return {}
