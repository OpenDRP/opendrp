"""Local inbox delivery. Broker messages are wake-ups, never customer records."""

import asyncio
from datetime import timedelta
from sqlalchemy import select
from fastapi import HTTPException
from app.models import customer as c, mssp as m
from app.models.user import User
from app.models.evidence import now
from app.core.session_policy import utc
from app.services.mssp import security as mf
from app.services.mssp.dto import require
from app.services.mssp.jobs import identity
from .security import audit, valid_member
from .support import evaluate, authorized


async def ticket_for_intent(db, i):
    origin = (
        await db.get(c.Event, i.event_id)
        if i.event_id
        else await db.get(c.Goal, i.goal_id)
    )
    return await db.get(c.Ticket, origin.ticket) if origin else None


async def notice(ctx, inbox, intent, ticket=None):
    if (
        not intent
        or intent.epoch != ctx.state.epoch
        or intent.period != ctx.period.id
        or intent.recipient != ctx.member.id
    ):
        return None
    try:
        ticket = await authorized(
            ctx, ticket or await ticket_for_intent(ctx.db, intent)
        )
    except HTTPException as exc:
        if exc.status_code != 404:
            raise
        return None
    return _notice_row(inbox, intent, ticket)


async def page_notices(ctx, rows):
    from .support import visible_tickets

    scoped = [
        (box, intent, ticket)
        for box, intent, ticket in rows
        if intent.epoch == ctx.state.epoch
        and intent.period == box.period == ctx.period.id
        and box.intent == intent.id
        and intent.recipient == ctx.member.id
    ]
    visible = {t.id for t in await visible_tickets(ctx, [row[2] for row in scoped])}
    return [
        _notice_row(box, intent, ticket)
        for box, intent, ticket in scoped
        if ticket.id in visible
    ]


def _notice_row(inbox, intent, ticket):
    return dict(
        ref=inbox.id,
        kind=intent.stage,
        time=utc(inbox.delivered),
        localTarget=ticket.ref,
    )


async def reminders(db, p, st):
    at = now()
    stmt = (
        select(c.Goal, c.Ticket)
        .join(c.Ticket, c.Goal.ticket == c.Ticket.id)
        .where(
            c.Goal.period == p.id,
            c.Goal.achieved.is_(None),
            c.Goal.breached_at.is_(None),
        )
        .order_by(c.Goal.due)
        .limit(100)
        .with_for_update(skip_locked=True)
    )
    for goal, ticket in await db.execute(stmt):
        stage = evaluate(goal, at)
        if stage == "running":
            continue
        if stage == "late":
            goal.breached_at = goal.due
        target = ticket.coordinator
        if not target:
            if stage == "late":
                await audit(db, "support", None, ticket.id, "unassigned", st.revision)
            continue
        exists = await db.scalar(
            select(c.Intent.id).where(
                c.Intent.goal_id == goal.id,
                c.Intent.stage == stage,
                c.Intent.recipient == target,
            )
        )
        if not exists:
            db.add(
                c.Intent(
                    id=None,
                    goal_id=goal.id,
                    stage=stage,
                    recipient=target,
                    epoch=st.epoch,
                    revision=st.revision,
                    period=p.id,
                    available=at,
                    status="pending",
                )
            )


async def deliver(db, ws, context):
    host = ws.host
    if tuple(context) != identity(host):
        return "stale"
    obs = ws.check()
    require(obs.connected, 403)
    _, _, until = await mf.license_state(db, host)
    r = await mf.runtime(db, host)
    peer = await mf.connected(db, host, await mf.locked(db, m.Link, obs.link))
    st = await mf.locked(db, c.State, 1)
    require(
        not st.frozen
        and (st.installation, st.incarnation, st.epoch)
        == (r.deployment, r.incarnation, r.epoch),
        403,
    )
    p = await db.scalar(
        select(c.Period).where(
            c.Period.link_id == obs.link,
            c.Period.epoch == obs.epoch,
            c.Period.ended.is_(None),
        )
    )
    require(p and p.package_version, 403)
    expiry = await db.scalar(
        select(c.Mandate.valid_until)
        .where(
            c.Mandate.period == p.id,
            c.Mandate.valid_from <= now(),
            c.Mandate.valid_until > now(),
            c.Mandate.revoked_at.is_(None),
            c.Mandate.category == "service",
        )
        .limit(1)
    )
    pack = await db.scalar(
        select(c.Package).where(
            c.Package.period == p.id, c.Package.version == p.package_version
        )
    )
    require(expiry and pack and pack.code == "support", 403)
    await reminders(db, p, st)
    at = now()
    deadlines = [utc(expiry), utc(until), peer, utc(obs.expires)]
    stmt = (
        select(c.Intent)
        .where(
            c.Intent.period == p.id,
            c.Intent.available <= at,
            (c.Intent.status == "pending")
            | ((c.Intent.status == "leased") & (c.Intent.lease <= at)),
        )
        .order_by(c.Intent.available)
        .limit(50)
        .with_for_update(skip_locked=True)
    )
    for item in await db.scalars(stmt):
        item.status = "leased"
        item.lease = at + timedelta(seconds=30)
        member = await db.get(c.Member, item.recipient, populate_existing=True)
        ticket = await ticket_for_intent(db, item)
        valid = (
            item.epoch == st.epoch
            and ticket
            and ticket.period == p.id
            and item.recipient in (ticket.author, ticket.coordinator)
            and member
            and member.period == p.id
            and valid_member(
                member, await db.get(User, member.person, populate_existing=True), now()
            )
        )
        if valid and ticket.publication:
            publication = await db.get(c.Publication, ticket.publication)
            valid = (
                publication
                and publication.period == p.id
                and publication.state == "approved"
                and utc(publication.expires) > at
            )
            if valid:
                right = await db.get(c.Mandate, publication.mandate)
                valid = (
                    right
                    and right.period == p.id
                    and right.digest == publication.source_digest
                    and right.revoked_at is None
                    and utc(right.valid_from) <= at < utc(right.valid_until)
                )
                if valid:
                    deadlines.extend([utc(right.valid_until), utc(publication.expires)])
        if valid:
            deadlines.append(utc(member.ends))
            if not await db.scalar(select(c.Inbox.id).where(c.Inbox.intent == item.id)):
                db.add(c.Inbox(intent=item.id, period=p.id, delivered=at))
        item.status = "delivered" if valid else "cancelled"
        await audit(db, "delivery", None, item.id, item.status, st.revision)
    await db.flush()
    require(ws.check() == obs and now() < min(deadlines), 403)
    await db.commit()
    return "checked"


def register_customer(worker, ws, factory):
    ws.check()
    if "customer.tick" in worker.tasks:
        raise RuntimeError("Already attached")

    @worker.task(name="customer.tick", shared=False, acks_late=True, ignore_result=True)
    def tick(deployment, incarnation, epoch):
        async def run():
            async with factory() as db:
                return await deliver(db, ws, (deployment, incarnation, epoch))

        return asyncio.run(run())

    worker.conf.beat_schedule = {
        **(worker.conf.beat_schedule or {}),
        "customer-delivery": dict(task=tick.name, args=identity(ws.host), schedule=2.0),
    }
