"""Customer requests remain local. Only closed codes can appear in history."""

from datetime import timedelta
from typing import Literal
from uuid import uuid4, UUID
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, func, bindparam
from sqlalchemy.orm import aliased
from app.core.session_policy import utc
from app.models import customer as c
from app.models.evidence import now
from app.models.user import User
from app.services.mssp.dto import require
from .security import valid_member


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Request(Strict):
    key: UUID
    category: Literal["verify", "clarify", "scope", "report"]
    card: UUID | None = None
    previous: UUID | None = None


class Action(Strict):
    key: UUID
    expectedVersion: int = Field(strict=True, ge=1)
    action: Literal[
        "handover", "respond", "ask", "clarify", "propose", "accept", "dispute"
    ]
    evidence: UUID | None = None


TRANSITIONS = {
    "handover": ("coordinator", {"assigned"}, "handed_over"),
    "respond": ("coordinator", {"handed_over", "disputed"}, "in_progress"),
    "ask": ("coordinator", {"assigned", "handed_over", "in_progress"}, "waiting"),
    "clarify": ("member", {"waiting"}, None),
    "propose": ("coordinator", {"in_progress"}, "proposed"),
    "accept": ("member", {"proposed"}, "accepted"),
    "dispute": ("member", {"proposed"}, "disputed"),
}


def transition(ticket, role, action):
    actor, allowed, after = TRANSITIONS[action]
    require(actor == role, 403)
    require(ticket.state in allowed and (after or ticket.previous), 409)
    ticket.state, ticket.previous = (
        after or ticket.previous,
        ticket.state if action == "ask" else None,
    )
    ticket.version += 1


def evaluate(goal, at):
    if goal.achieved:
        return "late" if utc(goal.achieved) > utc(goal.due) else "achieved"
    if at > utc(goal.due):
        return "late"
    if at == utc(goal.due):
        return "due"
    if at >= utc(goal.due) - timedelta(seconds=goal.target_seconds / 5):
        return "warning"
    return "running"


def queue(ctx, recipient, stage, *, event=None, goal=None):
    ctx.db.add(
        c.Intent(
            period=ctx.period.id,
            recipient=recipient,
            stage=stage,
            event_id=event,
            goal_id=goal,
            epoch=ctx.state.epoch,
            revision=ctx.state.revision,
            status="pending",
            available=now(),
        )
    )


async def record(ctx, ticket, action, attestation=None):
    ticket.last_seq += 1
    item = c.Event(
        period=ticket.period,
        id=uuid4(),
        ticket=ticket.id,
        seq=ticket.last_seq,
        code=action,
        reason_code=action,
        actor=ctx.actor.id,
        authority_version=ctx.state.revision,
        recorded_at=now(),
        attestation_ref=attestation,
    )
    ctx.db.add(item)
    await ctx.db.flush()
    recipient = (
        ticket.coordinator
        if ticket.author == getattr(ctx.member, "id", None) or action == "assign"
        else ticket.author
    )
    if recipient:
        queue(ctx, recipient, action, event=item.id)
    return item.recorded_at


async def create(ctx, cmd):
    from .publications import visible

    require(ctx.member.kind == "member" and ctx.package.code == "support", 403)
    prior = None
    if cmd.previous:
        prior = await ticket_for(ctx, cmd.previous)
        require(prior.state == "accepted")
    card = await visible(ctx, cmd.card) if cmd.card else None
    require(not card or card[0].kind != "report", 404)
    ticket = c.Ticket(
        period=ctx.period.id,
        id=uuid4(),
        ref=uuid4(),
        author=ctx.member.id,
        version=1,
        state="registered",
        publication=card[0].id if card else None,
        priority="normal",
        category=cmd.category,
        created=now(),
        last_seq=0,
        package_version=ctx.package.version,
        predecessor=prior.id if prior else None,
    )
    ctx.db.add(ticket)
    await ctx.db.flush()
    for kind, seconds in ctx.package.targets.get(ticket.priority, {}).items():
        ctx.db.add(
            c.Goal(
                period=ticket.period,
                ticket=ticket.id,
                kind=kind,
                target_seconds=seconds,
                due=ticket.created + timedelta(seconds=seconds),
                version=1,
            )
        )
    await record(ctx, ticket, "registered")
    return ticket


async def priority_snapshot(ctx, ref):
    ticket = await ctx.db.scalar(
        select(c.Ticket)
        .where(c.Ticket.period == ctx.period.id, c.Ticket.ref == ref)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    require(ticket and ticket.state != "accepted", 404)
    package = await ctx.db.scalar(
        select(c.Package).where(
            c.Package.period == ctx.period.id,
            c.Package.version == ticket.package_version,
        )
    )
    require(package and package.code == "support", 409)
    goals = (
        await ctx.db.scalars(
            select(c.Goal)
            .where(c.Goal.ticket == ticket.id, c.Goal.period == ctx.period.id)
            .order_by(c.Goal.kind)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).all()
    return ticket, package, goals


async def set_priority(ctx, ref, priority):
    ticket, package, goals = await priority_snapshot(ctx, ref)
    require(priority in ("normal", "high") and ticket.priority != priority, 409)
    limits = package.targets.get(priority, {})
    ticket.priority = priority
    ticket.version += 1
    # The event and immutable original package reproduce every previous horizon.
    # Never introduce an absent target or rewrite an already observed outcome.
    for goal in goals:
        seconds = limits.get(goal.kind)
        if goal.achieved or not seconds or seconds >= goal.target_seconds:
            continue
        goal.target_seconds = seconds
        goal.due = utc(ticket.created) + timedelta(seconds=seconds)
        goal.version += 1
    await record(ctx, ticket, "priority_" + priority)


async def routing_alerts(ctx):
    """One aggregate per open request, with no publication or author details."""
    from sqlalchemy import exists

    require(ctx.member is None and ctx.actor.role == "admin", 403)
    stamp = now()
    live = exists(
        select(c.Member.id)
        .join(User, User.id == c.Member.person)
        .where(
            c.Member.id == c.Ticket.coordinator,
            c.Member.period == c.Ticket.period,
            c.Member.kind == "coordinator",
            c.Member.revoked.is_(None),
            c.Member.employment == User.access_version,
            c.Member.starts <= stamp,
            c.Member.ends > stamp,
            User.is_active,
            ~User.cx_only,
            ~User.mf_only,
            ~User.must_change_password,
            ~User.must_enrol_mfa,
        )
    )
    return await ctx.db.scalar(
        select(func.count(c.Ticket.id.distinct()))
        .join(c.Goal, c.Goal.ticket == c.Ticket.id)
        .where(
            c.Ticket.period == ctx.period.id,
            c.Ticket.state != "accepted",
            c.Goal.period == ctx.period.id,
            c.Goal.achieved.is_(None),
            c.Goal.due < stamp,
            ~live,
        )
    )


async def assign(ctx, ticket, member):
    require(
        ticket.period == member.period == ctx.period.id
        and ticket.state != "accepted"
        and member.kind == "coordinator",
        409,
    )
    require(
        valid_member(member, await ctx.db.get(User, member.person), now())
        and member.person != ctx.actor.id,
        403,
    )
    ticket.coordinator = member.id
    if ticket.state == "registered":
        ticket.state = "assigned"
    ticket.version += 1
    await record(ctx, ticket, "assign")


async def authorized(ctx, t):
    from .publications import visible

    require(
        ctx.package.code == "support"
        and t
        and t.period == ctx.period.id
        and ctx.member.id
        == (t.author if ctx.member.kind == "member" else t.coordinator),
        404,
    )
    if t.publication:
        require(ctx.observation.connected, 403)
        p = await ctx.db.get(c.Publication, t.publication)
        require(p and p.period == ctx.period.id, 404)
        if ctx.member.kind == "coordinator":
            await referenced(ctx, t, p)
        else:
            await visible(ctx, p.ref)
    return t


async def ticket_for(ctx, ref):
    t = await ctx.db.scalar(
        select(c.Ticket)
        .where(c.Ticket.ref == ref, c.Ticket.period == ctx.period.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return await authorized(ctx, t)


async def advance(ctx, t, cmd):
    require(t.version == cmd.expectedVersion)
    require(
        (cmd.action in {"handover", "respond", "propose"})
        == (cmd.evidence is not None),
        422,
    )
    transition(t, ctx.member.kind, cmd.action)
    stamp = await record(ctx, t, cmd.action, cmd.evidence)
    kind = {"respond": "reaction", "propose": "result"}.get(cmd.action)
    if kind:
        goal = await ctx.db.scalar(
            select(c.Goal)
            .where(c.Goal.ticket == t.id, c.Goal.kind == kind)
            .with_for_update()
        )
        if goal and not goal.achieved:
            goal.achieved = stamp
            goal.version += 1
            if stamp > utc(goal.due):
                goal.breached_at = goal.due
    return t


async def detail(ctx, t):
    goals = (await ctx.db.scalars(select(c.Goal).where(c.Goal.ticket == t.id))).all()
    events = (
        await ctx.db.scalars(
            select(c.Event)
            .where(c.Event.ticket == t.id)
            .order_by(c.Event.seq.desc())
            .limit(50)
        )
    ).all()
    return dict(
        ref=t.ref,
        version=t.version,
        status=t.state,
        category=t.category,
        priority=t.priority,
        recordedAt=utc(t.created),
        goals=[
            dict(kind=x.kind, due=utc(x.due), status=evaluate(x, now())) for x in goals
        ],
        visibleEvents=[
            dict(code=x.code, at=utc(x.recorded_at)) for x in reversed(events)
        ],
    )


async def referenced(ctx, ticket, publication):
    # A routing decision does not convey the evidence itself. Author and
    # coordinator must both remain entitled to the complete local subject.
    from .publications import source, mandate

    require(
        publication
        and publication.period == ctx.period.id
        and publication.state == "approved"
        and publication.kind != "report"
        and utc(publication.expires) > now(),
        404,
    )
    recipient = (
        await ctx.db.execute(
            select(c.Member, User)
            .join(User, User.id == c.Member.person)
            .join(c.Recipient, c.Recipient.member == c.Member.id)
            .where(
                c.Member.id == ticket.author,
                c.Member.period == ctx.period.id,
                c.Member.kind == "member",
                c.Recipient.period == ctx.period.id,
                c.Recipient.publication == publication.id,
                c.Recipient.employment == User.access_version,
                c.Recipient.ended.is_(None),
            )
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    require(recipient and valid_member(*recipient, now()), 404)
    right = await mandate(ctx, publication.mandate, "source")
    ctx.g.deadlines.update([utc(recipient[0].ends), utc(publication.expires)])
    for user in (recipient[1], ctx.actor):
        digest, _, _ = await source(ctx, publication.kind, publication.object_ref, user)
        require(digest == right.digest == publication.source_digest, 404)


async def _visible_ids(ctx, keys):
    """Resolve links inside this transaction, via the same gates as a card page."""
    from .publications import listing

    if not keys or not ctx.observation.connected:
        return set()
    require(ctx.member.kind == "member" and ctx.actor.cx_only, 403)
    rows = (
        await ctx.db.execute(
            select(c.Publication.id, c.Publication.ref, c.Publication.kind)
            .where(
                c.Publication.period == ctx.period.id,
                c.Publication.id.in_(keys),
                c.Publication.kind.in_(("asset", "finding", "case")),
            )
            .order_by(c.Publication.ref)
        )
    ).all()
    allowed = set()
    for kind in sorted({row.kind for row in rows}):
        refs = {card["ref"] for card in await listing(ctx, kind)}
        allowed.update(row.id for row in rows if row.kind == kind and row.ref in refs)
    return allowed


async def visible_tickets(ctx, tickets):
    if ctx.package.code != "support":
        return []
    if ctx.member.kind == "member":
        own = [
            x
            for x in tickets
            if x.period == ctx.period.id and x.author == ctx.member.id
        ]
        links = await _visible_ids(ctx, {x.publication for x in own if x.publication})
        return [x for x in own if not x.publication or x.publication in links]

    from .publications import routed

    assigned = [
        x
        for x in tickets
        if x.period == ctx.period.id and x.coordinator == ctx.member.id
    ]
    routed_links = await routed(ctx, assigned)
    return [
        x
        for x in assigned
        if not x.publication or (x.publication, x.author) in routed_links
    ]


def _outcome_query():
    # UNIQUE(ticket, kind) makes each side zero or one. Counting the
    # parent once preserves unspecified targets without COUNT(DISTINCT).
    fields = []
    stmt = select(c.Ticket.publication, func.count()).select_from(c.Ticket)
    for name in ("reaction", "result"):
        target = aliased(c.Goal)
        stmt = stmt.outerjoin(
            target,
            (target.period == c.Ticket.period)
            & (target.ticket == c.Ticket.id)
            & (target.kind == name),
        )
        fields.extend(
            (
                func.count(target.id),
                func.count(target.achieved),
                func.count().filter(target.achieved <= target.due),
                func.count().filter(
                    target.achieved.is_(None), target.due < bindparam("stamp")
                ),
            )
        )
    return (
        stmt.add_columns(*fields)
        .where(
            c.Ticket.period == bindparam("scope_id"),
            c.Ticket.author == bindparam("actor_id"),
            c.Ticket.created >= bindparam("since"),
            c.Ticket.created <= bindparam("stamp"),
        )
        .group_by(c.Ticket.publication)
    )


_OUTCOME_QUERY = _outcome_query()


async def outcomes(ctx):
    # Only count the author's currently visible work. No cross-user rollup.
    require(ctx.member.kind == "member" and ctx.package.code == "support", 403)
    at = now()
    start = at - timedelta(days=30)
    # Group by the authorization boundary. Author and period are fixed by the
    # session. Linked work must still pass its full disclosure check before
    # contributing even a count. No presentation or history rows leave SQL.
    facts = await ctx.db.execute(
        _OUTCOME_QUERY,
        dict(scope_id=ctx.period.id, actor_id=ctx.member.id, since=start, stamp=at),
    )
    counts = {
        k: dict(onTime=0, late=0, pending=0, unspecified=0, closed=0)
        for k in ("reaction", "result")
    }
    grouped = facts.all()
    links = await _visible_ids(ctx, {r[0] for r in grouped if r[0]})
    for publication, total, *values in grouped:
        if publication and publication not in links:
            continue
        for index, target in enumerate(counts.values()):
            measured, closed, timely, overdue = values[index * 4 : index * 4 + 4]
            target["unspecified"] += total - measured
            target["pending"] += measured - closed - overdue
            target["closed"] += closed
            target["onTime"] += timely
            target["late"] += closed - timely + overdue
    return counts
