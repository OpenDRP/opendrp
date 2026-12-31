"""Privilege previews are bound to the normalized plan, family and complete target set."""

from datetime import timedelta
from uuid import UUID, uuid4
from sqlalchemy import func, select, update
from app.models.operations import (
    Incident,
    Command,
    Task,
    Scope,
    Responsibility,
    Link,
    Policy,
    Permit,
    Intent,
)
from app.models.asset import Asset
from app.models.user import User
from app.models.evidence import now
from app.core.session_policy import utc
from app.services.evidence.control import digest
from .dto import require, Plan, family
from .security import event
from .signals import visible, resolve, keyset
from .workflow import OPEN, decide, invalidate, tighten
from .service import (
    ADMIN,
    PRIV,
    rows,
    latest,
    eligible,
    assign,
    add_links,
    cycle,
    record,
    group,
)


def purpose(p):
    return (
        "policy"
        if p.kind in ADMIN
        else "export"
        if p.kind == "csv"
        else "grant"
        if p.kind == "assign"
        else "sensitive"
    )


async def prepare_batch(g, pairs, p):
    """Resolve each signal family in one projection under the ordered incident locks."""
    from collections import defaultdict
    from .signals import current
    from .security import rights
    from app.models.access import (
        AccessUserGroup as Group,
        AccessUserGroupMember as Member,
    )

    db = g.db
    ids = [i.id for i, _ in pairs]
    scope = defaultdict(set)
    linked = defaultdict(list)
    for uid, key in await db.execute(
        select(Scope.incident, Scope.asset).where(Scope.incident.in_(ids))
    ):
        scope[uid].add(key)
    links = list(
        await db.scalars(
            select(Link)
            .where(Link.incident.in_(ids))
            .order_by(Link.id)
            .execution_options(populate_existing=True)
        )
    )
    for link in links:
        linked[link.incident].append(link)
    require(not await current(g, None, links))
    for uid in ids:
        g.demand(scope[uid], "coordinate")
        g.demand(scope[uid], PRIV.get(p.kind, "coordinate"))
        require(linked[uid], 404)
    if p.kind == "assign":
        require(p.team or p.person, 422)
        teams = {p.team or i.team for i, _ in pairs}
        stmt = select(Group.id).where(Group.is_active, Group.id.in_(teams))
        if p.person:
            user = await db.get(User, p.person, populate_existing=True)
            allowed = await rights(g, user, True)
            require(
                set.union(*scope.values())
                <= allowed.get("read", set()) & allowed.get("work", set()),
                404,
            )
            stmt = stmt.join(Member, Member.group_id == Group.id).where(
                Member.user_id == p.person
            )
            g.batch["user"] = user
        require(teams == set(await db.scalars(stmt)), 404)
    else:
        require(p.kind == "priority" and p.rating, 422)
    return scope, linked


async def prepare_writes(g, pairs, p, at):
    from collections import defaultdict

    db = g.db
    cycles = [c.id for _, c in pairs]
    timers = defaultdict(dict)
    for intent in await db.scalars(
        select(Intent)
        .where(Intent.cycle.in_(cycles), Intent.epoch == g.rt.epoch)
        .order_by(Intent.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ):
        timers[intent.cycle][intent.milestone] = intent
    g.batch["timers"] = timers
    if p.kind == "priority":
        ids = {c.policy for _, c in pairs if c.policy}
        policies = {
            r.id: r for r in await db.scalars(select(Policy).where(Policy.id.in_(ids)))
        }
        require(set(policies) == ids)
        g.batch["policies"] = policies
    else:
        await db.execute(
            update(Responsibility)
            .where(
                Responsibility.subject.in_([i.id for i, _ in pairs]),
                Responsibility.until_at.is_(None),
            )
            .values(until_at=at)
        )
    g.batch["events"] = []


async def check_plan(g, p):
    if p.kind in ADMIN:
        if p.kind == "sla_version":
            require(g.sla and p.levels and len(set(p.coordinators)) == 2, 422)
        if p.kind in ("grant", "revoke"):
            require(p.person and p.actions and p.assets and p.person != g.actor.id, 403)
            require(
                len(p.assets) == len(set(p.assets))
                and len(p.actions) == len(set(p.actions)),
                422,
            )
        return [], [g.state.revision]
    if p.kind == "csv":
        from .reporting import export_rows

        require(p.query and not p.query.cursor, 422)
        return [], await export_rows(g, p.query)
    if p.kind == "accept_duplicate":
        # Lock both heads in the same order even for reciprocal proposals.
        target = p.targets[0]
        source = await g.db.scalar(
            select(Incident)
            .where(Incident.id == target.id, visible(g, "verify"))
            .execution_options(populate_existing=True)
        )
        require(source, 404)
        require(source.version == target.version, 412)
        require(source.proposal and source.proposal.get("kind") == "duplicate")
        other = UUID(source.proposal["canonical"])
        locked = list(
            await g.db.scalars(
                select(Incident)
                .where(Incident.id.in_([target.id, other]), visible(g, "verify"))
                .order_by(Incident.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        require(len(locked) == 2, 404)
        require(
            source.version == target.version
            and source.proposal
            and source.proposal.get("canonical") == str(other),
            412,
        )
        destination = next(i for i in locked if i.id == other)
        require(
            destination.phase in OPEN
            and not destination.review
            and not destination.canonical
        )
        _, _, unresolved = await latest(g, destination, None, "verify")
        require(not unresolved)
    pairs = await rows(g, p.targets, PRIV.get(p.kind, "coordinate"))
    items = []
    bulk = len(pairs) > 1
    if bulk:
        scope, linked = await prepare_batch(g, pairs, p)
    for i, c in pairs:
        require(not c.policy or g.sla, 403)
        if bulk:
            keys, links = scope[i.id], linked[i.id]
        else:
            keys, links, changed = await latest(g, i, c, PRIV.get(p.kind, "coordinate"))
            require(not changed)
        if p.kind == "assign" and not bulk:
            require(p.team or p.person, 422)
            if p.person:
                await eligible(g, p.person, keys, p.team or i.team)
            else:
                await group(g.db, p.team)
        if p.kind == "priority":
            require(p.rating, 422)
        if p.kind == "link":
            require(p.signals and len(links) + len(p.signals) <= 50, 422)
            extra = await resolve(g, p.signals, "coordinate")
            require(keyset(extra) <= keys)
            require(not set(extra) & {(link.kind, link.source) for link in links})
        items.append(
            [
                i.code,
                i.version,
                i.phase,
                i.priority,
                sorted(map(str, keys)),
                sorted((str(link.id), link.version) for link in links),
                [str(destination.id), destination.version]
                if p.kind == "accept_duplicate"
                else None,
            ]
        )
    return pairs, items


async def preview(g, p, key, target):
    require(family(p) == target, 422)
    pairs, values = await check_plan(g, p)
    payload = p.model_dump(mode="json", exclude_unset=True)
    ref = uuid4()
    challenge = digest(["operations", str(ref), str(key), payload, g.context(), values])
    expires = min(*g.deadlines, now() + timedelta(minutes=5))
    op = Command(
        id=ref,
        epoch=g.rt.epoch,
        actor=g.actor.id,
        family=g.binding.family_id,
        key=key,
        digest=digest(payload),
        payload=payload,
        challenge=challenge,
        expires=expires,
    )
    g.db.add(op)
    await event(
        g.db, "preview", g.actor.id, ref, revision=g.policy.revision, operation=p.kind,
        preview_digest=challenge, installation_id=str(g.rt.installation),
        family_id=str(g.binding.family_id)
    )
    response = dict(
        ref=str(ref),
        digest=challenge,
        purpose=purpose(p),
        expires=expires,
        count=len(values),
        before=[reference_before(i) for i, c in pairs],
        after=payload,
    )
    await g.finish()
    return response


def reference_before(i):
    return dict(
        code=i.code,
        version=i.version,
        phase=i.phase,
        priority=i.priority,
        team=i.team,
        owner=i.owner,
    )


async def control(g, p, at):
    db = g.db
    if p.kind in ("grant", "revoke"):
        user = await db.get(
            User, p.person, with_for_update=True, populate_existing=True
        )
        require(user, 404)
        if p.kind == "grant":
            require(
                user.is_active
                and set(p.assets)
                == set(
                    await db.scalars(
                        select(Asset.id).where(Asset.id.in_(p.assets), Asset.is_active)
                    )
                ),
                404,
            )
        existing = {
            (r.asset, r.action): r
            for r in await db.scalars(
                select(Permit).where(
                    Permit.person == p.person, Permit.asset.in_(p.assets)
                )
            )
        }
        for k in p.actions:
            action = "incidents." + k
            for uid in p.assets:
                row = existing.get((uid, action))
                if not row:
                    if p.kind == "revoke":
                        continue
                    row = Permit(person=user.id, asset=uid, action=action)
                    db.add(row)
                row.employment = user.access_version
                row.mode = user.access_mode
                row.revoked = p.kind == "revoke"
        g.policy.revision += 1
    elif p.kind == "sla_version":
        require(
            set(p.coordinators)
            == set(
                await db.scalars(
                    select(User.id).where(User.id.in_(p.coordinators), User.is_active)
                )
            ),
            404,
        )
        # The state writer lock serializes publication. Existing policy
        # versions may predate the current control revision after import.
        highest = await db.scalar(select(func.max(Policy.version))) or 0
        policy = Policy(
            id=uuid4(),
            version=max(highest + 1, g.state.revision),
            effective=at,
            levels=p.levels,
            author=g.actor.id,
        )
        db.add(policy)
        await db.flush()
        g.state.policy = policy.id
        g.state.routing = {"persons": list(map(str, p.coordinators))}
    elif p.kind == "replay":
        intent = await db.get(Intent, p.proof, with_for_update=True)
        require(intent and intent.epoch == g.rt.epoch and intent.status == "failed")
        intent.attempts = 0
        intent.status = "ready"
        intent.due = at
    else:
        from .recovery import recover

        await recover(g, p, at)
    g.state.revision += 1
    await event(
        db,
        "policy" if p.kind == "sla_version" else "control",
        g.actor.id,
        p.person or g.rt.installation,
        operation=p.kind,
        revision=g.policy.revision,
        version=g.state.revision,
    )


async def execute(g, i, c, p, at):
    db = g.db
    op = p.kind
    actor = g.actor.id
    if op == "archive":
        require(i.phase == "closed" and not i.archived and not i.review)
        i.archived = True
    elif op == "unarchive":
        require(i.phase == "closed" and i.archived)
        i.archived = False
    elif op == "reopen":
        require(i.phase == "closed" and not i.archived)
        i.phase = "declared"
        i.canonical = None
        i.owner = i.employment = None
        i.review = False
        i.next_check = i.proposal = i.risk_until = None
        i.orphan = False
        i.ordinal += 1
        await db.execute(update(Link).where(Link.incident == i.id).values(active=True))
        c = await cycle(g, i, at, None)
        await assign(g, i, c, i, None, i.team, at)
    elif op == "reconsider":
        require(i.phase == "risk_accepted")
        i.phase = "declared"
        i.risk_until = None
    elif op == "resolve_conflict":
        require(i.review and p.proof)
        from app.models.operations import Fact

        previous = await db.scalar(
            select(Fact)
            .where(
                Fact.incident == i.id, Fact.kind.in_(["new_observation", "occurrence"])
            )
            .order_by(Fact.seq.desc())
            .limit(1)
        )
        require(previous and previous.actor != actor)
        i.review = False
    elif op == "assign":
        require(i.phase in OPEN or i.phase == "risk_accepted")
        require(i.phase != "risk_accepted" or p.person)
        target = i
        if p.task:
            target = await db.get(Task, p.task.id)
            require(
                target
                and target.cycle == c.id
                and target.version == p.task.version
                and target.status not in ("done", "cancelled"),
                412,
            )
            require(not p.team or p.team == i.team)
        await assign(
            g,
            i,
            c,
            target,
            (g.batch.get("user") or await db.get(User, p.person)) if p.person else None,
            p.team or i.team,
            at,
        )
        invalidate(i, c)
    elif op == "priority":
        require(i.phase in OPEN and p.rating)
        i.impact, i.urgency, i.priority = (
            p.rating.impact,
            p.rating.urgency,
            p.rating.priority,
        )
        c.peak = min(c.peak, i.priority)
        if c.policy:
            policy = g.batch.get("policies", {}).get(c.policy) or await db.get(
                Policy, c.policy
            )
            tighten(c, policy.levels[i.priority - 1])
        invalidate(i, c)
    elif op == "link":
        require(i.phase in OPEN)
        items = await resolve(g, p.signals, "coordinate")
        keys = set(await db.scalars(select(Scope.asset).where(Scope.incident == i.id)))
        require(keyset(items) <= keys)
        await add_links(db, i, items, at)
        c.seen = min(
            [utc(v[2]) for v in items.values()] + ([utc(c.seen)] if c.seen else [])
        )
        invalidate(i, c)
    else:
        tasks = list(await db.scalars(select(Task).where(Task.cycle == c.id)))
        if op == "accept_duplicate":
            require(i.proposal and i.proposal.get("canonical"))
            other = UUID(i.proposal["canonical"])
            require(other != i.id)
            dest = await db.scalar(
                select(Incident)
                .where(Incident.id == other, visible(g, "verify"))
                .with_for_update()
            )
            require(
                dest and not dest.canonical and dest.phase in OPEN and not dest.review
            )
            require(
                not await db.scalar(
                    select(Incident.id).where(Incident.canonical == i.id).limit(1)
                )
            )

            async def scope(uid):
                return set(
                    await db.scalars(select(Scope.asset).where(Scope.incident == uid))
                )

            require(await scope(other) == await scope(i.id))
        if op in ("accept_risk", "risk_propose", "verify_and_close"):
            require(i.owner)
            owner = await eligible(
                g,
                i.owner,
                set(
                    await db.scalars(select(Scope.asset).where(Scope.incident == i.id))
                ),
                i.team,
            )
            require(owner.access_version == i.employment)
        if op == "verify_and_close":
            from app.models.operations import Fact

            submission = await db.scalar(
                select(Fact)
                .where(Fact.cycle == c.id, Fact.kind == "submit")
                .order_by(Fact.seq.desc())
                .limit(1)
            )
            require(
                submission
                and submission.actor != actor
                and p.proof
                and submission.decision.get("proof") != str(p.proof)
                and utc(submission.at) == utc(c.submitted)
                if c.submitted
                else False
            )
        decide(i, c, p, actor, at, tasks)
        if i.phase == "closed":
            await db.execute(
                update(Link).where(Link.incident == i.id).values(active=False)
            )
            await db.execute(
                update(Responsibility)
                .where(Responsibility.cycle == c.id, Responsibility.until_at.is_(None))
                .values(until_at=at)
            )
    await record(g, i, c, op, at, p)


async def apply(g, body, token, key, target):
    db = g.db
    op = await db.get(Command, body.ref, with_for_update=True, populate_existing=True)
    require(
        op
        and op.actor == g.actor.id
        and op.epoch == g.rt.epoch
        and op.family == g.binding.family_id
        and op.payload,
        404,
    )
    p = Plan.model_validate(op.payload)
    require(op.key == key and target == family(p) and op.challenge == body.digest)
    if op.result:
        require(p.kind != "csv" and now() < utc(op.expires))
        if p.kind not in ADMIN:
            ids = {target.id for target in p.targets}
            current = set(
                await db.scalars(
                    select(Incident.id).where(
                        Incident.id.in_(ids), visible(g, PRIV.get(p.kind, "coordinate"))
                    )
                )
            )
            require(ids and ids == current, 404)
        replay = op.result
        await g.finish()
        return replay
    pairs, values = await check_plan(g, p)
    require(
        now() < utc(op.expires)
        and digest(
            ["operations", str(op.id), str(key), op.payload, g.context(), values]
        )
        == body.digest
    )
    await g.confirm(purpose(p), body.digest, token)
    at = now()
    result = {"ref": str(op.id), "applied": True}
    payload = None
    if p.kind in ADMIN:
        await control(g, p, at)
    elif p.kind == "csv":
        from .reporting import encode

        payload = encode(values)
        await event(
            db,
            "export",
            g.actor.id,
            op.id,
            affected=len(values),
            revision=g.policy.revision,
            digest=digest([g.context(), values]),
            preview_digest=op.challenge,
            family_id=str(g.binding.family_id),
            installation_id=str(g.rt.installation),
            delivery_state="response_authorized",
        )
    else:
        if len(pairs) > 1:
            await prepare_writes(g, pairs, p, at)
        for i, c in pairs:
            await execute(g, i, c, p, at)
        if len(pairs) > 1:
            from app.core.audit import AuditLogger

            events = g.batch["events"]
            require(len(events) == len(pairs), 503)
            await AuditLogger.emit_operations_batch(db, g.actor.id, events)
            await event(db, "batch", g.actor.id, op.id, affected=len(pairs))
    op.result = result
    g.deadlines.add(utc(op.expires))
    await g.finish()
    return payload if payload is not None else result
