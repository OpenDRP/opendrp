"""Atomic case commands. No task or assignment confers read access."""

from datetime import timedelta
from uuid import UUID, uuid4
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from app.models.operations import (
    Cycle,
    Incident,
    Task,
    Edge,
    Command,
    Fact,
    Intent,
    Scope,
    Link,
    Responsibility,
    Policy,
)
from app.models.access import AccessUserGroup as Group, AccessUserGroupMember as Member
from app.models.user import User
from app.models.evidence import now
from app.core.session_policy import utc
from app.services.evidence.control import digest
from .dto import require
from .security import event, rights
from .signals import visible, resolve, current, keyset
from .workflow import (
    OPEN,
    GOALS,
    clock,
    participant,
    invalidate,
    progress,
    transition_task,
)

EVENTS = {
    "ack": "progress",
    "start": "progress",
    "resume": "progress",
    "pause": "wait",
    "comment": "note",
    "edit": "note",
    "propose": "disposition",
    "new_observation": "occurrence",
    "assign": "assign",
    "verify_and_close": "verify",
    "reject": "verify",
    "accept_risk": "risk_decide",
    "risk_propose": "risk_request",
    "resolve_conflict": "link",
    "accept_duplicate": "disposition",
    "accept_false_positive": "disposition",
    "deny": "disposition",
    "reconsider": "cycle",
    "archive": "cycle",
    "unarchive": "cycle",
    "reopen": "cycle",
    "task": "task",
    "risk_due": "timer",
}
ADMIN = {"grant", "revoke", "sla_version", "freeze", "reconcile", "replay"}
SAFETY = {"revoke", "freeze", "reconcile"}
PRIV = {
    "priority": "prioritize",
    "verify_and_close": "verify",
    "reject": "verify",
    "accept_false_positive": "verify",
    "accept_duplicate": "verify",
    "deny": "verify",
    "risk_propose": "work",
    "accept_risk": "risk",
    "reconsider": "risk",
}


def reference(i):
    return dict(
        id=str(i.id), code=i.code, version=i.version, cycle=i.ordinal, phase=i.phase
    )


async def rows(g, targets, permission="read"):
    ids = {t.id: t.version for t in targets}
    db = g.db
    pairs = (
        await db.execute(
            select(Incident, Cycle)
            .join(
                Cycle,
                (Cycle.incident == Incident.id) & (Cycle.ordinal == Incident.ordinal),
            )
            .where(Incident.id.in_(ids), visible(g, permission))
            .order_by(Incident.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).all()
    require(len(pairs) == len(ids), 404)
    for i, c in pairs:
        require(i.version == ids[i.id], 412)
        require(utc(i.changed) <= now(), 503)
    return pairs


async def group(db, team, person=None):
    stmt = select(Group.id).where(Group.id == team, Group.is_active)
    if person:
        stmt = stmt.join(Member, Member.group_id == Group.id).where(
            Member.user_id == person
        )
    require(await db.scalar(stmt), 404)


async def eligible(g, person, scope, team):
    user = await g.db.get(User, person, populate_existing=True)
    grants = await rights(g, user, True)
    require(
        scope and scope <= grants.get("read", set()) & grants.get("work", set()), 404
    )
    await group(g.db, team, person)
    return user


async def latest(g, i, c, permission="work", *, keys=None):
    if keys is None:
        keys = set(await g.db.scalars(select(Scope.asset).where(Scope.incident == i.id)))
    g.demand(keys, permission)
    links = list(await g.db.scalars(select(Link).where(Link.incident == i.id)))
    return keys, links, await current(g, i, links)


async def cycle(g, i, at, seen):
    untimed = g.state.routing.get("untimed") is True and not g.state.policy
    if untimed:
        policy = None
        limits = []
    else:
        require(g.sla and g.state.policy, 409)
        policy = await g.db.get(Policy, g.state.policy)
        require(policy and utc(policy.effective) <= at)
        limits = policy.levels[i.priority - 1]
    c = Cycle(
        id=uuid4(),
        incident=i.id,
        ordinal=i.ordinal,
        policy=policy.id if policy else None,
        opened=at,
        peak=i.priority,
        limits=limits,
        original=limits,
        participants=[],
        rejects=0,
        seen=seen,
    )
    g.db.add(c)
    await g.db.flush()
    return c


async def assign(g, i, c, target, person, team, at):
    key = target.id
    if "events" not in g.batch:
        await g.db.execute(
            update(Responsibility)
            .where(Responsibility.subject == key, Responsibility.until_at.is_(None))
            .values(until_at=at)
        )
    target.owner = person.id if person else None
    target.employment = person.access_version if person else None
    if target is i:
        i.team = team
        i.orphan = False
    else:
        target.version += 1
    participant(c, target.owner)
    g.db.add(
        Responsibility(
            cycle=c.id,
            subject=key,
            person=target.owner,
            team=team,
            employment=target.employment,
            since=at,
        )
    )


async def record(g, i, c, kind, at, body, *, note=None, task=None):
    db = g.db
    require(utc(i.changed) <= at, 503)
    i.changed = at
    i.version += 1
    data = {
        "phase": i.phase,
        "priority": i.priority,
        "limits": c.limits,
        "owner": str(i.owner) if i.owner else None,
        "team": str(i.team),
        "employment": i.employment,
        "actor_epoch": g.actor.access_version,
        "task": task,
        "cycle": str(c.id),
        "ordinal": c.ordinal,
        "impact": i.impact,
        "urgency": i.urgency,
        "submitted": utc(c.submitted).isoformat() if c.submitted else None,
        "next_check": utc(i.next_check).isoformat() if i.next_check else None,
        "reason": body.reason,
        "command": getattr(body, "kind", kind),
        "proof": str(body.proof) if getattr(body, "proof", None) else None,
        "proposal": i.proposal,
        "risk_until": i.risk_until.isoformat() if i.risk_until else None,
        "outcome": c.outcome,
    }
    db.add(
        Fact(
            incident=i.id,
            cycle=c.id,
            seq=i.version,
            actor=g.actor.id,
            at=at,
            kind=kind,
            decision=data,
            note=note,
        )
    )
    if kind in (
        "declare",
        "assign",
        "escalate",
        "cycle",
        "reassign_needed",
        "occurrence",
    ):
        db.add(
            Intent(
                epoch=g.rt.epoch, cycle=c.id, milestone=f"{kind}-{i.version}", due=at
            )
        )
    details = dict(
        revision=g.policy.revision,
        version=i.version,
        operation=kind,
        installation_id=str(g.rt.installation),
        family_id=str(g.binding.family_id),
    )
    if "events" in g.batch:
        g.batch["events"].append(
            ("operation." + kind, dict(target_id=str(i.id), **details))
        )
    else:
        await event(db, EVENTS.get(kind, kind), g.actor.id, i.id, **details)
    if kind == "verify_and_close":
        await event(db, "close", g.actor.id, i.id, version=i.version)
    await schedule(db, g.rt.epoch, i, c, at, g.batch.get("timers"))


async def schedule(db, epoch, i, c, at, timers=None):
    pending = (
        timers[c.id]
        if timers is not None
        else {
            r.milestone: r
            for r in await db.scalars(
                select(Intent).where(Intent.epoch == epoch, Intent.cycle == c.id)
            )
        }
    )
    targets = {}
    if i.phase == "risk_accepted":
        targets["risk"] = utc(i.risk_until)
    elif i.phase in OPEN:
        for k, t in enumerate(clock(c, at)):
            if (
                t["state"] in ("met", "excluded", "unstarted", "pending")
                or (c.ack, c.started, c.accepted, c.verified)[k]
            ):
                continue
            targets[t["goal"]] = t["due"]
        if i.next_check:
            targets["review"] = utc(i.next_check)
    c.next_due = min(
        (due for goal, due in targets.items() if goal in GOALS), default=None
    )
    for label in (*GOALS, "risk", "review"):
        row = pending.get(label)
        if label not in targets:
            if row:
                row.status = "cancelled"
            continue
        due = targets[label]
        if not row:
            row = Intent(epoch=epoch, cycle=c.id, milestone=label, level=0)
            db.add(row)
        if row.status in ("failed", "leased"):
            continue
        if label in GOALS:
            seconds = c.limits[GOALS.index(label)]
            if row.level >= 3:
                continue
            due += timedelta(seconds=(-seconds / 5, 0.000001, seconds)[row.level])
        elif label == "risk" and not row.level:
            due -= min(timedelta(days=1), (due - at) / 5)
        row.status = "ready"
        row.due = due


async def add_links(db, i, items, at):
    for (kind, sid), (ref, keys, _) in items.items():
        db.add(
            Link(
                incident=i.id,
                kind=kind,
                source=sid,
                keys=keys,
                version=ref["version"],
                checked=at,
            )
        )

    # Resolve concurrent association of the same source before the audit
    # writer runs. Keep the outer transaction intact. Unrelated failures
    # still follow the mandatory persistence error path.
    try:
        await db.flush()
    except IntegrityError as exc:
        cause = getattr(exc.orig, "__cause__", None)
        if (
            getattr(cause, "constraint_name", None) == "uq_ops_active"
            or str(exc.orig) == "UNIQUE constraint failed: ops_link.kind, ops_link.source"
        ):
            require(False, 409)
        raise


async def declare(g, b):
    items = await resolve(g, b.signals, "create")
    keys = keyset(items)
    require(0 < len(keys) <= 50, 422)
    await group(g.db, b.team)
    at = now()
    uid = uuid4()
    i = Incident(
        id=uid,
        code="EO-" + uid.hex.upper(),
        priority=b.priority,
        impact=b.impact,
        urgency=b.urgency,
        created=at,
        changed=at,
        version=1,
        ordinal=1,
        phase="declared",
        team=b.team,
    )
    g.db.add(i)
    await g.db.flush()
    c = await cycle(g, i, at, min(utc(r[2]) for r in items.values()))
    g.db.add_all([Scope(asset=k, incident=uid) for k in keys])
    await add_links(g.db, i, items, at)
    await assign(g, i, c, i, None, b.team, at)
    i.version = 0
    await record(g, i, c, "declare", at, b)
    return reference(i)


async def change(g, uid, b, key, task=None, creating=False):
    from .dto import Target

    db = g.db
    op = b.kind
    permission = "coordinate" if op in ("escalate", "new_observation") else "work"
    ((i, c),) = await rows(g, [Target(id=uid, version=b.version)], permission)
    require(not c.policy or g.sla, 403)
    scope, links, deltas = await latest(g, i, c, permission)
    require(not (op in ("new_observation", "escalate") and (task or creating)), 422)
    if b.note:
        g.demand(scope, "sensitive")
    actor = g.actor.id
    tasks = {t.id: t for t in await db.scalars(select(Task).where(Task.cycle == c.id))}
    at = now()
    if b.note:
        require(op in ("comment", "edit"), 422)
    if op == "new_observation":
        require(deltas)
        for link, value in deltas:
            link.version = value
            link.checked = at
        i.review = True
        invalidate(i, c)
    else:
        require(not deltas)
        if op == "ack" and not i.owner:
            user = await eligible(g, actor, scope, i.team)
            await assign(g, i, c, i, user, i.team, at)
        if (
            op in ("start", "wait", "pause", "resume", "submit", "ack", "edit")
            or creating
        ):
            require(i.owner == actor and i.employment == g.actor.access_version)
            await eligible(g, actor, scope, i.team)
        if task or creating:
            require(
                op
                in (
                    {"create"}
                    if creating
                    else {"take", "block", "complete", "return", "cancel", "dependency"}
                ),
                422,
            )
            require(i.phase in ("working", "verifying"))
            invalidate(i, c)
            if creating:
                require(op == "create" and len(tasks) < 100 and b.due and b.due > at)
                if b.parent:
                    require(
                        b.parent in tasks
                        and tasks[b.parent].parent is None
                        and tasks[b.parent].status not in ("done", "cancelled")
                    )
                task = uuid4()
                db.add(
                    Task(
                        id=task,
                        cycle=c.id,
                        parent=b.parent,
                        due=b.due,
                        code=b.reason,
                        required=b.required,
                    )
                )
            else:
                require(task in tasks, 404)
                t = tasks[task]
                require(
                    (t.owner or i.owner) == actor
                    and (t.employment if t.owner else i.employment)
                    == g.actor.access_version,
                    403,
                )
                await eligible(g, actor, scope, i.team)
                deps = {}
                for e in await db.scalars(select(Edge).where(Edge.cycle == c.id)):
                    deps.setdefault(e.task, set()).add(e.dependency)
                transition_task(tasks, deps, t, b, at)
                if op == "dependency":
                    db.add(Edge(cycle=c.id, task=t.id, dependency=b.dependency))
                participant(c, actor)
            op = "task"
        else:
            progress(i, c, b, actor, at, tasks.values())
    if op == "task":
        await db.flush()
        changed_task = await db.get(Task, task)
        data = dict(
            id=str(task),
            status=changed_task.status,
            version=changed_task.version,
            due=utc(changed_task.due).isoformat(),
            required=changed_task.required,
            parent=str(changed_task.parent) if changed_task.parent else None,
            dependency=str(b.dependency) if b.dependency else None,
        )
    else:
        data = None
    await record(g, i, c, op, at, b, note=b.note, task=data)
    return dict(**reference(i), task=str(task) if task else None)


async def once(g, key, payload, fn, permission):
    doc = digest(payload)
    old = await g.db.scalar(
        select(Command)
        .where(
            Command.epoch == g.rt.epoch, Command.actor == g.actor.id, Command.key == key
        )
        .with_for_update()
    )
    if old:
        require(
            old.family == g.binding.family_id
            and old.digest == doc
            and old.result
            and now() < utc(old.expires)
        )
        require(
            await g.db.scalar(
                select(Incident.id).where(
                    Incident.id == UUID(old.result["id"]), visible(g, permission)
                )
            ),
            404,
        )
        result = old.result
    else:
        result = await fn()
        g.db.add(
            Command(
                epoch=g.rt.epoch,
                actor=g.actor.id,
                family=g.binding.family_id,
                key=key,
                digest=doc,
                challenge=doc,
                expires=now() + timedelta(hours=24),
                payload={},
                result=result,
            )
        )
    await g.finish()
    return result
