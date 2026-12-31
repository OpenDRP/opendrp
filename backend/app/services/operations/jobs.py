"""Installation-bound outbox. Only opaque identifiers ever cross the broker."""

from datetime import timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4
from sqlalchemy import select
from app.core.config import settings
from app.core.session_policy import utc
from app.licensing.service import LicenseService
from app.licensing.policy import state_at, allows_feature
from app.models.access import (
    AccessPolicy,
    AccessUserGroupMember as Member,
    AccessUserGroup as Group,
)
from app.models.evidence import Scope as Evidence, now
from app.models.operations import Intent, Inbox, Incident, Cycle, Scope, Fact, State
from app.models.user import User
from app.services.family_assurance import lock_policy_read
from .dto import require
from .security import event, rights
from .workflow import GOALS, clock

DELAYS = (5, 15, 45, 120, 300, 600, 900)


async def guard(db, rt):
    await lock_policy_read(db)
    ap = await db.get(AccessPolicy, 1, populate_existing=True)
    service = LicenseService(db)
    license = await service.row(lock=True)
    scope = await db.get(
        Evidence, 1, with_for_update={"read": True}, populate_existing=True
    )
    s = await db.get(State, 1, with_for_update={"read": True}, populate_existing=True)
    require(
        ap
        and ap.protected_enrollment
        and s
        and scope
        and not s.frozen
        and not scope.frozen
        and s.installation
        == rt.installation
        == scope.installation
        == UUID(license.deployment_id)
        and s.epoch == scope.epoch == rt.epoch,
        503,
    )
    claims = service.current(license)
    require(
        claims
        and allows_feature(claims, state_at(claims, service.clock()), "incidents.sla"),
        403,
    )
    return SimpleNamespace(
        state=s, policy=ap, db=db, rt=rt, core=True, deadlines={utc(claims.grace_end)}
    )


async def reserve(db, rt):
    g = await guard(db, rt)
    rows = list(
        await db.scalars(
            select(Intent)
            .where(
                Intent.status.in_(["ready", "leased"]),
                Intent.epoch == rt.epoch,
                Intent.due <= now(),
            )
            .order_by(Intent.due, Intent.id)
            .limit(100)
            .with_for_update(skip_locked=True)
        )
    )
    result = []
    for r in rows:
        if r.attempts >= 8:
            r.status = "failed"
            await event(db, "failed", None, r.id, attempt=r.attempts)
            continue
        r.lease = uuid4()
        r.attempts += 1
        r.status = "leased"
        r.due = now() + timedelta(seconds=60)
        result.append((str(rt.epoch), str(r.id), str(r.lease)))
    if rows:
        await event(db, "dispatch", None, rt.installation, affected=len(rows))
    require(now() < min(g.deadlines), 403)
    await db.commit()
    return result


async def failed(db, rt, epoch, uid, nonce):
    if str(rt.epoch) != epoch:
        return
    await guard(db, rt)
    task = await db.get(Intent, UUID(uid), with_for_update=True, populate_existing=True)
    if (
        task
        and task.epoch == rt.epoch
        and task.lease == UUID(nonce)
        and task.status == "leased"
    ):
        if task.attempts >= 8:
            task.status = "failed"
        else:
            task.status = "ready"
            import random

            delay = DELAYS[task.attempts - 1]
            task.due = now() + timedelta(seconds=delay * random.uniform(0.9, 1.0))
        await event(db, "failed", None, task.id, attempt=task.attempts)
    await db.commit()


async def deliver(db, rt, epoch, uid, nonce):
    if epoch != str(rt.epoch):
        return
    g = await guard(db, rt)
    pair = (
        await db.execute(
            select(Incident, Cycle)
            .join(Cycle, Cycle.incident == Incident.id)
            .join(Intent, Intent.cycle == Cycle.id)
            .where(Intent.id == UUID(uid))
            .with_for_update(of=[Incident, Cycle])
        )
    ).first()
    if not pair:
        return
    i, c = pair
    t = await db.get(Intent, UUID(uid), with_for_update=True, populate_existing=True)
    at = now()
    if (
        t.status != "leased"
        or t.epoch != rt.epoch
        or str(t.lease) != nonce
        or at >= utc(t.due)
    ):
        return
    t.status = "done"
    t.attempts = 0
    if i.phase == "closed" or i.ordinal != c.ordinal:
        t.status = "cancelled"
        await db.commit()
        return
    label = t.milestone
    level = 1
    if label in GOALS:
        idx = GOALS.index(label)
        target = clock(c, at)[idx]
        if (
            target["state"] not in ("open", "late")
            or (c.ack, c.started, c.accepted, c.verified)[idx]
            or i.phase == "risk_accepted"
        ):
            t.status = "cancelled"
            await db.commit()
            return
        seconds = c.limits[idx]
        due = target["due"]
        points = [
            due - timedelta(seconds=seconds / 5),
            due + timedelta(microseconds=1),
            due + timedelta(seconds=seconds),
        ]
        level = sum(at >= x for x in points)
        if level < 3:
            t.status = "ready"
            t.due = points[level]
    elif label == "risk":
        if not i.risk_until:
            return
        if utc(i.risk_until) <= at:
            from .service import schedule

            i.risk_until = None
            i.phase = "declared"
            i.version += 1
            i.changed = at
            db.add(
                Fact(
                    incident=i.id,
                    cycle=c.id,
                    seq=i.version,
                    at=at,
                    kind="risk_due",
                    decision={"phase": i.phase},
                )
            )
            await schedule(db, rt.epoch, i, c, at)
            level = 2
        else:
            t.status = "ready"
            t.due = i.risk_until
    if level <= t.level:
        await db.commit()
        return
    for crossed in range(t.level + 1, level + 1):
        await event(db, "timer", None, t.id, sequence=crossed, version=i.version)
    t.level = level
    people = g.state.routing.get("persons", [])
    coordinator = level > 1 or label.startswith(
        ("escalate", "reassign_needed", "occurrence")
    )
    if coordinator and level == 1:
        level = 2
    dest = (
        (UUID(people[min(1, max(0, level - 2))]) if len(people) == 2 else None)
        if coordinator
        else i.owner
    )
    if dest:
        user = await db.get(User, dest)
        from .signals import visible

        grants = await rights(g, user, True)
        keys = set(await db.scalars(select(Scope.asset).where(Scope.incident == i.id)))
        if not keys or not keys <= grants.get("read", set()) & grants.get(
            "coordinate" if coordinator else "work", set()
        ):
            dest = None
        elif not coordinator and (
            i.employment != user.access_version
            or not await db.scalar(
                select(Member.user_id)
                .join(Group, Group.id == Member.group_id)
                .where(
                    Member.user_id == dest, Member.group_id == i.team, Group.is_active
                )
            )
        ):
            dest = None
        if dest:
            g.assets = lambda _: grants.get("read", set())
            if not await db.scalar(
                select(Incident.id).where(Incident.id == i.id, visible(g, within=keys))
            ):
                dest = None
    item = await db.scalar(select(Inbox).where(Inbox.intent == t.id))
    if item is None:
        item = Inbox(intent=t.id)
        db.add(item)
    item.recipient = dest
    item.level = level
    item.at = at
    await event(db, "inbox", None, t.id, sequence=level)
    require(now() < min(g.deadlines), 403)
    await db.commit()


async def inspect_incidents(db, rt):
    """Reconcile a bounded set without impersonating a human reader."""
    from collections import defaultdict
    from sqlalchemy import func, update
    from app.models.operations import Link, Responsibility, Task
    from app.services.evidence.control import digest
    from .signals import signals
    from .workflow import invalidate
    from .service import schedule

    g = await guard(db, rt)
    at = now()
    oldest = (
        select(Link.incident)
        .group_by(Link.incident)
        .having(func.min(Link.checked) <= at - timedelta(seconds=15))
        .order_by(func.min(Link.checked), Link.incident)
        .limit(25)
    )
    pairs = (
        await db.execute(
            select(Incident, Cycle)
            .join(
                Cycle,
                (Cycle.incident == Incident.id) & (Cycle.ordinal == Incident.ordinal),
            )
            .where(Incident.id.in_(oldest))
            .order_by(Incident.id)
            .with_for_update(skip_locked=True, of=[Incident, Cycle])
            .execution_options(populate_existing=True)
        )
    ).all()
    ids = [i.id for i, _ in pairs]
    if not ids:
        await db.commit()
        return 0
    scope = defaultdict(set)
    links = defaultdict(list)
    grouped = defaultdict(set)
    for uid, key in await db.execute(
        select(Scope.incident, Scope.asset).where(Scope.incident.in_(ids))
    ):
        scope[uid].add(key)
    for link in await db.scalars(
        select(Link).where(Link.incident.in_(ids)).order_by(Link.id).with_for_update()
    ):
        links[link.incident].append(link)
        grouped[link.kind].add(link.source)
    keys = set.union(set(), *scope.values())
    from app.models.asset import Asset

    active = set(
        await db.scalars(select(Asset.id).where(Asset.id.in_(keys), Asset.is_active))
    )
    g.assets = lambda permission: active
    versions = {}
    for kind, items in sorted(grouped.items()):
        found = await signals(g, kind, items, limit=len(items), lock=True)
        versions.update({(kind, k): val for k, val in found.items()})
    tasks = defaultdict(list)
    for task in await db.scalars(
        select(Task).where(
            Task.cycle.in_([c.id for _, c in pairs]),
            Task.owner.is_not(None),
            Task.status.not_in(("done", "cancelled")),
        )
    ):
        tasks[task.cycle].append(task)
    people = {}

    async def qualified(owner, team, employment, assets):
        if owner not in people:
            user = await db.get(User, owner, populate_existing=True)
            permissions = await rights(g, user, True)
            groups = set(
                await db.scalars(
                    select(Member.group_id)
                    .join(Group, Group.id == Member.group_id)
                    .where(Member.user_id == owner, Group.is_active)
                )
            )
            people[owner] = (
                user,
                permissions.get("read", set()) & permissions.get("work", set()),
                groups,
            )
        user, held, groups = people[owner]
        return (
            user
            and user.access_version == employment
            and team in groups
            and assets
            and assets <= held
        )

    at = now()
    for i, c in pairs:
        require(utc(i.changed) <= at, 503)
        observations = []
        for link in links[i.id]:
            value = versions.get((link.kind, link.source))
            link.checked = at
            if not value or value[1] != link.keys:
                if not link.missing:
                    link.missing = True
                    observations.append((str(link.id), "scope_unresolved"))
            elif not link.missing and value[0]["version"] != link.version:
                link.version = value[0]["version"]
                observations.append((str(link.id), link.version))
        lost = []
        if i.phase != "closed":
            for obj in [i, *tasks[c.id]]:
                if obj.owner and not await qualified(
                    obj.owner, i.team, obj.employment, scope[i.id]
                ):
                    lost.append(obj.id)
                    obj.owner = obj.employment = None
                    if obj is not i:
                        obj.version += 1
            if lost:
                await db.execute(
                    update(Responsibility)
                    .where(
                        Responsibility.subject.in_(lost),
                        Responsibility.until_at.is_(None),
                    )
                    .values(until_at=at)
                )
                i.orphan = True
                if i.phase == "risk_accepted":
                    i.phase, i.risk_until = "declared", None
                invalidate(i, c)
        for kind, values in (
            ("occurrence", observations),
            ("reassign_needed", list(map(str, lost))),
        ):
            if not values:
                continue
            if kind == "occurrence":
                i.review = True
                if i.phase != "closed":
                    invalidate(i, c)
            i.changed = at
            i.version += 1
            db.add(
                Fact(
                    incident=i.id,
                    cycle=c.id,
                    seq=i.version,
                    at=at,
                    kind=kind,
                    decision={
                        "count": len(values),
                        "digest": digest(values),
                        "continuity": "observed_delta_only",
                        "phase": i.phase,
                    },
                )
            )
            if i.phase != "closed":
                db.add(
                    Intent(
                        epoch=rt.epoch,
                        cycle=c.id,
                        milestone=f"{kind}-{i.version}",
                        due=at,
                    )
                )
            await event(db, kind, None, i.id, version=i.version, affected=len(values))
        if (lost or observations) and i.phase != "closed":
            await schedule(db, rt.epoch, i, c, at)
    await db.flush()
    require(now() < min(g.deadlines), 403)
    await db.commit()
    return len(pairs)


def register_operations(worker, rt, factory):
    if (
        settings.APP_ENV not in ("integration", "test")
        or "operations.tick" in worker.tasks
    ):
        raise RuntimeError("isolated worker required")
    import asyncio

    async def invoke(fn, *args):
        async with factory() as db:
            return await fn(db, rt, *args)

    @worker.task(name="operations.deliver", acks_late=True, shared=False)
    def send(epoch, uid, nonce):
        try:
            asyncio.run(invoke(deliver, epoch, uid, nonce))
        except Exception:
            asyncio.run(invoke(failed, epoch, uid, nonce))
            raise

    @worker.task(name="operations.tick", shared=False)
    def tick():
        for _ in range(6):
            batch = asyncio.run(invoke(reserve))
            for args in batch:
                try:
                    send.apply_async(args=args, retry=False)
                except Exception:
                    asyncio.run(invoke(failed, *args))
            if len(batch) < 100:
                break

        asyncio.run(invoke(inspect_incidents))

    worker.conf.beat_schedule = {
        **(worker.conf.beat_schedule or {}),
        "operations-sweep": dict(task=tick.name, schedule=15.0),
    }
