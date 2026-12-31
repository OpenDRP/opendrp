"""UTC clocks and the work graph, evaluated under the incident version lock."""

from datetime import timedelta
from graphlib import CycleError, TopologicalSorter
from uuid import UUID
from app.core.session_policy import utc
from app.models.operations import Cycle, Task
from .dto import Change, require

OPEN = {"declared", "acknowledged", "working", "waiting", "paused", "verifying"}
GOALS = ("ack", "start", "fix", "verify")


def clock(c: Cycle, at):
    result: list[dict[str, object]] = []
    if not c.limits:
        return result
    for i, (goal, value) in enumerate(
        zip(GOALS, (c.ack, c.started, c.accepted, c.verified))
    ):
        anchor = c.first if i == 3 else c.opened
        if not anchor:
            result.append(
                dict(
                    goal=goal,
                    state="unstarted",
                    due=None,
                    original=None,
                    late_seconds=None,
                )
            )
            continue
        due = utc(anchor) + timedelta(seconds=c.limits[i])
        initial = utc(anchor) + timedelta(seconds=c.original[i])
        endpoint = utc(value or c.ended or at)
        late = (endpoint - due).total_seconds()
        state = (
            "late"
            if late > 0
            else "met"
            if value
            else "excluded"
            if c.ended
            else "open"
        )
        if (
            i == 2
            and not value
            and c.submitted
            and utc(c.submitted) <= due
            and not c.ended
        ):
            state = "pending"
        result.append(
            dict(
                goal=goal,
                due=due,
                original=initial,
                state=state,
                late_seconds=None if state == "pending" else max(0, late),
            )
        )
    return result


def tighten(c, values):
    if c.limits:
        c.limits = [
            old if done else min(old, new)
            for old, new, done in zip(
                c.limits, values, (c.ack, c.started, c.accepted, c.verified)
            )
        ]


def transition_task(tasks: dict[UUID, Task], edges, t: Task, b: Change, at):
    require(t.version == b.task_version, 412)
    deps = {k: set(edges.get(k, ())) for k in tasks}
    for child in tasks.values():
        if child.parent:
            deps[child.parent].add(child.id)
    if b.kind == "dependency":
        d = b.dependency
        require(
            d in tasks
            and t.status in ("todo", "blocked")
            and tasks[d].status != "cancelled"
        )
        require(d not in deps[t.id] and len(edges.get(t.id, ())) < 10)
        deps[t.id].add(d)
        try:
            tuple(TopologicalSorter(deps).static_order())
        except CycleError:
            require(False)
    elif b.kind == "return":
        require(t.status == "done")
        invalid = {t.id}
        for k in TopologicalSorter(deps).static_order():
            if deps[k] & invalid and tasks[k].status not in {"todo", "cancelled"}:
                invalid.add(k)
        for k in invalid:
            tasks[k].status = "todo"
            if k != t.id:
                tasks[k].version += 1
    elif b.kind == "cancel":
        require(
            not t.required
            and t.status in ("todo", "doing", "blocked")
            and not any(t.id in s for s in deps.values())
        )
        t.status = "cancelled"
    elif b.kind == "block":
        require(t.status == "doing" and b.next_check and b.next_check > at)
        t.status = "blocked"
        t.review = b.next_check
    else:
        require(all(tasks[k].status == "done" for k in deps[t.id]))
        if b.kind == "take":
            require(t.status in ("todo", "blocked"))
            t.status = "doing"
            t.review = None
        else:
            require(b.kind == "complete" and t.status == "doing" and b.proof)
            t.status = "done"
    t.version += 1


def participant(c, person):
    if person and str(person) not in c.participants:
        c.participants = [*c.participants, str(person)]


def invalidate(i, c):
    if i.phase == "verifying":
        i.phase = "working"
        c.submitted = None
        c.rejects += 1
    i.proposal = None


def progress(i, c, b, actor, at, tasks):
    op = b.kind
    require(i.phase in OPEN and not i.archived)
    if op == "comment":
        require(b.note, 422)
        return
    if op == "escalate":
        return
    if op == "propose":
        require(
            i.phase != "verifying"
            and b.outcome
            and (b.outcome == "duplicate") == (b.canonical is not None)
        )
        i.proposal = dict(
            kind=b.outcome,
            actor=str(actor),
            version=i.version + 1,
            canonical=str(b.canonical) if b.canonical else None,
        )
        return
    require(i.owner == actor)
    i.proposal = None
    participant(c, actor)
    if op == "edit":
        invalidate(i, c)
    elif op == "ack":
        require(i.phase == "declared")
        i.phase = "acknowledged"
        c.ack = c.ack or at
    elif op == "start":
        require(i.phase == "acknowledged")
        i.phase = "working"
        c.started = c.started or at
    elif op in ("pause", "wait"):
        require(i.phase == "working" and b.next_check and b.next_check > at)
        i.phase = "paused" if op == "pause" else "waiting"
        i.next_check = b.next_check
        c.waiting = at
    elif op == "resume":
        require(i.phase in ("waiting", "paused") and c.waiting)
        i.phase = "working"
        i.next_check = None
        c.waited += (at - utc(c.waiting)).total_seconds()
        c.waiting = None
    else:
        require(op == "submit" and i.phase == "working" and b.proof and not i.review)
        require(all(not t.required or t.status == "done" for t in tasks))
        c.first = c.first or at
        c.submitted = at
        i.phase = "verifying"


def decide(i, c, p, actor, at, tasks):
    op = p.kind
    require(i.phase in OPEN and not i.archived and not i.review)
    if op in ("verify_and_close", "reject"):
        require(
            i.phase == "verifying" and c.submitted and str(actor) not in c.participants
        )
        if op == "reject":
            invalidate(i, c)
            return
        require(
            p.proof
            and at > utc(c.submitted)
            and all(t.status in ("done", "cancelled") for t in tasks)
        )
        c.accepted = c.submitted
        c.verified = at
        c.outcome = "verified"
    elif op == "risk_propose":
        require(
            i.phase != "verifying"
            and actor == i.owner
            and p.until
            and at < p.until <= at + timedelta(days=90)
        )
        i.proposal = dict(
            kind="risk",
            actor=str(actor),
            version=i.version + 1,
            until=utc(p.until).isoformat(),
        )
        return
    else:
        from datetime import datetime

        proposal = i.proposal
        require(
            proposal
            and proposal["version"] == i.version
            and str(actor) != proposal["actor"]
            and i.phase != "verifying"
        )
        i.proposal = None
        if op == "deny":
            return
        require(
            op == "accept_" + proposal["kind"]
            and all(t.status in ("done", "cancelled") for t in tasks)
        )
        if c.waiting:
            c.waited += (at - utc(c.waiting)).total_seconds()
            c.waiting = None
            i.next_check = None
        if op == "accept_risk":
            until = datetime.fromisoformat(proposal["until"])
            require(
                i.owner
                and at < until <= at + timedelta(days=90)
                and str(actor) not in c.participants
            )
            i.phase = "risk_accepted"
            i.risk_until = until
            return
        c.outcome = proposal["kind"]
        if op == "accept_duplicate":
            i.canonical = UUID(proposal["canonical"])
    i.phase = "closed"
    c.ended = at
