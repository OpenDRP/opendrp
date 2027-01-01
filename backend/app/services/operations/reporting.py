"""Current-authority reporting. No unstructured field reaches an export."""

import csv
import io
import math
import statistics
from collections import Counter, defaultdict
from datetime import timedelta
from sqlalchemy import exists, select, or_, and_
from app.core.session_policy import utc
from app.models.evidence import now
from app.models.operations import (
    Cycle,
    Incident,
    Fact,
    Scope,
    Task,
    Link,
    Intent,
    Inbox,
)
from .dto import require
from .signals import collection_visible, covered
from .workflow import clock, OPEN


def phase(i, at):
    if i.phase == "risk_accepted" and i.risk_until and utc(i.risk_until) <= at:
        return "declared"
    return i.phase


def query(g, q, at, permission="read", queue=False, history=False):
    stmt = (
        select(Incident, Cycle)
        .join(Cycle, Cycle.incident == Incident.id)
        .where(collection_visible(g, permission))
    )
    if not history:
        stmt = stmt.where(
            Cycle.ordinal == Incident.ordinal, Incident.archived == q.archived
        )
    if q.priority:
        stmt = stmt.where(Incident.priority == q.priority)
    if q.code:
        stmt = stmt.where(Incident.code.startswith(q.code))
    if q.asset:
        stmt = stmt.where(
            exists(
                select(Scope.asset).where(
                    Scope.incident == Incident.id, Scope.asset == q.asset
                )
            )
        )
    if q.team:
        stmt = stmt.where(Incident.team == q.team)
    if q.kind:
        stmt = stmt.where(
            exists(
                select(Link.id).where(Link.incident == Incident.id, Link.kind == q.kind)
            )
        )
    if q.phase:
        cond = Incident.phase == q.phase
        if q.phase == "declared":
            cond = or_(
                cond, and_(Incident.phase == "risk_accepted", Incident.risk_until <= at)
            )
        if q.phase == "risk_accepted":
            cond = and_(cond, Incident.risk_until > at)
        stmt = stmt.where(cond)
    if q.review:
        stmt = stmt.where(Incident.review)
    if not history and q.start:
        stmt = stmt.where(Cycle.opened >= q.start, Cycle.opened < q.end)
    if q.overdue:
        stmt = stmt.where(Cycle.next_due < at)
    # The base predicate already verified all current source keys against
    # historical scope. Additional restrictions require full scope coverage.
    if q.mine or queue:
        personal = or_(
            Incident.owner == g.actor.id,
            exists(
                select(Task.id).where(
                    Task.cycle == Cycle.id,
                    Task.owner == g.actor.id,
                    Task.status.not_in(["done", "cancelled"]),
                )
            ),
        )
        base = g.assets(permission)
        work = g.assets("work")
        coordinate = g.assets("coordinate")
        # Omit only logically redundant predicates. collection_visible checks
        # that every historical key is in base, even for a personal queue.
        work_ok = True if base <= work else covered(work)
        coordinator_ok = True if base <= coordinate else covered(coordinate)
        mine = and_(personal, Incident.team.in_(g.teams), work_ok)
        if queue:
            mine = or_(
                mine,
                and_(
                    Incident.team.in_(g.teams),
                    Incident.owner.is_(None),
                    work_ok,
                ),
                exists(
                    select(Inbox.id)
                    .join(Intent, Intent.id == Inbox.intent)
                    .where(
                        Intent.epoch == g.rt.epoch,
                        Intent.cycle == Cycle.id,
                        Inbox.recipient == g.actor.id,
                        Intent.status != "cancelled",
                        or_(
                            and_(Inbox.level > 1, coordinator_ok),
                            and_(
                                Inbox.level == 1,
                                Incident.team.in_(g.teams),
                                work_ok,
                            ),
                        ),
                    )
                    .correlate(Incident, Cycle)
                ),
            )
        stmt = stmt.where(mine, Incident.phase != "closed")
    return stmt


def span(q, at):
    stop = utc(q.end) if q.end else at
    start = utc(q.start) if q.start else stop - timedelta(days=30)
    require(start < stop <= at, 422)
    return start, stop


async def export_rows(g, q):
    at = now()
    require(q.start and q.end, 422)
    start, stop = span(q, at)
    stmt = (
        query(g, q, at, "export", history=True)
        .where(Cycle.opened >= start, Cycle.opened < stop)
        .order_by(Incident.id, Cycle.ordinal)
        .limit(1001)
    )
    data = (await g.db.execute(stmt)).all()
    require(len(data) <= 1000, 422)
    return [
        dict(
            code=i.code,
            version=i.version,
            cycle=c.ordinal,
            peak=c.peak,
            outcome=c.outcome or "open",
            **{
                k: utc(getattr(c, k)).isoformat() if getattr(c, k) else ""
                for k in (
                    "opened",
                    "ack",
                    "started",
                    "first",
                    "accepted",
                    "verified",
                    "ended",
                )
            },
            duration_seconds=(utc(c.ended) - utc(c.opened)).total_seconds()
            if c.ended
            else "",
            quality="review" if i.review else "observed",
            sla="|".join(t["state"] for t in clock(c, at)) or "untimed",
        )
        for i, c in data
    ]


def encode(rows):
    require(rows, 422)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(rows[0].keys())
    for row in rows:
        values = []
        for val in row.values():
            s = str(val)
            require(
                not any(ord(ch) < 32 for ch in s)
                and not s.lstrip().startswith(("=", "+", "-", "@")),
                422,
            )
            values.append(s)
        writer.writerow(values)
    data = stream.getvalue().encode()
    require(len(data) <= 2097152, 422)
    return data


def summary(values):
    values = sorted(values)
    return dict(
        n=len(values),
        median=statistics.median(values) if values else None,
        p95=values[math.ceil(0.95 * len(values)) - 1] if values else None,
    )


def fraction(n, d):
    return dict(n=n, total=d, value=n / d if d else None)


async def metrics(g, q):
    """Consume each authorized cycle once, retaining only numeric samples.

    Never hydrate a full incident graph or load every task owner. The
    distributions are exact, including the nearest-rank tail. A previous
    cycle is retained only until its successor has been seen.
    """
    from array import array
    from sqlalchemy import func, text

    at = now()
    start, end = span(q, at)
    stmt = query(g, q, at, "metrics", history=True)
    if g.db.get_bind().dialect.name == "postgresql":
        from .read_window import lookup

        window = await lookup(g, q, "metrics", at)
        if window and window.hit is not None:
            return window.hit
        await g.db.execute(text(
            "SELECT set_config('enable_nestloop', 'off', true), set_config('jit', 'off', true)"
        ))
        return await _postgres_metrics(g, q, stmt, at, start, end, window)
    cols = (
        Cycle.incident, Cycle.ordinal, Cycle.policy, Cycle.peak, Cycle.opened,
        Cycle.seen, Cycle.ack, Cycle.started, Cycle.first, Cycle.accepted,
        Cycle.submitted, Cycle.verified, Cycle.ended, Cycle.outcome,
        Cycle.rejects, Cycle.limits, Cycle.original, Incident.phase,
        Incident.risk_until, Incident.ordinal.label("latest"), Incident.review,
        Incident.priority, Incident.created, Incident.owner,
    )
    rows = await g.db.stream(
        stmt.with_only_columns(*cols)
        .order_by(Cycle.incident, Cycle.ordinal)
        .execution_options(yield_per=256)
    )
    daily = defaultdict(Counter)
    due = defaultdict(Counter)
    samples = defaultdict(lambda: array("d"))
    priority = Counter()
    peak = Counter()
    opened = queued = mine = active_risks = expired = gaps = 0
    cohort = completed = rejected = unknown = timed = reopened = 0
    denominator = returns = 0
    preceding = None
    async for c in rows:
        origin = utc(c.opened)
        if preceding:
            uid, ordinal, cutoff = preceding
            returns += int(c.incident == uid and c.ordinal == ordinal + 1 and origin <= cutoff)
            preceding = None
        if c.verified and start <= utc(c.verified) < end:
            cutoff = utc(c.verified) + timedelta(days=30)
            if cutoff <= at:
                denominator += 1
                preceding = (c.incident, c.ordinal, cutoff)
        if c.latest == c.ordinal:
            gaps += int(c.review)
            current = phase(c, at)
            active_risks += int(current == "risk_accepted")
            expired += int(bool(c.risk_until and utc(c.risk_until) <= at))
            if current in OPEN:
                opened += 1
                queued += int(c.owner is None)
                mine += int(c.owner == g.actor.id)
                priority[c.priority] += 1
                peak[c.peak] += 1
                samples["total"].append((at - utc(c.created)).total_seconds())
                samples["cycle"].append((at - origin).total_seconds())
        if start <= origin < end:
            cohort += 1
            reopened += int(c.ordinal > 1)
            timed += int(c.policy is not None)
            rejected += c.rejects
            daily[origin.date().isoformat()]["reopened" if c.ordinal > 1 else "declared"] += 1
            for key in ("ack", "started", "first", "accepted"):
                value = getattr(c, key)
                if value and (key != "accepted" or c.verified):
                    samples[key].append((utc(value) - origin).total_seconds())
            if c.verified:
                completed += 1
                for key in ("first", "accepted"):
                    anchor = getattr(c, key)
                    if anchor:
                        samples["after_" + key].append((utc(c.verified) - utc(anchor)).total_seconds())
            if c.seen and utc(c.seen) <= origin:
                samples["seen"].append((origin - utc(c.seen)).total_seconds())
            else:
                unknown += 1
        if c.ended and start <= utc(c.ended) < end:
            daily[utc(c.ended).date().isoformat()][c.outcome] += 1
        for target in clock(c, at):
            if target["due"] and start <= target["due"] < end:
                due[target["goal"]][target["state"]] += 1
    for item in due.values():
        item["ratio"] = fraction(item["late"], item["late"] + item["met"])
    allowed = stmt.with_only_columns(Cycle.id).subquery()
    events = await g.db.stream(
        select(Fact.at, Fact.kind).where(
            Fact.cycle.in_(select(allowed.c.id)),
            Fact.at >= start, Fact.at < end,
            Fact.kind.in_(["accept_risk", "risk_due", "reconsider"]),
        ).execution_options(yield_per=256)
    )
    async for when, kind in events:
        daily[utc(when).date().isoformat()][kind] += 1
    active = stmt.where(
        Cycle.ordinal == Incident.ordinal,
        or_(Incident.phase.in_(OPEN),
            and_(Incident.phase == "risk_accepted", Incident.risk_until <= at)),
    ).with_only_columns(Cycle.id)
    task_count, assigned, owned = (await g.db.execute(
        select(func.count(Task.id), func.count(Task.owner),
               func.count(Task.id).filter(Task.owner == g.actor.id))
        .where(Task.cycle.in_(active), Task.status.not_in(["done", "cancelled"]))
    )).one()

    def duration(key, n=cohort):
        return dict(**summary(samples[key]), pending=n - len(samples[key]))

    stats = dict(
        K01=opened,
        K02=dict(current=priority, peak=peak),
        K03={k: summary(samples[k]) for k in ("total", "cycle")},
        K04=due,
        K05=duration("ack"),
        K06=duration("started"),
        K07=dict(accepted=duration("accepted"), first=duration("first")),
        K08=dict(first=duration("after_first", completed),
                 accepted=duration("after_accepted", completed), rejected=rejected),
        K09=dict(reopened=reopened, fraction=fraction(returns, denominator)),
        K10=dict(my_cases=mine, my_tasks=owned, assigned_cases=opened - queued,
                 assigned_tasks=assigned, task_queue=task_count - assigned, queue=queued),
        K11=daily, K12=dict(active=active_risks, expired=expired),
        K13=dict(**summary(samples["seen"]), unknown=unknown),
        K14=fraction(timed, cohort),
    )
    if q.audience == "management":
        stats["K10"].pop("my_cases")
        stats["K10"].pop("my_tasks")
    return dict(values=stats, version=1, as_of=at, start=start, end=end,
                audience=q.audience, cohort=cohort, incomplete=gaps)


async def _postgres_metrics(g, q, stmt, at, start, end, window=None):
    """Keep ordered distributions and goal counters inside one PG snapshot.

    The materialized relation is per statement. Every consumer, including the
    task and fact aggregates, starts with the same authorized cycle IDs.
    """
    from sqlalchemy import func, literal, case, union_all, true, extract
    from .workflow import GOALS

    rows = stmt.with_only_columns(
        Cycle.id, Cycle.incident, Cycle.opened, Cycle.ordinal, Cycle.peak,
        Cycle.policy, Cycle.submitted, Cycle.verified, Cycle.ended, Cycle.ack,
        Cycle.started, Cycle.first, Cycle.accepted, Cycle.rejects, Cycle.seen,
        Cycle.outcome, Cycle.limits, Incident.created, Incident.priority,
        Incident.owner, Incident.review, Incident.risk_until, Incident.phase,
        (Incident.ordinal == Cycle.ordinal).label("current_cycle"),
    ).cte("allowed").prefix_with("MATERIALIZED")
    c = rows.c
    active = and_(c.current_cycle, or_(
        c.phase.in_(sorted(OPEN)),
        and_(c.phase == "risk_accepted", c.risk_until <= at),
    ))
    cohort = and_(c.opened >= start, c.opened < end)

    def count(condition):
        return func.count().filter(condition)

    def stats(value, cond):
        return func.json_build_object(
            "n", func.count(value).filter(cond),
            "median", func.percentile_cont(0.5).within_group(value)
                .filter(and_(cond, value.is_not(None))),
            "p95", func.percentile_disc(0.95).within_group(value)
                .filter(and_(cond, value.is_not(None))),
        )

    def seconds(later, earlier):
        return extract("epoch", later - earlier)

    fields = [
        count(active).label("open_cases"), count(cohort).label("population"),
        count(and_(active, c.owner.is_(None))).label("queued"),
        count(and_(active, c.owner == g.actor.id)).label("mine"),
        count(and_(c.current_cycle, c.review)).label("gaps"),
        count(and_(c.current_cycle, c.phase == "risk_accepted", c.risk_until > at)).label("risk"),
        count(and_(c.current_cycle, c.risk_until <= at)).label("expired"),
        count(and_(cohort, c.ordinal > 1)).label("again"),
        count(and_(cohort, c.policy.is_not(None))).label("timed"),
        count(and_(cohort, c.verified.is_not(None))).label("complete"),
        func.coalesce(func.sum(c.rejects).filter(cohort), 0).label("rejected"),
        stats(seconds(literal(at), c.opened), active).label("cycle"),
        stats(seconds(literal(at), c.created), active).label("total"),
        stats(seconds(c.opened, c.seen), and_(cohort, c.seen <= c.opened)).label("seen"),
    ]
    for key in ("ack", "started", "first", "accepted"):
        sample = and_(cohort, c.verified.is_not(None)) if key == "accepted" else cohort
        fields.append(stats(seconds(c[key], c.opened), sample).label(key))
    for key in ("first", "accepted"):
        fields.append(stats(seconds(c.verified, c[key]), cohort).label("after_" + key))
    for level in range(1, 5):
        for key in ("priority", "peak"):
            fields.append(count(and_(active, c[key] == level)).label(key + str(level)))
    # A moving window is reusable only if neither endpoint, an expiring
    # risk, an SLA target nor a follow-up cutoff can change any bucket.
    # K03 ages alone advance linearly. Exclude all boundary equalities.
    from .read_window import PANEL_WINDOW

    def near(value, lower):
        return value.between(lower, lower + PANEL_WINDOW)

    def crossing(value):
        return or_(near(value, start), near(value, end))

    edges = [near(c.risk_until, at), near(c.verified + timedelta(days=30), at)]
    if not q.end:
        edges.extend(crossing(value) for value in (c.opened, c.ended, c.verified))
    summary_row = select(*fields).select_from(rows).subquery()

    tasks = (
        select(
            func.count(Task.id).label("tasks"),
            func.count(Task.owner).label("assigned"),
            count(Task.owner == g.actor.id).label("my_tasks"),
        ).select_from(rows).join(Task, Task.cycle == c.id)
        .where(active, Task.status.not_in(["done", "cancelled"])).subquery()
    )
    successor = rows.alias("following")
    limit = c.verified + timedelta(days=30)
    repeats = (
        select(func.count().label("observed"), count(successor.c.opened <= limit).label("back"))
        .select_from(rows.outerjoin(successor, and_(
            successor.c.incident == c.incident, successor.c.ordinal == c.ordinal + 1)))
        .where(c.verified >= start, c.verified < end, limit <= at).subquery()
    )

    def day(value):
        return func.to_char(func.timezone("UTC", value), "YYYY-MM-DD")

    events = union_all(
        select(day(c.opened).label("day"), case((c.ordinal == 1, "declared"),
            else_="reopened").label("event")).where(cohort),
        select(day(c.ended), c.outcome).where(c.ended >= start, c.ended < end),
        select(day(Fact.at), Fact.kind).select_from(rows).join(Fact, Fact.cycle == c.id)
        .where(Fact.at >= start, Fact.at < end, Fact.kind.in_(["risk_due", "accept_risk", "reconsider"])),
    ).subquery()
    days = select(events, func.count().label("n")).group_by(events.c.day, events.c.event).subquery()

    # Compute deadlines in UTC. Boundaries match clock(), including the
    # pending submission rule and an exact (non-late) arrival at due.
    targets = []
    for pos, (goal, done) in enumerate(zip(GOALS, (c.ack, c.started, c.accepted, c.verified))):
        anchor = c.first if pos == 3 else c.opened
        due = anchor + func.make_interval(0, 0, 0, 0, 0, 0, c.limits[pos].as_integer())
        edges.append(near(due, at))
        if not q.end:
            edges.append(near(due, start))
        pending = and_(done.is_(None), c.submitted <= due, c.ended.is_(None)) if pos == 2 else False
        state = case(
            (pending, "pending"),
            (func.coalesce(done, c.ended, at) > due, "late"),
            (done.is_not(None), "met"), (c.ended.is_not(None), "excluded"), else_="open",
        )
        targets.append(select(literal(goal).label("goal"), state.label("state"))
                       .where(due >= start, due < end))
    goals = union_all(*targets).subquery()
    counts = select(goals, func.count().label("n")).group_by(goals.c.goal, goals.c.state).subquery()

    def collect(part):
        return select(func.json_agg(func.row_to_json(part.table_valued()))).select_from(part).scalar_subquery()

    unstable = exists(select(c.id).where(or_(*edges)))
    if not q.end:
        changing_fact = exists(
            select(Fact.id).select_from(rows).join(Fact, Fact.cycle == c.id)
            .where(Fact.kind.in_(["risk_due", "accept_risk", "reconsider"]), crossing(Fact.at))
        )
        unstable = or_(unstable, changing_fact)
    result = select(summary_row, tasks, repeats, unstable.label("changing"), collect(days).label("days"),
                    collect(counts).label("goals")).select_from(
        summary_row.join(tasks, true()).join(repeats, true()))
    r = (await g.db.execute(result)).one()._mapping
    trend = defaultdict(Counter)
    for point in r["days"] or ():
        trend[point["day"]][point["event"]] += point["n"]
    targets_by_goal = defaultdict(Counter)
    for point in r["goals"] or ():
        targets_by_goal[point["goal"]][point["state"]] += point["n"]
    for item in targets_by_goal.values():
        item["ratio"] = fraction(item["late"], item["late"] + item["met"])

    def duration(key, denom="population"):
        return dict(**r[key], pending=r[denom] - r[key]["n"])

    def bucket(key):
        return {i: r[key + str(i)] for i in range(1, 5) if r[key + str(i)]}

    values = dict(
        K01=r["open_cases"], K02=dict(current=bucket("priority"), peak=bucket("peak")),
        K03=dict(total=r["total"], cycle=r["cycle"]), K04=targets_by_goal,
        K05=duration("ack"), K06=duration("started"),
        K07=dict(accepted=duration("accepted"), first=duration("first")),
        K08=dict(first=duration("after_first", "complete"),
                 accepted=duration("after_accepted", "complete"), rejected=r["rejected"]),
        K09=dict(reopened=r["again"], fraction=fraction(r["back"], r["observed"])),
        K10=dict(assigned_cases=r["open_cases"] - r["queued"], queue=r["queued"],
                 assigned_tasks=r["assigned"], task_queue=r["tasks"] - r["assigned"]),
        K11=trend, K12=dict(active=r["risk"], expired=r["expired"]),
        K13=dict(**r["seen"], unknown=r["population"] - r["seen"]["n"]),
        K14=fraction(r["timed"], r["population"]),
    )
    if q.audience != "management":
        values["K10"].update(my_cases=r["mine"], my_tasks=r["my_tasks"])
    data = dict(values=values, version=1, as_of=at, start=start, end=end,
                audience=q.audience, cohort=r["population"], incomplete=r["gaps"])
    if window and not r["changing"]:
        await window.retain(g, data)
    return data
