"""Behavioral checks for the isolated operations composition."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.models.operations import Cycle, Task
from app.services.operations.dto import Plan, Change
from app.services.operations.workflow import clock, tighten, transition_task

T = datetime(2026, 3, 1, 9, tzinfo=timezone.utc)


def test_no_implicit_composition():
    from app.main import app

    assert not any("/operations/" in path for path in app.openapi()["paths"])


def test_verification_after_rejection():
    c = Cycle(
        opened=T,
        ack=T + timedelta(minutes=15),
        started=T + timedelta(minutes=61),
        first=T + timedelta(minutes=225),
        accepted=T + timedelta(minutes=245),
        verified=T + timedelta(minutes=258),
        limits=[900, 3600, 14400, 1800],
        original=[900, 3600, 14400, 1800],
    )
    assert [v["late_seconds"] for v in clock(c, c.verified)] == [0, 60, 300, 180]
    c.verified = c.accepted = None
    c.submitted = c.first
    assert clock(c, T + timedelta(hours=5))[2]["state"] == "pending"
    c.submitted = None
    assert clock(c, T + timedelta(hours=5))[2]["state"] == "late"
    tighten(c, [10, 20, 60, 100])
    tighten(c, [1000, 4000, 5000, 2000])
    assert c.limits == [900, 3600, 60, 100]


@pytest.mark.parametrize("offset,late", [(-1, False), (0, False), (1, True)])
def test_microsecond_boundary(offset, late):
    c = Cycle(opened=T, limits=[15, 20, 25, 5], original=[15, 20, 25, 5])
    assert (
        clock(c, T + timedelta(seconds=15, microseconds=offset))[0]["state"] == "late"
    ) == late


def test_contract_refuses_invalid_intents():
    for payload in [
        dict(kind="accept_risk", targets=[]),
        dict(kind="grant", tenant_id="b"),
        dict(kind="sla_version", levels=[[2, 1, 2, 1]] * 4),
        dict(kind="priority", targets=[dict(id=uuid4(), version=1) for _ in range(51)]),
    ]:
        with pytest.raises(ValidationError):
            Plan(reason="confirmed", **payload)
    for note in ("https://site.invalid", "<svg>", "a\u200fb", "a@b", "a\tb"):
        with pytest.raises(ValidationError):
            Change(kind="comment", version=1, reason="progress", note=note)


def test_implicit_dependency_is_part_of_dag():
    a, b = uuid4(), uuid4()
    tasks = {
        i: Task(
            id=i, parent=None if i == a else a, required=True, version=1, status="todo"
        )
        for i in [a, b]
    }
    with pytest.raises(HTTPException):
        transition_task(
            tasks,
            {},
            tasks[b],
            Change(
                kind="dependency",
                dependency=a,
                reason="blocked",
                version=1,
                task_version=1,
            ),
            T,
        )
    with pytest.raises(HTTPException):
        transition_task(
            tasks,
            {},
            tasks[b],
            Change(kind="cancel", reason="blocked", version=1, task_version=1),
            T,
        )


@pytest.mark.parametrize("stop", ["wait", "pause"])
def test_complete_utc_timeline_with_reassignment(stop):
    from app.models.operations import Incident
    from app.services.operations.dto import Target
    from app.services.operations.workflow import progress, decide

    owner, substitute, reviewer = uuid4(), uuid4(), uuid4()
    case = Incident(id=uuid4(), version=1, owner=owner, phase="declared")
    cycle = Cycle(
        opened=T, seen=T - timedelta(hours=3), participants=[], waited=0,
        rejects=0, limits=[900, 3600, 14400, 1800], original=[900, 3600, 14400, 1800],
    )

    def apply(minute, kind, **args):
        change = Change(kind=kind, version=1, reason="progress", **args)
        progress(case, cycle, change, case.owner, T + timedelta(minutes=minute), [])

    def check(minute, kind):
        plan = Plan(kind=kind, reason="decision", targets=[Target(id=case.id, version=1)], proof=uuid4())
        decide(case, cycle, plan, reviewer, T + timedelta(minutes=minute), [])

    apply(15, "ack")
    apply(61, "start")
    apply(120, stop, next_check=T + timedelta(hours=3))
    case.owner = substitute
    apply(180, "resume")
    apply(225, "submit", proof=uuid4())
    check(235, "reject")
    assert cycle.first == T + timedelta(minutes=225)
    assert cycle.accepted is None and cycle.rejects == 1
    apply(245, "submit", proof=uuid4())
    check(258, "verify_and_close")
    goals = clock(cycle, T + timedelta(days=1))
    assert [g["due"] for g in goals] == [T + timedelta(minutes=m) for m in (15, 60, 240, 255)]
    assert [g["late_seconds"] for g in goals] == [0, 60, 300, 180]
    assert cycle.waited == 3600 and cycle.verified - cycle.accepted == timedelta(minutes=13)
    assert cycle.verified - cycle.opened == timedelta(minutes=258)
    assert cycle.opened - cycle.seen == timedelta(hours=3)
    assert set(cycle.participants) == {str(owner), str(substitute)}


@pytest.mark.parametrize("month,day,hour,prior,after", [
    (3, 8, 6, "01:30 -0500", "03:30 -0400"),
    (11, 1, 5, "01:30 -0400", "01:30 -0500"),
])
def test_elapsed_utc_not_wall_clock(month, day, hour, prior, after):
    from zoneinfo import ZoneInfo

    t = datetime(2026, month, day, hour, 30, tzinfo=timezone.utc)
    local = ZoneInfo("America/New_York")
    c = Cycle(opened=t, limits=[3600]*4, original=[3600]*4)
    due = t + timedelta(seconds=3600)
    assert t.astimezone(local).strftime("%H:%M %z") == prior
    assert due.astimezone(local).strftime("%H:%M %z") == after
    for usec, expected in [(-1, "open"), (0, "open"), (1, "late")]:
        state = clock(c, due + timedelta(microseconds=usec))[0]
        assert state["due"] == due and state["state"] == expected


def test_risk_expiry_does_not_wait_for_worker():
    from app.models.operations import Incident
    from app.services.operations.dto import Target
    from app.services.operations.workflow import decide
    from app.services.operations.reporting import phase

    owner, reviewer = uuid4(), uuid4()
    case = Incident(id=uuid4(), version=1, owner=owner, phase="working")
    cycle = Cycle(opened=T, participants=[str(owner)])
    targets = [Target(id=case.id, version=1)]
    for days in (91, 0):
        with pytest.raises(HTTPException):
            decide(case, cycle, Plan(kind="risk_propose", targets=targets, reason="exception",
                   until=T + timedelta(days=days)), owner, T, [])
    end = T + timedelta(days=90)
    decide(case, cycle, Plan(kind="risk_propose", targets=targets, reason="exception",
           until=end), owner, T, [])
    case.version += 1
    approve = Plan(kind="accept_risk", targets=[Target(id=case.id, version=2)], reason="review")
    with pytest.raises(HTTPException):
        decide(case, cycle, approve, owner, T, [])
    decide(case, cycle, approve, reviewer, T, [])
    assert phase(case, end - timedelta(microseconds=1)) == "risk_accepted"
    assert phase(case, end) == "declared" and phase(case, end + timedelta(days=1)) == "declared"
    assert not cycle.verified and not cycle.ended

@pytest.mark.parametrize("kind", [
    "verify_and_close", "risk_propose", "accept_risk", "archive", "accept_false_positive",
])
def test_individual_decisions_are_never_batchable(kind):
    members = [{"id": uuid4(), "version": 1} for _ in range(2)]
    with pytest.raises(ValidationError, match="invalid targets"):
        Plan(kind=kind, reason="test", targets=members)


def test_csv_rejects_active_cells_line_breaks_and_oversized_output():
    from app.services.operations.reporting import encode

    for value in ("=cmd", " +1", "-2", "  @name", "x\ry", "x\ny", "x\ty"):
        with pytest.raises(HTTPException) as blocked:
            encode([{"code": value}])
        assert blocked.value.status_code == 422
    with pytest.raises(HTTPException) as oversized:
        encode([{"code": "a" * 2100}] * 1000)
    assert oversized.value.status_code == 422
    content = encode([{"code": 'München, "Fälle"'}] * 1000)
    assert content.decode().splitlines() == ['"code"'] + ['"München, ""Fälle"""'] * 1000


@pytest.mark.parametrize("op,allowed,after", [
    ("ack", {"declared"}, "acknowledged"),
    ("start", {"acknowledged"}, "working"),
    ("pause", {"working"}, "paused"),
    ("wait", {"working"}, "waiting"),
    ("resume", {"waiting", "paused"}, "working"),
    ("submit", {"working"}, "verifying"),
])
def test_progress_only_from_authorized_states(op, allowed, after):
    from app.models.operations import Incident
    from app.services.operations.workflow import OPEN, progress

    person, other = uuid4(), uuid4()
    change = Change(kind=op, reason="manual", version=2, proof=uuid4(),
                    next_check=T + timedelta(seconds=1))
    for before in OPEN | {"risk_accepted", "closed"}:
        case = Incident(phase=before, owner=person, version=2, archived=False)
        c = Cycle(opened=T - timedelta(hours=2), participants=[], waited=0,
                  waiting=T - timedelta(minutes=5) if before in ("waiting", "paused") else None)
        with pytest.raises(HTTPException):
            progress(case, c, change, other, T, [])
        assert case.phase == before
        if before not in allowed:
            with pytest.raises(HTTPException):
                progress(case, c, change, person, T, [])
            assert case.phase == before
            continue
        if op == "submit":
            with pytest.raises(HTTPException):
                progress(case, c, change, person, T, [Task(required=True, status="todo")])
        if op in ("wait", "pause"):
            with pytest.raises(HTTPException):
                progress(case, c, change.model_copy(update={"next_check": T}), person, T, [])
        progress(case, c, change, person, T, [])
        assert case.phase == after and c.participants == [str(person)]
        if op == "resume":
            assert c.waited == 300 and c.waiting is None and case.next_check is None
        if op == "submit":
            assert c.first == T == c.submitted


def test_risk_lifetime_and_independent_approval():
    from types import SimpleNamespace
    from app.models.operations import Incident
    from app.services.operations.workflow import decide
    from app.services.operations.reporting import phase

    author, reviewer, witness = uuid4(), uuid4(), uuid4()
    end = T + timedelta(days=90)
    i = Incident(phase="working", owner=author, version=5, archived=False)
    c = Cycle(opened=T, participants=[str(author), str(witness)], limits=[15, 60, 90, 30], original=[15, 60, 90, 30])
    p = SimpleNamespace(kind="risk_propose", until=end)
    for bad in (T, end + timedelta(microseconds=1)):
        with pytest.raises(HTTPException):
            decide(i, c, SimpleNamespace(kind=p.kind, until=bad), author, T, [])
    with pytest.raises(HTTPException):
        decide(i, c, p, reviewer, T, [])
    decide(i, c, p, author, T, [])
    accept = SimpleNamespace(kind="accept_risk")
    prior = i.proposal.copy()
    with pytest.raises(HTTPException):
        decide(i, c, accept, reviewer, T, [])
    i.version += 1
    for who, at, tasks in [
        (witness, T, []), (author, T, []), (reviewer, end, []),
        (reviewer, T, [Task(status="doing")]),
    ]:
        i.proposal = prior.copy()
        with pytest.raises(HTTPException):
            decide(i, c, accept, who, at, tasks)
        assert i.phase == "working" and not c.ended
    i.proposal = prior.copy()
    decide(i, c, accept, reviewer, T, [])
    assert phase(i, end - timedelta(microseconds=1)) == "risk_accepted"
    assert phase(i, end) == "declared" and not c.ended
    assert clock(c, end)[2]["state"] == "late"


def test_task_blocks_explicit_resume_dependencies_and_cancellation():
    a = Task(id=uuid4(), required=True, status="todo", version=1)
    b = Task(id=uuid4(), required=False, status="todo", version=1)
    tasks = {a.id: a, b.id: b}

    def run(task, kind, **extra):
        change = Change(version=1, task_version=task.version, kind=kind, reason="manual", **extra)
        transition_task(tasks, {}, task, change, T)

    with pytest.raises(HTTPException):
        run(a, "cancel")
    run(a, "take")
    with pytest.raises(HTTPException):
        run(a, "block", next_check=T)
    run(a, "block", next_check=T + timedelta(hours=2))
    assert a.status == "blocked" and a.review > T
    with pytest.raises(HTTPException):
        run(a, "complete", proof=uuid4())
    run(a, "take")
    assert a.status == "doing" and a.review is None
    with pytest.raises(HTTPException):
        run(a, "complete")
    run(a, "complete", proof=uuid4())
    assert a.status == "done" and a.version == 5
    run(a, "return")
    assert a.status == "todo" and a.version == 6
    run(b, "cancel")
    assert b.status == "cancelled"
    with pytest.raises(HTTPException):
        run(b, "take")
