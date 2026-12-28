"""Real database, synthetic grants and signed installation claims."""
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.core.access import Action
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.exceptions import ConflictException, ForbiddenException
from app.models.access import AccessPolicy, DelegatedGrant, DelegationReceipt
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.schemas.delegation import Apply, Preview
from app.services import delegation_sources as src
from app.services.access_data import Query, ScopedData
from app.services.access_lifecycle import authorized_collection
from app.services.access_sessions import SessionBinding
from app.services.delegation import Delegation
from tests.test_access_management import assignment, asset, group, harness, role  # noqa: F401
from tests.test_licensing import NOW


def hour(n):
    return NOW + timedelta(hours=n)


async def setup(h, edition="enterprise"):
    await h.activate(edition)
    db = h.db
    ids = {"admin": h.admin_id}
    bindings = {}
    for key in ("D", "E", "U", "V", "W"):
        ids[key] = uuid4()
        db.add(User(id=ids[key], email=key.lower()+"@dept.example", full_name="Employee "+key,
                    role="viewer", password_hash="synthetic", access_mode="managed"))
    await db.flush()
    for key, uid in ids.items():
        bindings[key] = SessionBinding(uid, uuid4(), 1, "password", 4102444800)
        db.add(RefreshTokenFamily(user_id=uid, family_id=bindings[key].family_id))
    await db.commit()
    n, s, x, orphan = [await asset(db, v+".example") for v in ("north", "south", "shared", "orphan")]
    reader = ("assets.read", "findings.read", "dashboard.read")
    objects = dict(Reader=role(actions=reader), Analyst=role(actions=(*reader, "findings.triage"), name="Analyst"),
                   GN=group("asset_group", [n, x], "GN"), GS=group("asset_group", [s, x], "GS"),
                   P=group("user_group", [ids["D"], ids["U"]], "P"),
                   Q=group("user_group", [ids["U"], ids["V"]], "Q"),
                   backup=group("user_group", [ids["D"]], "Backup"))
    ids.update({k: v["id"] for k, v in objects.items()})
    objects.update(north=assignment(ids["Reader"], ids["GN"], user_id=ids["D"]),
                   south=assignment(ids["Analyst"], ids["GS"], user_id=ids["D"]),
                   alternate=assignment(ids["Analyst"], ids["GS"], user_group_id=ids["backup"]),
                   east=assignment(ids["Analyst"], ids["GS"], user_id=ids["E"]))
    for cmd in objects.values():
        await h.change(cmd)
    return SimpleNamespace(db=db, h=h, ids=ids, b=bindings, objects=objects, n=n, s=s, x=x, orphan=orphan)


def approve(w, who="D", people="P", name="Reader", scope="GN"):
    return dict(kind="approve", delegate_id=w.ids[who], people_id=w.ids[people], role_id=w.ids[name],
                scope_id=w.ids[scope], starts_at=hour(8), ends_at=hour(18), max_seconds=14400, basis="Shift")


def issue(w, parent, user="U", start=9, end=12):
    return dict(kind="issue", limit_id=parent, recipient_id=w.ids[user], starts_at=hour(start),
                ends_at=hour(end), basis="Cover")


async def preview(w, who, change):
    revision = await w.db.scalar(select(AccessPolicy.revision))
    svc = Delegation(w.db, w.b[who], w.h.license)
    response = await svc.decide(Preview(revision=revision, change=change), local=who == "admin")
    if who != "admin":
        assert response["effect"] == {"own_only": True}
    return Apply(**{k: v for k, v in response.items() if k != "effect"}, request_id=uuid4())


async def apply(w, who, body):
    svc = Delegation(w.db, w.b[who], w.h.license)
    return await svc.decide(body, local=who == "admin")


async def change(w, who, command):
    return await apply(w, who, await preview(w, who, command))


def data(w):
    return ScopedData(w.db, w.b["U"], license_service=w.h.license)


@pytest.fixture
async def team(harness, monkeypatch):  # noqa: F811
    w = await setup(harness)
    w.at = hour(7)
    monkeypatch.setattr(src, "now", lambda: w.at)
    return w


async def test_two_delegates_timeline_and_independent_sources(team):
    w = team
    d = await change(w, "admin", approve(w))
    q = await change(w, "admin", approve(w, "D", "Q", "Analyst", "GS"))
    e = await change(w, "admin", approve(w, "E", "P", "Analyst", "GS"))
    w.at = hour(8)
    for who in ("D", "V", "W"):
        with pytest.raises(HTTPException) as err:
            await preview(w, "D", issue(w, d["target_id"], who))
        assert err.value.status_code == 404
    with pytest.raises(HTTPException):
        await preview(w, "E", issue(w, q["target_id"]))
    a = await change(w, "D", issue(w, d["target_id"]))
    b = await change(w, "D", issue(w, q["target_id"], start=9.5, end=13.5))
    c = await change(w, "E", issue(w, e["target_id"], start=10, end=13))
    assert len({v["target_id"] for v in (a, b, c)}) == 3
    w.at = hour(9) - timedelta(microseconds=1)
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))
    for t, count in [(9, 2), (9.5, 3), (10, 3)]:
        w.at = hour(t)
        result = await data(w).page(Query(dataset="assets"))
        assert result.total == count and "orphan" not in str(result.items)
    w.at = hour(10.5)
    effect = await w.h.change(w.objects["Q"] | {"create": False, "members": [w.ids["V"]]})
    assert str(b["target_id"]) in effect["cascade"][str(q["target_id"])]["terminated"]
    assert (await data(w).page(Query(dataset="assets"))).total == 3
    w.at = hour(11)
    await change(w, "admin", dict(kind="withdraw", version=e["revision"], target_id=e["target_id"],
                                  reason="access_removed"))
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    w.at = hour(12) - timedelta(microseconds=1)
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    async def cross():
        async with authorized_collection(w.db, w.b["U"], Action.ASSETS_READ, target_id=w.n,
                                         license_service=w.h.license):
            w.at = hour(12)
    with pytest.raises(ForbiddenException):
        await cross()
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_alternative_paths_never_reattach(team):
    w = team
    q = await change(w, "admin", approve(w, "D", "Q", "Analyst", "GS"))
    w.at = hour(8)
    g = await change(w, "D", issue(w, q["target_id"]))
    await w.h.change(dict(kind="remove", target="assignment", id=w.objects["south"]["id"]))
    w.at = hour(9)
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    await w.h.change(w.objects["south"] | {"id": uuid4()})
    await w.h.change(w.objects["backup"] | {"create": False, "members": []})
    await w.h.change(w.objects["backup"] | {"create": False})
    assert (await w.db.get(DelegatedGrant, g["target_id"])).reason == "basis_lost"
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_expansion_never_follows_a_group_and_removal_is_terminal(team):
    w = team
    parent = await change(w, "admin", approve(w))
    w.at = hour(8)
    g = await change(w, "D", issue(w, parent["target_id"]))
    await w.h.change(w.objects["GN"] | {"create": False, "members": [w.n, w.x, w.orphan]})
    w.at = hour(9)
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    await w.h.change(w.objects["GN"] | {"create": False, "members": [w.n]})
    await w.h.change(w.objects["GN"] | {"create": False})
    assert (await w.db.get(DelegatedGrant, g["target_id"])).closed_at
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_authority_time_receipt_and_atomic_audit(team, monkeypatch):
    w = team
    cmd = approve(w)
    body = await preview(w, "admin", cmd)
    original = w.b["admin"]
    w.b["admin"] = replace(original, method="oidc")
    with pytest.raises(ForbiddenException):
        await apply(w, "admin", body)
    w.b["admin"] = original
    with pytest.raises(ForbiddenException):
        await preview(w, "D", cmd)

    async def fail(*args, **kwargs):
        raise AuditPersistenceError("synthetic")

    with monkeypatch.context() as m:
        m.setattr(AuditLogger, "emit", fail)
        with pytest.raises(AuditPersistenceError):
            await apply(w, "admin", body)
    assert not await w.db.scalar(select(DelegationReceipt))
    result = await apply(w, "admin", body)
    assert await apply(w, "admin", body) == result
    with pytest.raises(ConflictException):
        await apply(w, "admin", body.model_copy(update={"target_id": uuid4()}))
    w.at = hour(8)
    for end in (hour(13) + timedelta(microseconds=1), hour(19)):
        with pytest.raises(ForbiddenException):
            await preview(w, "D", issue(w, result["target_id"]) | {"ends_at": end})
    body = await preview(w, "D", issue(w, result["target_id"]))
    w.at += timedelta(minutes=3)
    with pytest.raises(ConflictException):
        await apply(w, "D", body)
    w.h.now = NOW + timedelta(days=70)
    with pytest.raises(ForbiddenException):
        await preview(w, "D", issue(w, result["target_id"]))
    await change(w, "admin", dict(kind="withdraw", target_id=result["target_id"],
                                  version=result["revision"], reason="access_removed"))


async def test_independent_projection_and_forbidden_roles(team):
    w = team
    privileged = role(actions=["assets.read", "exports.create", "sensitive.read"], name="Independent")
    await w.h.change(privileged)
    await w.h.change(assignment(privileged["id"], w.ids["GN"], user_id=w.ids["U"]))
    with pytest.raises(ForbiddenException):
        await preview(w, "admin", approve(w) | {"role_id": privileged["id"]})
    d = await change(w, "admin", approve(w))
    w.at = hour(8)
    await change(w, "D", issue(w, d["target_id"]))
    w.at = hour(9)
    with pytest.raises(ForbiddenException):
        await data(w).export(Query(dataset="breaches"))
    async with authorized_collection(w.db, w.b["U"], Action.FINDINGS_READ, target_id=w.n,
                                     license_service=w.h.license, sensitive=True) as use:
        assert use.scope.asset_ids and not use.scope.sensitive_asset_ids
    assert await data(w).export(Query(dataset="assets"))


def test_no_group_or_authority_from_client():
    for extra in ("group_id", "role_id", "installation_id", "admin", "scope_id", "permissions"):
        with pytest.raises(ValidationError):
            Preview(revision=1, change=dict(kind="issue", limit_id=uuid4(), recipient_id=uuid4(),
                                           starts_at=hour(8), ends_at=hour(9), basis="Shift", **{extra: uuid4()}))


async def test_disabled_subject_reactivation_requires_fresh_decision(team):
    from app.models.access import DelegationCandidate
    w = team
    parent = await change(w, "admin", approve(w))
    w.at = hour(8)
    first = await change(w, "D", issue(w, parent["target_id"], start=8.5))
    w.at = hour(9)
    user = await w.db.get(User, w.ids["U"])
    user.is_active = False
    await src.disable_dependencies(w.db, w.ids["admin"], [user])
    await w.db.commit()
    user.is_active = True
    await w.db.commit()
    assert not await w.db.scalar(select(DelegationCandidate.user_id))
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))
    with pytest.raises(HTTPException):
        await preview(w, "D", issue(w, parent["target_id"], start=10))
    next_limit = await change(w, "admin", approve(w) | {"starts_at": hour(10)})
    w.at = hour(10)
    later = await change(w, "D", issue(w, next_limit["target_id"]) | {"starts_at": None})
    assert first["target_id"] != later["target_id"]
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    delegate = await w.db.get(User, w.ids["D"])
    delegate.is_active = False
    await src.disable_dependencies(w.db, w.ids["admin"], [delegate])
    await w.db.commit()
    delegate.is_active = True
    await w.db.commit()
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_immediate_start_grace_and_secondary_authority(team):
    w = team
    parent = await change(w, "admin", approve(w))
    w.at = hour(8)
    w.h.now = NOW + timedelta(days=42)
    svc = Delegation(w.db, w.b["D"], w.h.license)
    rows = await svc.listing("candidates", limit_id=parent["target_id"])
    assert [p["id"] for p in rows["items"]] == [str(w.ids["U"])]
    assert "@" not in str(rows) and "profile" not in str(rows)
    p = await preview(w, "D", issue(w, parent["target_id"]) | {"starts_at": None})
    w.at += timedelta(seconds=15)
    g = await apply(w, "D", p)
    current = await w.db.get(DelegatedGrant, g["target_id"])
    assert src.utc(current.starts_at) == w.at and src.utc(current.ends_at) == hour(12)
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    with pytest.raises(ForbiddenException):
        await preview(w, "admin", approve(w, "U", "Q") | {"starts_at": hour(9)})
    w.h.now = NOW + timedelta(days=70)
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))
    await change(w, "admin", dict(kind="revoke", target_id=g["target_id"], version=g["revision"],
                                  reason="access_removed"))
    w.h.now = NOW
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_temporary_independent_utc_and_alternative_retention(team):
    w = team
    start = hour(8)
    end = start + timedelta(hours=2)
    cmd = assignment(w.ids["Reader"], w.ids["GN"], user_id=w.ids["U"], starts_at=start, ends_at=end, basis="Duty")
    await w.h.change(cmd)
    for point in (start - timedelta(microseconds=1), end, end + timedelta(microseconds=1)):
        w.at = point
        with pytest.raises(ForbiddenException):
            await data(w).page(Query(dataset="assets"))
    for point in (start, end - timedelta(microseconds=1)):
        w.at = point
        assert (await data(w).page(Query(dataset="assets"))).total == 2
    await w.h.change(dict(kind="remove", target="assignment", id=cmd["id"]))
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_candidate_retirement_and_role_meaning(team):
    w = team
    p = await change(w, "admin", approve(w))
    w.at = hour(8)
    i = await change(w, "D", issue(w, p["target_id"]))
    w.at = hour(9)
    await w.h.change(w.objects["Reader"] | {"create": False, "name": "Renamed"})
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    await w.h.change(w.objects["Reader"] | {"create": False, "actions": ["assets.read"]})
    await w.h.change(w.objects["Reader"] | {"create": False})
    assert (await w.db.get(DelegatedGrant, i["target_id"])).reason == "basis_lost"
    await w.h.change(dict(kind="remove", target="user_group", id=w.ids["P"]))
    with pytest.raises(ForbiddenException):
        await data(w).page(Query(dataset="assets"))


async def test_waiting_for_writer_rechecks_clock_and_conflicting_issue(team):
    import asyncio
    from app.core import database
    from app.services.admin_invariants import lock_active_admin_set
    from tests.test_access_management import Harness

    w = team
    if w.db.get_bind().dialect.name != "postgresql":
        pytest.skip("Requires PostgreSQL transaction locks")

    async def other(request):
        async with database.AsyncSessionLocal() as db:
            service = Delegation(db, w.b["D"], Harness(db, w.h.admin_id, w.h.signer).license)
            try:
                return await service.decide(request, local=False)
            except ConflictException:
                return None

    d = await change(w, "admin", approve(w))
    w.at = hour(8)
    plan = await preview(w, "D", issue(w, d["target_id"]))
    await lock_active_admin_set(w.db)
    waiting = asyncio.create_task(other(plan))
    await asyncio.sleep(.1)
    assert not waiting.done()
    w.at += timedelta(minutes=4)
    await w.db.rollback()
    assert await waiting is None
    a = await preview(w, "D", issue(w, d["target_id"]))
    b = await preview(w, "D", issue(w, d["target_id"]))
    results = await asyncio.gather(other(a), other(b))
    assert results.count(None) == 1
    assert await w.db.scalar(select(AccessPolicy.revision)) == a.revision + 1
    assert len(list(await w.db.scalars(select(DelegatedGrant)))) == 1


async def test_removing_one_candidate_group_closes_every_referencing_limit(team):
    w = team
    d = await change(w, "admin", approve(w))
    e = await change(w, "admin", approve(w, "E", "P", "Analyst", "GS"))
    other = await change(w, "admin", approve(w, "D", "Q", "Analyst", "GS"))
    w.at = hour(8)
    first = await change(w, "D", issue(w, d["target_id"]))
    second = await change(w, "E", issue(w, e["target_id"]))
    await change(w, "D", issue(w, other["target_id"]))
    w.at = hour(9)
    effect = await w.h.change(dict(kind="remove", target="user_group", id=w.ids["P"]))
    assert set(effect["cascade"]) == {str(d["target_id"]), str(e["target_id"])}
    for parent, child in ((d, first), (e, second)):
        outcome = effect["cascade"][str(parent["target_id"])]
        assert outcome["closed"] and outcome["terminated"] == [str(child["target_id"])]
    assert (await data(w).page(Query(dataset="assets"))).total == 2


async def test_frozen_tuple_session_installation_and_intervening_changes(team):
    from app.models.access import DelegationLimit
    from app.services.access_management import _snapshot
    from app.services.delegation import _available

    w = team
    request = approve(w, "D", "Q", "Analyst", "GS")
    with pytest.raises(ForbiddenException):
        await preview(w, "admin", request | {"scope_id": w.ids["GN"]})
    for start, end in ((8, 8), (9, 8)):
        with pytest.raises(ValidationError):
            Preview(revision=1, change=issue(w, uuid4(), start=start, end=end))
    prepared = await preview(w, "admin", request)
    original = w.b["admin"]
    alternate = replace(original, family_id=uuid4())
    w.db.add(RefreshTokenFamily(user_id=alternate.user_id, family_id=alternate.family_id))
    await w.db.commit()
    w.b["admin"] = alternate
    with pytest.raises(ConflictException):
        await apply(w, "admin", prepared)
    w.b["admin"] = original
    limit = await apply(w, "admin", prepared)
    lid = limit["target_id"]
    w.at = hour(8)
    parent = await w.db.get(DelegationLimit, lid)
    with pytest.raises(HTTPException) as foreign:
        await _available(w.db, parent, w.ids["D"], uuid4(), w.at)
    assert foreign.value.status_code == 404
    with pytest.raises(HTTPException) as outside:
        await preview(w, "D", issue(w, lid, "W"))
    assert outside.value.status_code == 404
    pending = await preview(w, "D", issue(w, lid))
    w.h.now = NOW + timedelta(days=70)
    with pytest.raises(ForbiddenException):
        await apply(w, "D", pending)
    w.h.now = NOW
    assert not await w.db.scalar(select(DelegatedGrant))
    plan = await preview(w, "D", issue(w, lid))
    await w.h.change(w.objects["Q"] | {"create": False, "members": [w.ids["V"]]})
    with pytest.raises(ConflictException):
        await apply(w, "D", plan)
    await w.h.change(w.objects["Q"] | {"create": False})
    with pytest.raises(HTTPException) as lost:
        await preview(w, "D", issue(w, lid))
    assert lost.value.status_code == 404
    v = await change(w, "D", issue(w, lid, "V"))
    w.at = hour(9)
    sources = (await _snapshot(w.db))[str(w.ids["V"])]["sources"]
    assert sources[str(v["target_id"])]["limit"] == str(lid)
    assert sources[str(v["target_id"])]["state"] == "active"
    assert not await src.resolved(w.db, uuid4(), w.at)
    await w.h.change(w.objects["GS"] | {"create": False, "members": [w.x]})
    assert (await w.db.get(DelegatedGrant, v["target_id"])).reason == "basis_lost"
