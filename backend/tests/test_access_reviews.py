"""Independent review of a specific policy version, using real session families."""
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

from fastapi import HTTPException
from pydantic import ValidationError
import pytest
from sqlalchemy import select

from app.core.audit import AuditLogger, AuditPersistenceError
from app.models.access import AccessAssignment, AccessDecision, AccessPolicy, AccessReview, DelegatedGrant
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.schemas.access_reviews import ReviewApply, ReviewPreview
from app.services.access_data import Query
from app.services.access_reviews import Reviews
from app.services.access_sessions import SessionBinding
from tests.test_access_management import harness  # noqa: F401
from tests.test_delegation import approve, change, data, hour, issue, team  # noqa: F401
from tests.test_licensing import NOW


@pytest.fixture
async def panel(team):  # noqa: F811
    w = team
    for key in ("reviewer", "other"):
        uid = w.ids[key] = uuid4()
        w.db.add(User(id=uid, email=key+"@dept.example", role="admin",
                      password_hash="synthetic", local_recovery_ready=True))
        await w.db.flush()
        w.b[key] = SessionBinding(uid, uuid4(), 1, "password", 4102444800)
        w.db.add(RefreshTokenFamily(user_id=uid, family_id=w.b[key].family_id))
    await w.db.commit()
    return w


def service(w, actor="reviewer"):
    return Reviews(w.db, w.b[actor], w.h.license)


async def plan(w, command, actor="reviewer"):
    revision = await w.db.scalar(select(AccessPolicy.revision))
    result = await service(w, actor).decide(ReviewPreview(revision=revision, change=command))
    effect = result.pop("effect")
    return ReviewApply(**result, request_id=uuid4()), effect


async def schedule(w, kind, target, reviewer="reviewer", due=11):
    request, _ = await plan(w, dict(kind="open", reviewer_id=w.ids[reviewer], due_at=hour(due),
                                    target=kind, target_id=target), "admin")
    saved = await service(w, "admin").decide(request)
    assert await service(w, "admin").decide(request) == saved
    return saved["target_id"]


def resolve(*ids, keep=False):
    return dict(kind="keep" if keep else "revoke", reviews=list(ids),
                reason="required" if keep else "no_longer_required")


async def test_named_independent_reviewer_and_context(panel):
    w = panel
    target = w.objects["north"]["id"]
    for name in ("admin", "D"):
        with pytest.raises(HTTPException):
            await schedule(w, "assignment", target, name)
    first = await schedule(w, "assignment", target)
    assert not (await service(w, "other").listing())["items"]
    with pytest.raises(HTTPException) as denial:
        await plan(w, resolve(first), "other")
    assert denial.value.status_code == 404
    w.b["other"] = replace(w.b["reviewer"], method="oidc")
    for key in ("other", "D"):
        with pytest.raises(HTTPException):
            await service(w, key).listing()
    items = (await service(w).options("assignment"))["items"]
    assert len(items) == 4 and all(len(i["reviewers"]) == 2 for i in items)
    request, _ = await plan(w, resolve(first, keep=True))
    reviewer = await w.db.get(User, w.ids["reviewer"])
    reviewer.local_recovery_ready = False
    await w.db.commit()
    with pytest.raises(HTTPException):
        await service(w).decide(request)
    assert not await w.db.get(AccessDecision, first)


@pytest.mark.parametrize("cause", ["role", "membership", "scope", "authority", "license", "subject", "period"])
async def test_new_snapshot_required(panel, cause):
    w = panel
    target = w.objects["alternate"]["id"]
    rid = await schedule(w, "assignment", target)
    request, _ = await plan(w, resolve(rid, keep=True))
    if cause == "role":
        await w.h.change(w.objects["Analyst"] | {"create": False, "actions": ["assets.read"]})
    elif cause == "membership":
        await w.h.change(w.objects["backup"] | {"create": False, "members": [w.ids["U"]]})
    elif cause == "scope":
        await w.h.change(w.objects["GS"] | {"create": False, "members": [w.x]})
    elif cause == "authority":
        await w.h.change(dict(kind="remove", target="assignment", id=w.objects["south"]["id"]))
    elif cause == "license":
        w.h.now = NOW + timedelta(days=42)
    elif cause == "subject":
        (await w.db.get(User, w.ids["D"])).is_active = False
        await w.db.commit()
    else:
        row = await w.db.get(AccessAssignment, target)
        row.starts_at, row.ends_at, row.basis = hour(6), hour(15), "Temporary"
        await w.db.commit()
    item = (await service(w).listing())["items"][0]
    assert item["state"] == "stale" and item["changes"] and not item["can_keep"]
    with pytest.raises(HTTPException):
        await service(w).decide(request)
    assert not await w.db.get(AccessDecision, rid)


async def test_overdue_no_extension_and_real_revocation(panel):
    w = panel
    limit = (await change(w, "admin", approve(w)))["target_id"]
    w.at = hour(8)
    grant = (await change(w, "D", issue(w, limit)))["target_id"]
    w.at = hour(9)
    rid = await schedule(w, "grant", grant, due=10)
    request, _ = await plan(w, resolve(rid, keep=True))
    w.at = hour(10)
    with pytest.raises(HTTPException):
        await service(w).decide(request)
    assert (await service(w).listing())["items"][0]["state"] == "overdue"
    request, _ = await plan(w, resolve(rid, keep=True))
    saved = await service(w).decide(request)
    assert saved["revision"] == request.revision and await service(w).decide(request) == saved
    assert (await service(w).listing())["items"][0]["result"]["decision"] == "keep"
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    rid = await schedule(w, "grant", grant)
    request, effect = await plan(w, resolve(rid))
    assert effect["affected"][str(w.ids["U"])]["lost"]["assets.read"]
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    saved = await service(w).decide(request)
    assert saved["revision"] == request.revision + 1
    assert (await w.db.get(AccessDecision, rid)).revision == saved["revision"]
    with pytest.raises(HTTPException):
        await data(w).page(Query(dataset="assets"))
    assert (await w.db.get(DelegatedGrant, grant)).closed_at


async def test_bulk_atomic_denial_audit_and_alternatives(panel, monkeypatch):
    w = panel
    limit = (await change(w, "admin", approve(w, "D", "Q", "Analyst", "GS")))["target_id"]
    w.at = hour(8)
    grant = (await change(w, "D", issue(w, limit)))["target_id"]
    w.at = hour(9)
    ids = [await schedule(w, "assignment", w.objects[name]["id"]) for name in ("south", "alternate")]
    foreign = await schedule(w, "limit", limit, "other")
    with pytest.raises(HTTPException):
        await plan(w, resolve(ids[0], foreign))
    one, effect = await plan(w, resolve(ids[0]))
    assert not effect["terminated"]
    both, effect = await plan(w, resolve(*ids))
    assert str(grant) in effect["terminated"]
    async def fail(*args, **kwargs):
        assert kwargs["require_persistence"] and not kwargs["commit"]
        raise AuditPersistenceError("synthetic")
    with monkeypatch.context() as patch:
        patch.setattr(AuditLogger, "emit", fail)
        with pytest.raises(AuditPersistenceError):
            await service(w).decide(both)
    assert not await w.db.scalar(select(AccessDecision))
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    result = await service(w).decide(one)
    assert (await data(w).page(Query(dataset="assets"))).total == 2
    with pytest.raises(HTTPException):
        await service(w).decide(both)
    assert await service(w).decide(one) == result
    assert not await w.db.get(AccessDecision, ids[1])
    next_id = await schedule(w, "assignment", w.objects["alternate"]["id"])
    other = await schedule(w, "assignment", w.objects["north"]["id"])
    batch, _ = await plan(w, resolve(next_id, other))
    saved = await service(w).decide(batch)
    for rid in [next_id, other]:
        assert (await w.db.get(AccessDecision, rid)).revision == saved["revision"]
    with pytest.raises(HTTPException):
        await data(w).page(Query(dataset="assets"))


async def test_expiry_limit_and_shutdown(panel):
    w = panel
    parent = (await change(w, "admin", approve(w)))["target_id"]
    rid = await schedule(w, "limit", parent)
    request, _ = await plan(w, resolve(rid))
    w.h.now = NOW + timedelta(days=70)
    with pytest.raises(HTTPException):
        await service(w).decide(request)
    assert (await service(w).listing())["items"][0]["state"] == "stale"
    with pytest.raises(HTTPException):
        await plan(w, resolve(rid, keep=True))
    await change(w, "admin", dict(kind="withdraw", version=(await w.db.get(AccessReview, rid)).version,
                                  target_id=parent, reason="access_removed"))
    w.h.now = NOW
    assert (await service(w).listing())["items"][0]["state"] == "stale"


def test_review_request_constraints():
    for command in (resolve(), resolve(uuid4(), uuid4(), keep=True), resolve(uuid4()) | {"admin": True},
                    dict(kind="open", reviewer_id=uuid4(), target="grant", target_id=uuid4(), due_at="2030-10-10")):
        with pytest.raises(ValidationError):
            ReviewPreview(revision=1, change=command)
