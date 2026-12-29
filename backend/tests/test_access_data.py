"""Managed data tests. Use real grants, bearer sessions and the internal test licence."""
import asyncio
import csv
import io
import json
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, HTTPException, Request
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import select

from app.api.deps import get_current_user, get_db
from app.core import database
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.core.security import decode_token
from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.breach import Breach
from app.models.dns_observation import DNSObservation
from app.models.finding import Finding
from app.models.installation_license import InstallationLicense
from app.models.module import Module
from app.models.phishing import PhishingDomain
from app.models.source_observation import SourceObservation
from app.models.user import User
from app.services.access_data import Query, ScopedData, Triage
from app.services.access_sessions import binding_from_verified
from tests.test_access_lifecycle import bearer, login
from tests.test_access_management import Harness, asset, assignment, group, role
from tests.test_licensing import NOW, _claims, _document

N, S, SHARED, OTHER = "north.example", "south.example", "shared.example", "orphan.example"
MAIL = "operator@south.example"
PRIVATE = "not-for-disclosure"
PUBLIC = ("assets", "breaches", "dns", "exposure", "phishing", "findings")


def finding(key):
    return Finding(module="sample", finding_kind="sample", connector_name="synthetic",
                   dedup_key=str(uuid4()), matched_asset=key, title=PRIVATE, payload={"note": PRIVATE})


def breach(key, mail=None):
    return Breach(breach_name=str(uuid4()), domain="source.example", title=PRIVATE, matched_domain=key,
                  matched_email=mail, data_classes=["Email addresses", PRIVATE], breach_date=date(2026, 1, 1),
                  description=PRIVATE, attributes={"raw": PRIVATE})


def phishing(key):
    return PhishingDomain(phishing_domain=str(uuid4()) + ".example", matched_asset=key,
                          detection_source="synthetic", verdict_reason=PRIVATE, confidence=79,
                          signals={"raw": PRIVATE}, urlscan_final_url=f"https://test:{PRIVATE}@safe.example/{PRIVATE}?a=1#x")


def dns(key, value=None):
    now = datetime.now(timezone.utc)
    return DNSObservation(observation_key=str(uuid4()), subject=key, record_type="A", value=value,
                          observation_type="record", first_seen_at=now, last_seen_at=now,
                          status="current", source="synthetic", metadata_json={"text": PRIVATE})


def observation(key, module="exposure", candidate=None):
    now = datetime.now(timezone.utc)
    return SourceObservation(module=module, source="synthetic", observation_key=str(uuid4()),
                             subject=PRIVATE, matched_asset=key, candidate_id=candidate,
                             first_seen_at=now, last_seen_at=now, payload={"raw": PRIVATE})


@pytest.fixture
async def world(db_session, test_admin, test_viewer, client):
    db = db_session
    test_admin.local_recovery_ready = True
    await db.commit()
    h = Harness(db, test_admin.id, Ed25519PrivateKey.generate())
    await h.activate()
    uid = test_viewer.id
    await h.change({"kind": "convert", "id": uid})
    ids = {k: await asset(db, k) for k in (N, S, SHARED, OTHER)}
    mailbox = Asset(asset_type="email_account", asset_value=MAIL, normalized_value=MAIL)
    db.add_all([mailbox, Module(id="sample", label="Example", finding_kind="sample")])
    await db.commit()
    ids[MAIL] = mailbox.id
    read = ["assets.read", "findings.read", "dashboard.read"]
    reader = role(actions=read)
    analyst = role(name="Responder", actions=read + ["findings.triage"])
    full = role(name="Detail", actions=["assets.read", "exports.create", "sensitive.read"])
    north = group("asset_group", [ids[N], ids[SHARED]], "North")
    south = group("asset_group", [ids[S], ids[SHARED], ids[MAIL]], "South")
    team = group("user_group", [uid], "SOC")
    direct = assignment(reader["id"], north["id"], user_id=uid)
    via_team = assignment(analyst["id"], south["id"], user_group_id=team["id"])
    extra = assignment(full["id"], south["id"], user_id=uid)
    for command in (reader, analyst, full, north, south, team, direct, via_team, extra):
        await h.change(command)
    samples = {}
    for dataset, build in zip(PUBLIC[1:], (breach, dns, observation, phishing, finding), strict=True):
        samples[dataset] = {key: build(key) for key in (N, S, SHARED, OTHER)}
        db.add_all(samples[dataset].values())
    await db.commit()
    for dataset, values in samples.items():
        samples[dataset] = {key: row.id for key, row in values.items()}
    samples["assets"] = ids
    token = await login(client)
    binding = binding_from_verified(await db.get(User, uid), decode_token(token))
    assert binding
    return SimpleNamespace(h=h, svc=ScopedData(db, binding, license_service=h.license), samples=samples,
                           north=north, south=south, team=team, ids=ids, token=token, extra=extra)


async def test_lists_cards_history_filters_and_aggregates(world):
    svc = world.svc
    dashboard = await svc.dashboard()
    for dataset in PUBLIC:
        ids = world.samples[dataset]
        q = Query(dataset=dataset)
        page = await svc.page(q)
        assert page.total == len(ids) - 1 == dashboard["modules"][dataset]["total"]
        assert sum(x["count"] for x in dashboard["modules"][dataset]["series"]) == page.total
        assert {r["id"] for r in page.items} == set(ids.values()) - {ids[OTHER]}
        for row in page.items:
            assert row == await svc.detail(dataset, row["id"])
        data = page.model_dump_json()
        for marker in (PRIVATE, MAIL, OTHER, str(ids[OTHER]), "safe.example", "payload", "signals"):
            assert marker not in data
        for item in (ids[OTHER], uuid4()):
            with pytest.raises(NotFoundException) as error:
                await svc.detail(dataset, item)
            assert error.value.detail == "access_object_not_found"
        assert (await svc.page(Query(dataset=dataset, search=OTHER))).total == 0
        assert (await svc.page(Query(dataset=dataset, search="%"))).total == 0
        assert (await svc.page(Query(dataset=dataset, status="unknown-token"))).total == 0
        if dataset != "assets":
            related = await svc.page(Query(dataset=dataset, related=world.ids[N]))
            assert [x["id"] for x in related.items] == [ids[N]]
            with pytest.raises(NotFoundException):
                await svc.detail(dataset, ids[N], related=world.ids[S])
            with pytest.raises(NotFoundException):
                await svc.page(Query(dataset=dataset, related=world.ids[OTHER]))
        facets = await svc.facets(q)
        assert OTHER not in facets["suggestions"] and sum(facets["statuses"].values()) == page.total
        assert await svc.facets(Query(dataset=dataset, search=PRIVATE)) == {
            "revision": page.revision, "statuses": {}, "suggestions": []}
        first = await svc.page(Query(dataset=dataset, limit=1, order="label"))
        second = await svc.page(Query(dataset=dataset, order="label", revision=first.revision, offset=1))
        assert first.total == second.total and first.items[0] not in second.items
        empty = await svc.page(Query(dataset=dataset, revision=first.revision, offset=99))
        assert empty.total == first.total and not empty.items


async def test_all_linked_keys_conflicts_and_candidate_evidence(world):
    db, svc = world.h.db, world.svc
    mixed, hidden, cross = dns(N, S), dns(N, OTHER), dns(S, "unknown.example")
    email, mismatch = breach(S, MAIL), breach(N, MAIL)
    bad = phishing(S)
    bad.original_domain = OTHER
    db.add_all([mixed, hidden, cross, email, mismatch, bad, finding(None)])
    await db.commit()
    first, second, third, eid, mid, bid = (x.id for x in (mixed, hidden, cross, email, mismatch, bad))
    for key in (N, S):
        assert (await svc.detail("dns", first, related=world.ids[key]))["id"] == first
    for dataset, item in (("dns", second), ("dns", third), ("breaches", mid), ("phishing", bid)):
        with pytest.raises(NotFoundException):
            await svc.detail(dataset, item)
    for key in (S, MAIL):
        assert (await svc.detail("breaches", eid, related=world.ids[key]))["id"] == eid
    assert (await svc.page(Query(dataset="findings"))).total == 3
    pid = world.samples["phishing"][S]
    db.add_all([observation(OTHER, "phishing", pid), observation(S, "phishing")])
    await db.commit()
    assert (await svc.page(Query(dataset="exposure"))).total == 3
    with pytest.raises(NotFoundException):
        await svc.detail("phishing", pid)
    await world.h.change(world.south | {"create": False, "members": [world.ids[SHARED], world.ids[S]]})
    with pytest.raises(NotFoundException):
        await svc.detail("breaches", eid, sensitive=True)
    await world.h.change(world.south | {"create": False, "members": [world.ids[SHARED]]})
    with pytest.raises(NotFoundException):
        await svc.detail("dns", first)


async def test_sensitive_json_and_csv_share_projection_and_action_intersection(world):
    db, svc = world.h.db, world.svc
    db.add(breach(S, MAIL))
    db.add(dns(S, N))
    await db.commit()
    assert (await svc.detail("assets", world.ids[MAIL]))["label"] == "Restricted"
    assert (await svc.detail("assets", world.ids[MAIL], sensitive=True))["contact"] == MAIL
    assert "origin" not in await svc.detail("phishing", world.samples["phishing"][N], sensitive=True)
    assert (await svc.detail("phishing", world.samples["phishing"][S], sensitive=True))["origin"] == "https://safe.example"
    for dataset in ("assets", "breaches", "phishing", "dns"):
        q = Query(dataset=dataset, sensitive=True)
        data = await svc.export(q)
        csv_data = await svc.export(q, output="csv")
        assert all(x not in data + csv_data for x in (N, OTHER, PRIVATE, "test:", "?a=", "#x"))
        items = json.loads(data)["items"]
        assert [x["id"] for x in csv.DictReader(io.StringIO(csv_data))] == [x["id"] for x in items]
        assert len(items) == (3 if dataset in ("assets", "breaches") else 2)
        if dataset in ("assets", "breaches"):
            assert MAIL in data and MAIL in csv_data
        if dataset == "breaches":
            assert "Email addresses" in data
        ordinary = await svc.export(Query(dataset=dataset))
        assert MAIL not in ordinary and "safe.example" not in ordinary and "classes" not in ordinary
    for dataset in ("exposure", "findings"):
        with pytest.raises(ForbiddenException):
            await svc.export(Query(dataset=dataset))
    await world.h.change(world.team | {"create": False, "members": []})
    assert json.loads(await svc.export(Query(dataset="assets")))["total"] == 3
    assert json.loads(await svc.export(Query(dataset="breaches")))["total"] == 1
    assert (await svc.page(Query(dataset="breaches"))).total == 2
    events = (await db.scalars(select(AuditLog).where(AuditLog.action == "access.use"))).all()
    assert any(x.details["sensitive"] for x in events)
    assert PRIVATE not in str([x.details for x in events])
    delivered = (await db.scalars(select(AuditLog).where(AuditLog.action == "access.export"))).all()
    assert {(x.details["dataset"], x.details["format"]) for x in delivered} == {
        (dataset, form) for dataset in ("assets", "breaches", "phishing", "dns") for form in ("csv", "json")}
    assert not any(MAIL in str(x.details) or PRIVATE in str(x.details) for x in delivered)


async def test_triage_batch_and_mandatory_audit(world, monkeypatch):
    svc, db = world.svc, world.h.db
    revision = (await svc.page(Query(dataset="assets"))).revision
    for dataset in ("breaches", "findings", "exposure"):
        ids = world.samples[dataset]
        positive = Triage(dataset=dataset, ids=(ids[S], ids[SHARED]), revision=revision, status="resolved")
        initial = (await svc.detail(dataset, ids[S]))["status"]
        for key in (N, OTHER):
            mixed = Triage(dataset=dataset, ids=(ids[S], ids[key]), revision=revision, status="resolved")
            with pytest.raises(NotFoundException):
                await svc.triage(mixed)
            assert (await svc.detail(dataset, ids[S]))["status"] == initial
        original = AuditLogger.emit

        async def fail_last(*args, **kwargs):
            if kwargs["action"] == "access.use":
                raise AuditPersistenceError("synthetic")
            await original(*args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(AuditLogger, "emit", fail_last)
            with pytest.raises(AuditPersistenceError):
                await svc.triage(positive)
        assert (await svc.detail(dataset, ids[S]))["status"] == initial
        assert await svc.triage(positive) == 2
        assert (await svc.detail(dataset, ids[SHARED]))["status"] == "resolved"
        assert (await svc.page(Query(dataset=dataset, status="resolved"))).total == 2
    events = (await db.scalars(select(AuditLog).where(AuditLog.action == "access.triage"))).all()
    assert len(events) == 6
    assert all(e.details["status"] == "resolved" and e.details["previous_status"] in {"observed", "active"}
               and e.details["changed_fields"] == ["status"] for e in events)


async def test_conservative_identity_and_group_changes(world):
    db, svc = world.h.db, world.svc
    fid = world.samples["findings"][N]
    shared = world.ids[SHARED]
    alias = Asset(asset_type="keyword_domain", asset_value=N.upper(), normalized_value=N.upper())
    db.add(alias)
    await db.commit()
    with pytest.raises(NotFoundException):
        await svc.detail("findings", fid)
    await db.delete(alias)
    await db.commit()
    assert (await svc.detail("findings", fid))["id"] == fid
    await world.h.change(world.north | {"create": False, "members": []})
    assert await svc.detail("assets", shared)
    await world.h.change(world.south | {"create": False, "members": [world.ids[N], world.ids[S]]})
    with pytest.raises(NotFoundException):
        await svc.detail("assets", shared)
    revision = (await svc.page(Query(dataset="assets"))).revision
    assert await svc.triage(Triage(dataset="findings", ids=(fid,), revision=revision, status="resolved")) == 1
    await world.h.change(world.south | {"create": False, "members": [world.ids[S]]})
    await db.delete(await db.get(Asset, world.ids[N]))
    await db.commit()
    new_id = await asset(db, N)
    with pytest.raises(NotFoundException):
        await svc.detail("assets", new_id)
    await world.h.change(world.north | {"create": False, "members": [new_id]})
    assert await svc.detail("assets", new_id)
    with pytest.raises(NotFoundException):
        await svc.detail("findings", fid)
    assert (await svc.page(Query(dataset="findings", related=new_id))).total == 0


async def test_verified_old_session_next_http_request_and_closed_delivery(world, client):
    db = world.h.db
    private = FastAPI()

    async def session():
        yield db

    private.dependency_overrides[get_db] = session

    @private.post("/internal")
    async def read(q: Query, request: Request, user=Depends(get_current_user)):
        return await ScopedData(db, request.state.access_session, license_service=world.h.license).page(q)

    headers = bearer(world.token)
    async with AsyncClient(transport=ASGITransport(app=private), base_url="https://testserver") as api:
        old = await api.post("/internal", headers=headers, json={"dataset": "findings"})
        assert old.status_code == 200 and old.json()["total"] == 3
        assert PRIVATE not in old.text and OTHER not in old.text
        revision = old.json()["revision"]
        await world.h.change(world.team | {"create": False, "members": []})
        new = await api.post("/internal", headers=headers, json={"dataset": "findings"})
        assert new.json()["total"] == 2 and S not in new.text
        stale = await api.post("/internal", headers=headers, json={
            "dataset": "findings", "offset": 1, "revision": revision,
        })
        assert stale.status_code == 409
        with pytest.raises(ConflictException):
            await world.svc.triage(Triage(dataset="findings", ids=(world.samples["findings"][S],),
                                          revision=revision, status="resolved"))
        for path in ("assets", "reports", "reports/capabilities", "jobs", "exports/assets",
                     "exports/stix", "alerts/queue", "users", "jobs/" + str(uuid4()),
                     "reports/" + str(uuid4()) + "/download", "dashboard/overview"):
            response = await client.get("/api/v1/" + path, headers=headers)
            assert response.status_code == 403, path
        await world.h.change(world.north | {"create": False, "members": []})
        assert (await api.post("/internal", headers=headers, json={"dataset": "findings"})).status_code == 403


@pytest.mark.parametrize("bad", [
    {"order": "matched_email"}, {"search_field": "payload"}, {"offset": 1}, {"order": "url"},
    {"dataset": "audit_log"}, {"dataset": "brand_abuse"}, {"dataset": "stix"},
    {"dataset": "alerts"}, {"dataset": "jobs"}, {"dataset": "reports"}, {"tenant": "another"},
    {"order": "contact"}, {"status": "bad\x00value"}, {"limit": 999},
])
def test_reject_unsupported_queries(bad):
    with pytest.raises(ValidationError):
        Query(**({"dataset": "assets"} | bad))


@pytest.mark.parametrize("bad", [
    {"status": "ignore"}, {"payload": {"extra": True}}, {"dataset": "phishing"},
    {"ids": []}, {"ids": [uuid4()] * 2},
])
def test_only_reviewed_status_operations(bad):
    with pytest.raises(ValidationError):
        Triage(**({"dataset": "findings", "ids": [uuid4()], "status": "resolved", "revision": 1} | bad))


async def test_committed_revocation_serializes_with_page(world, monkeypatch):
    h = world.h
    if h.db.get_bind().dialect.name != "postgresql":
        pytest.skip("Requires PostgreSQL transaction locks")
    plan = await h.preview(world.team | {"create": False, "members": []})
    began, finish, trying = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original = AuditLogger.emit

    async def hold(*args, **kwargs):
        if kwargs["action"] == "access.use":
            began.set()
            await finish.wait()
        await original(*args, **kwargs)

    async def revoke():
        async with database.AsyncSessionLocal() as db:
            writer = Harness(db, h.admin_id, h.signer)
            trying.set()
            return await writer.apply(plan)

    monkeypatch.setattr(AuditLogger, "emit", hold)
    query = Query(dataset="findings")
    page = asyncio.create_task(world.svc.page(query))
    await asyncio.wait_for(began.wait(), timeout=10)
    pending = asyncio.create_task(revoke())
    try:
        await trying.wait()
        await asyncio.sleep(0.1)
        assert not pending.done()
    finally:
        finish.set()
    assert (await page).total == 3
    assert (await asyncio.wait_for(pending, timeout=10))["revision"] == plan["revision"] + 1
    assert (await world.svc.page(query)).total == 2
    assert (await world.svc.dashboard())["modules"]["findings"]["total"] == 2
    assert S not in (await world.svc.facets(query))["suggestions"]
    with pytest.raises(NotFoundException):
        await world.svc.detail("findings", world.samples["findings"][S])


async def test_entitlement_and_no_output_on_audit_failure(world, monkeypatch):
    svc, h = world.svc, world.h
    h.now = NOW + timedelta(days=31)
    q = Query(dataset="assets", sensitive=True)
    assert MAIL in await svc.export(q)
    h.now = NOW + timedelta(days=61)
    for read in (svc.page, svc.facets, svc.export):
        with pytest.raises(ForbiddenException):
            await read(q)
    with pytest.raises(ForbiddenException):
        await svc.dashboard()
    await h.change(world.extra | {"create": False, "is_active": False})
    row = await h.db.get(InstallationLicense, 1)
    doc = _document(h.signer, _claims(row.deployment_id, sequence=2, edition="mssp",
                                     expires_at="2027-05-01T00:00:00Z", limits={"max_tenants": 2}))
    preview = await h.license.preview(doc)
    await h.license.activate(doc, row.version, preview["fingerprint"], user_id=h.admin_id, ip_address="127.0.0.1")
    assert (await svc.page(q)).total == 4 and MAIL not in (await svc.page(q)).model_dump_json()
    with pytest.raises(ForbiddenException):
        await svc.export(q)
    await h.change(world.extra | {"create": False, "is_active": True})

    async def fail(*args, **kwargs):
        raise AuditPersistenceError("synthetic")

    with monkeypatch.context() as patch:
        patch.setattr(AuditLogger, "emit", fail)
        for read in (svc.export, svc.page):
            with pytest.raises(AuditPersistenceError):
                await read(q)


async def test_hidden_derived_values_and_bounded_export(world):
    db, svc = world.h.db, world.svc
    q = Query(dataset="breaches", sensitive=True)
    before = await svc.dashboard(), await svc.facets(q), await svc.page(q), await svc.export(q)
    hidden = breach(OTHER)
    hidden.status = "takedown_requested"
    db.add(hidden)
    await db.commit()
    after = await svc.dashboard(), await svc.facets(q), await svc.page(q), await svc.export(q)
    assert before == after
    assert not (await svc.page(Query(dataset="breaches", status=hidden.status))).items
    db.add_all([breach(S) for _ in range(1001)])
    await db.commit()
    with pytest.raises(HTTPException) as error:
        await svc.export(q)
    assert error.value.status_code == 422
    assert (await svc.page(q)).total == 1004



async def test_scoped_regulated_page_stays_within_sql_budget(world):
    from sqlalchemy import event
    from app.core.session_policy import Evidence, Factor
    from app.models.session_policy import SessionPolicy
    from app.models.token import RefreshTokenFamily
    from app.services.family_assurance import stage_new_family

    db, svc = world.h.db, world.svc
    binding = svc.binding
    installed = await db.get(InstallationLicense, 1)
    installation_id = UUID(installed.deployment_id)
    now = datetime.now(timezone.utc)
    user = await db.get(User, binding.user_id)
    family = await db.scalar(select(RefreshTokenFamily).where(RefreshTokenFamily.family_id == binding.family_id))
    user.totp_enabled_at = now - timedelta(minutes=1)
    family.created_at = now
    family.last_issued_at = now
    db.add(SessionPolicy(
        installation_id=installation_id, selector="user", selector_id=user.id, phase="enforced",
        idle_minutes=30, absolute_hours=8, proof_minutes=10, factors=["local_totp"], operations=["export"],
        effective_at=now, transition_end=now, created_by=world.h.admin_id, created_at=now,
    ))
    await db.flush()
    await stage_new_family(
        db, user=user, family_id=binding.family_id, installation_id=installation_id,
        method="password", authenticated_at=now, evidence=Evidence(Factor.LOCAL_TOTP, now),
    )
    await db.commit()
    # Measure a steady-state, authorized read, as in the historical benchmark.
    await svc.page(Query(dataset="assets"))
    count = 0

    def track(*args):
        nonlocal count
        count += 1

    bind = db.get_bind()
    event.listen(bind, "before_cursor_execute", track)
    try:
        for dataset in ("assets", "breaches"):
            count = 0
            page = await svc.page(Query(dataset=dataset))
            assert world.samples[dataset][OTHER] not in {row["id"] for row in page.items}
            assert count <= 15
    finally:
        event.remove(bind, "before_cursor_execute", track)
