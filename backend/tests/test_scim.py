"""Synthetic inbound SCIM profile. No external directory is contacted."""

from datetime import timedelta
import secrets
from uuid import UUID, uuid4

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy import select

from app.api.v1.routers.provisioning import router
from app.core.config import settings
from app.models.scim import Binding, Credential, Group, Period, Person, Source
from app.services.identity import configured_provider, installation
from app.services.scim import common
from app.services.scim.common import fields, now, verifier
from app.services.scim.lifecycle import threshold
from app.services.scim.protocol import Error, GROUP, MSG, USER, change, parse
from tests import test_access_management, test_external_identity

harness = test_access_management.harness
provider = test_external_identity.provider


@pytest.fixture
async def directory(harness, provider, monkeypatch, live_redis):
    db = harness.db
    monkeypatch.setattr(settings, "SCIM_BASE_URL", "https://local.invalid/scim/v2")
    monkeypatch.setattr(settings, "SCIM_PEPPER", secrets.token_hex(32))
    monkeypatch.setattr(settings, "REDIS_URL", live_redis)
    await harness.activate()
    from app.licensing.service import LicenseService

    monkeypatch.setattr(
        common,
        "LicenseService",
        lambda session: LicenseService(session, harness.license.keys, lambda: harness.now),
    )
    iid = UUID((await installation(db)).deployment_id)
    at = now()
    source = Source(
        id=uuid4(),
        name="Fixture",
        state="active",
        installation_id=iid,
        profile="entra",
        org=str(uuid4()),
        provider_key=configured_provider(),
        issuer=provider,
        client_id=settings.OIDC_CLIENT_ID,
        sequence=0,
        baseline=0,
        configuration={},
        generation=uuid4(),
        trust_version=1,
        created_at=at,
        updated_at=at,
    )
    db.add(source)
    await db.flush()
    key = uuid4().hex
    token = "scim." + key + "." + secrets.token_urlsafe(32)
    cred = Credential(
        **fields(source, at),
        key_id=key,
        digest=verifier(source, token, 1),
        scopes="DUWGHX",
        epoch=1,
        generation=source.generation,
        trust_version=1,
        starts_at=at - timedelta(seconds=2),
        ends_at=at + timedelta(days=1),
    )
    db.add(cred)
    await db.commit()
    app = FastAPI()
    app.include_router(router, prefix="/scim")
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url=settings.SCIM_BASE_URL + "/",
        headers={"Authorization": "Bearer " + token},
    ) as client:
        yield client, source, cred


def user(login="staff", **extra):
    return {"schemas": [USER], "userName": login, "active": True, **extra}


def patch(path, value):
    return {"schemas": [MSG + "PatchOp"], "Operations": [{"op": "replace", "path": path, "value": value}]}


async def create_user(client, name="staff", **attrs):
    response = await client.post("Users", json=user(name, **attrs))
    assert response.status_code == 201, response.text
    assert response.headers["etag"] == response.json()["meta"]["version"]
    return response.json()["id"]


async def test_discovery_and_denial(directory):
    client, source, cred = directory
    for path in ("Schemas", "ServiceProviderConfig", "resourcetypes/User", "Schemas/" + USER):
        res = await client.get(path)
        assert res.status_code == 200, res.text
        assert (
            res.headers["content-type"] == "application/scim+json"
            and "no-store" in res.headers["cache-control"]
        )
    for fake in ("Bearer not-a-credential", "Basic bogus", ""):
        result = await client.get("Users", headers={"Authorization": fake})
        assert result.status_code == 401 and result.headers["www-authenticate"] == "Bearer"
    assert (await client.get("http://local.invalid/scim/v2/Users")).status_code == 403
    assert (await client.get("Users", headers={"host": "other.invalid"})).status_code == 403
    assert (await client.get("Users", headers={"accept": "image/png"})).status_code == 406
    assert (await client.post("Users", content="{}")).status_code == 415


async def test_person_versions_and_terminal_history(directory, db_session):
    client, source, _ = directory
    identifier = await create_user(client, externalId="opaque")
    path = "Users/" + identifier
    first = await client.get(path)
    assert first.status_code == 200
    assert (await client.post("Users", json=user("STAFF"))).status_code == 409
    assert (
        await client.patch(path, json=patch("active", False), headers={"If-Match": '"old"'})
    ).status_code == 412
    response = await client.patch(
        path, json=patch("active", False), headers={"If-Match": first.headers["etag"]}
    )
    assert response.status_code == 200 and response.json()["active"] is False
    assert (await client.patch(path, json=patch("active", True))).status_code == 200
    period = await db_session.scalar(select(Period).where(Period.person_id == UUID(identifier)))
    assert period.state == "return_pending"
    assert (await client.delete(path)).status_code == 204
    assert (await client.get(path)).status_code == 404
    assert (await client.delete(path)).status_code == 404
    await db_session.refresh(period)
    assert period.state == "ended"
    assert (await db_session.scalar(select(Binding))).admission == "ended"


async def test_group_delivery_and_membership_barrier(directory, db_session):
    from app.models.scim import Member

    client, _, _ = directory
    who = await create_user(client)
    data = {"schemas": [GROUP], "displayName": "Engineering", "members": [{"value": who}]}
    reply = await client.post("Groups", json=data, headers={"Idempotency-Key": "op1"})
    assert reply.status_code == 201, reply.text
    assert (await client.post("Groups", json=data, headers={"Idempotency-Key": "op1"})).json() == reply.json()
    assert (
        await client.post("Groups", json={**data, "displayName": "Other"}, headers={"Idempotency-Key": "op1"})
    ).status_code == 409
    path = "Groups/" + reply.json()["id"]
    remove = {
        "schemas": [MSG + "PatchOp"],
        "Operations": [{"op": "remove", "path": f'members[value eq "{who}"]'}],
    }
    assert (await client.patch(path, json=remove)).status_code == 204
    assert (await client.patch(path, json=remove)).json()["scimType"] == "noTarget"
    assert (await client.put(path, json=data)).status_code == 200
    assert (await db_session.scalar(select(Member))).state == "requested"
    assert "members" not in (await client.get(path, params={"excludedAttributes": "members"})).json()
    assert (await client.get("Users/" + who, params={"attributes": "groups"})).json()["groups"][0][
        "value"
    ] == reply.json()["id"]
    assert (await client.delete(path)).status_code == 204
    assert (await db_session.scalar(select(Group))).deleted_at


async def test_filter_paging_and_projection(directory):
    client, _, _ = directory
    identifier = await create_user(client, emails=[{"value": "work@example.invalid"}])
    await create_user(client, "another")
    result = await client.get(
        "users",
        params={"filter": 'emails[type eq "work"].value eq "WORK@example.invalid"', "attributes": "userName"},
    )
    assert result.json()["Resources"] == [{"schemas": [USER], "id": identifier, "userName": "staff"}]
    data = {"schemas": [MSG + "SearchRequest"], "startIndex": 0, "count": 0}
    assert (await client.post(".search", json=data)).json()["totalResults"] == 2
    assert (
        await client.get("Users", params={"filter": "active eq true or active eq false"})
    ).status_code == 400
    assert (await client.get("Users?count=1&COUNT=2")).status_code == 400
    assert (await client.get("Users?count=101")).status_code == 400
    assert (await client.get("Users?attributes=roles")).status_code == 400


async def test_reduction_only_and_revoke(directory, harness):
    client, _, cred = directory
    path = "Users/" + await create_user(client)
    harness.now += timedelta(days=200)
    assert (await client.get(path)).status_code == 403
    assert (await client.patch(path, json=patch("active", True))).status_code == 403
    assert (await client.patch(path, json=patch("active", False))).status_code == 204
    assert not (await harness.db.scalar(select(Person))).active
    cred.revoked_at = now()
    await harness.db.commit()
    assert (await client.delete(path)).status_code == 401


@pytest.mark.parametrize("raw", [b'{"a":1,"A":2}', b'{"x":NaN}', b'["bad"]', b'{"broken"', b"\xff"])
def test_bad_document(raw):
    with pytest.raises(Error):
        parse(raw)


@pytest.mark.parametrize(
    "k,v",
    [
        ("active", "false"),
        ("roles", []),
        ("password", "placeholder"),
        ("emails", [{"value": "a"}, {"value": "b"}]),
        ("name", {"unknown": 1}),
    ],
)
def test_invalid_user(k, v):
    with pytest.raises(Error):
        change("Users", "POST", user(**{k: v}), {}, "https://local.invalid")


@pytest.mark.parametrize("n,t", [(0, 2), (1, 2), (10, 2), (11, 3), (49, 10), (90, 10)])
def test_mass_limits(n, t):
    assert threshold(n) == t


def test_default_composition_is_closed():
    from app.main import app

    assert not any("scim" in route for route in app.openapi()["paths"])


async def test_source_key_requires_live_confirmation_and_replay_has_no_secret(directory, harness, test_admin):
    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.core.exceptions import ForbiddenException
    from app.models.access import AccessPolicy
    from app.models.token import RefreshTokenFamily
    from app.models.session_policy import FamilyAssurance
    from app.services.access_sessions import SessionBinding
    from app.services.scim.administration import Administration, Command, Apply
    from app.services.session_receipts import administrative_target, issue_local_receipt

    client, s, original = directory
    db = harness.db
    secret = totp.generate_secret()
    test_admin.totp_enabled_at = now()
    test_admin.totp_secret = encrypt_value(secret)
    family = uuid4()
    policy = await db.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    db.add(RefreshTokenFamily(family_id=family, user_id=test_admin.id))
    await db.flush()
    db.add(
        FamilyAssurance(
            family_id=family,
            installation_id=s.installation_id,
            method="password",
            authenticated_at=now(),
            last_activity=now(),
            access_version=test_admin.access_version,
        )
    )
    await db.commit()
    binding = SessionBinding(
        test_admin.id, family, test_admin.access_version, "password", int(now().timestamp()) + 300
    )
    service = Administration(db, binding)
    cmd = Command(action="rotate", source=s.id, revision=policy.revision, targets=[original.id], scopes="DU")
    impact = await service.preview(cmd)
    body = Apply(
        command=cmd, deadline=impact["deadline"], preview_digest=impact["preview_digest"], request_id=uuid4()
    )
    with pytest.raises(ForbiddenException):
        await service.apply(body, None)
    token, _ = await issue_local_receipt(
        db,
        binding,
        "identity",
        administrative_target("scim", body),
        "TestPass123!",
        totp.code_at(secret, totp.current_step()),
    )
    result = await service.apply(body, token)
    assert result["secret"].startswith("scim.")
    assert "secret" not in await service.apply(body, token)
    headers = {"Authorization": "Bearer " + result["secret"]}
    assert (await client.get("Users", headers=headers)).status_code == 200
    assert (await client.post("Users", headers=headers, json=user())).status_code == 403
    assert (await client.get("Groups", headers=headers)).status_code == 403


async def test_mass_loss_atomicity_and_family_revocation(directory, db_session, test_viewer, test_analyst):
    from app.models.scim import Incident, Impact
    from app.models.token import RefreshTokenFamily

    client, s, _ = directory
    targets = []
    for account in (test_viewer, test_analyst):
        identifier = await create_user(client, name=account.role.value)
        account.access_mode = "managed"
        b = await db_session.scalar(
            select(Binding)
            .join(Period, Period.id == Binding.period_id)
            .where(Period.person_id == UUID(identifier))
        )
        b.user_id, b.mode, b.admission = account.id, "owner", "approved"
        family = RefreshTokenFamily(family_id=uuid4(), user_id=account.id)
        db_session.add(family)
        await db_session.commit()
        targets.append((identifier, account, family))
    for idx, (identifier, account, family) in enumerate(targets):
        reply = await client.patch("Users/" + identifier, json=patch("active", False))
        assert reply.status_code == (200 if idx == 0 else 409), reply.text
        await db_session.refresh(account)
        await db_session.refresh(family)
        assert account.is_active == bool(idx) and family.revoked != bool(idx)
    assert (await db_session.scalar(select(Impact))).target_id == test_viewer.id
    assert (await db_session.scalar(select(Incident))).targets == [str(test_analyst.id)]
    assert (await client.post("Users", json=user("blocked"))).status_code == 409
    from app.services.scim.delivery import drain

    assert await drain(db_session) == 1
    assert await drain(db_session) == 0


async def test_verified_anchor_creates_only_pending_managed_user(directory, client, monkeypatch, db_session):
    from app.models.access import AccessPolicy
    from app.models.identity import IdentityLink
    from app.models.user import User

    scim, s, _ = directory
    s.configuration = {"auto_bind": True, "new_owner": True}
    policy = await db_session.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    await db_session.commit()
    obj = str(uuid4())
    identifier = await create_user(scim, externalId=obj)
    person = test_external_identity.claims("synthetic@example.invalid", "subject", now()) | {
        "oid": obj,
        "tid": s.org,
    }
    bad = await test_external_identity.callback(client, monkeypatch, person | {"oid": str(uuid4())})
    assert bad.status_code == 403
    result = await test_external_identity.callback(client, monkeypatch, person)
    assert result.status_code == 200, result.text[:100]
    b = await db_session.scalar(
        select(Binding)
        .join(Period, Period.id == Binding.period_id)
        .where(Period.person_id == UUID(identifier))
    )
    assert b.mode == "owner" and b.admission == "pending"
    assert (await db_session.get(User, b.user_id)).access_mode == "managed"
    assert (await db_session.get(IdentityLink, b.link_id)).state == "pending"
    assert (await scim.delete("Users/" + identifier)).status_code == 204
    assert (await test_external_identity.callback(client, monkeypatch, person)).status_code in (401, 403)


async def test_audit_failure_leaves_no_resource(directory, db_session, monkeypatch):
    from app.core.audit import AuditLogger, AuditPersistenceError

    async def refused(*args, **kwargs):
        raise AuditPersistenceError("unavailable")

    client, _, _ = directory
    monkeypatch.setattr(AuditLogger, "emit", refused)
    assert (await client.post("Users", json=user())).status_code == 503
    assert await db_session.scalar(select(Person)) is None


async def test_provisioned_group_requires_fresh_separate_evidence(directory, harness, test_viewer):
    from app.models.access import AccessUserGroup
    from app.models.identity import IdentityMapping, IdentityLink
    from app.models.scim import Mapping, Evidence
    from app.services import identity
    from app.services.scim.administration import Administration, Command
    from app.services.access_sessions import SessionBinding
    from app.models.user import User

    client, s, _ = directory
    db = harness.db
    actor = await db.get(User, harness.admin_id)
    account = test_viewer
    account.access_mode = "managed"
    account.must_change_password = False
    target = AccessUserGroup(name="Only", name_key="only")
    link = IdentityLink(
        issuer=s.issuer,
        subject="verified",
        installation_id=s.installation_id,
        provider_key=s.provider_key,
        user_id=account.id,
        state="approved",
        created_at=now(),
    )
    db.add_all([target, link])
    await db.flush()
    mid = uuid4()
    db.add(
        IdentityMapping(
            id=mid,
            installation_id=s.installation_id,
            provider_key=s.provider_key,
            external_group="engineering",
            group_id=target.id,
            created_by=actor.id,
            created_at=now(),
            enabled=True,
        )
    )
    await db.commit()
    identifier = await create_user(client)
    data = {"schemas": [GROUP], "displayName": "Team", "members": [{"value": identifier}]}
    path = "Groups/" + (await client.post("Groups", json=data)).json()["id"]
    service = Administration(
        db, SessionBinding(actor.id, uuid4(), actor.access_version, "password", int(now().timestamp()) + 60)
    )
    await service.execute(
        Command(action="admit", revision=1, targets=[UUID(identifier)], linked=link.id, reference="ref"),
        actor,
        s.installation_id,
        s,
    )
    await service.execute(
        Command(action="map", revision=1, targets=[UUID(path.split("/")[1])], linked=mid),
        actor,
        s.installation_id,
        s,
    )
    await db.commit()
    assert await db.scalar(select(Mapping))
    at = now() + timedelta(seconds=2)

    def proof(start, issued):
        return identity.VerifiedProof(
            link.issuer,
            link.subject,
            s.provider_key,
            issued,
            issued,
            issued + timedelta(minutes=15),
            frozenset(["engineering"]),
            start,
        )

    await identity.sync_memberships(
        db, link, proof(at - timedelta(seconds=10), at), license_service=harness.license
    )
    await db.commit()
    assert not await db.scalar(identity.active_memberships(at, s.installation_id))
    fresh = at + timedelta(seconds=1)
    await identity.sync_memberships(db, link, proof(at, fresh), license_service=harness.license)
    await db.commit()
    assert await db.scalar(select(Evidence))
    assert await db.scalar(identity.active_memberships(fresh, s.installation_id))
    assert not await db.scalar(identity.active_memberships(fresh + timedelta(minutes=15), s.installation_id))
    assert (await client.delete(path)).status_code == 204
    assert not await db.scalar(identity.active_memberships(fresh, s.installation_id))


async def test_early_removal_and_projection_version(directory, db_session):
    from app.models.scim import Member

    c, _, _ = directory
    who = await create_user(c)
    result = await c.post("Groups", json={"schemas": [GROUP], "displayName": "Directory"})
    path = "Groups/" + result.json()["id"]
    partial = await c.get(path + "?excludedAttributes=members")
    assert partial.headers["etag"] != result.headers["etag"]
    op = {
        "schemas": [MSG + "PatchOp"],
        "Operations": [{"op": "remove", "path": f'members[value eq "{who}"]'}],
    }
    assert (await c.patch(path, json=op)).json()["scimType"] == "noTarget"
    assert (await c.patch(path, json=patch("members", [{"value": who}]))).status_code == 204
    assert (await db_session.scalar(select(Member))).state == "requested"
    assert (await c.post("Bulk", json={})).status_code == 501


async def test_directory_restore_invalidates_technical_principal(directory, db_session, test_viewer):
    from app.services.session_recovery import quarantine_restored_session_state
    from app.models.access import AccessPolicy

    c, s, cred = directory
    await create_user(c)
    old = s.generation
    current = await db_session.scalar(select(AccessPolicy.revision))
    await quarantine_restored_session_state(db_session, s.installation_id, current)
    await db_session.commit()
    await db_session.refresh(cred)
    assert s.generation != old and cred.revoked_at and s.state == "quarantined"
    assert (await c.get("Users")).status_code == 401


async def test_verified_inventory_excludes_partial_and_stale_slices(directory, harness):
    from app.core.exceptions import ConflictException
    from app.services.scim.reconciliation import compare, Fragment

    c, s, _ = directory
    pid = await create_user(c)
    await harness.db.refresh(s)
    version = s.sequence
    manifest = Fragment(
        generation=s.generation,
        sequence=version,
        ordinal=0,
        count=1,
        rows=[{"id": pid, "kind": "user", "active": True}],
    )
    expected = common.digest([str(s.id), str(s.generation), version, [["user", pid, True]]])
    for mutation in ({"count": 2}, {"sequence": version + 1}, {"ordinal": 1}, {"rows": []}):
        with pytest.raises(ConflictException):
            await compare(
                harness.db,
                s,
                manifest.model_copy(update=mutation),
                expected,
                "snapshot",
                harness.admin_id,
                now(),
            )
    assert await compare(harness.db, s, manifest, expected, "snapshot", harness.admin_id, now()) == (True, 1)
    await harness.db.commit()
    with pytest.raises(ConflictException):
        await compare(harness.db, s, manifest, expected, "snapshot", harness.admin_id, now())


async def test_okta_placeholder_never_persists(directory, db_session):
    c, s, _ = directory
    marker = secrets.token_hex(20)
    assert (await c.post("Users", json=user(password=marker))).status_code == 400
    s.profile = "okta"
    await db_session.commit()
    pid = await create_user(c, password=marker)
    assert marker not in (await c.get("Users/" + pid)).text
    assert marker not in str((await db_session.scalar(select(Person))).profile)
    assert (await c.put("Users/" + pid, json=user(password=marker))).status_code == 400
    assert (await c.patch("Users/" + pid, json=patch("password", marker))).status_code == 400


async def test_cross_source_guards_and_credential_expiry(directory, db_session):
    client, source, original = directory
    who = await create_user(client)
    other = Source(
        id=uuid4(),
        name="Second",
        state="active",
        installation_id=source.installation_id,
        profile="standard",
        org="independent",
        provider_key=source.provider_key,
        issuer=source.issuer,
        client_id=source.client_id,
        sequence=0,
        baseline=0,
        configuration={},
        generation=uuid4(),
        trust_version=1,
        created_at=now(),
        updated_at=now(),
    )
    db_session.add(other)
    await db_session.flush()
    token = "scim." + uuid4().hex + "." + secrets.token_urlsafe(32)
    second = Credential(
        **fields(other, now()),
        key_id=token.split(".")[1],
        digest=verifier(other, token, 1),
        scopes="DUWGHX",
        epoch=1,
        generation=other.generation,
        trust_version=1,
        starts_at=now() - timedelta(minutes=1),
        ends_at=now() + timedelta(days=1),
    )
    db_session.add(second)
    await db_session.commit()
    headers = {"Authorization": "Bearer " + token}
    assert (await client.get("Users/" + who, headers=headers)).status_code == 404
    assert (await client.post("Users", headers=headers, json=user())).status_code == 201
    assert (
        await client.post(
            "Groups",
            headers=headers,
            json={"schemas": [GROUP], "displayName": "Rejected", "members": [{"value": who}]},
        )
    ).status_code == 400
    second.ends_at = now()
    await db_session.commit()
    assert (await client.get("Users", headers=headers)).status_code == 401
    assert (await client.get("Users/" + who)).status_code == 200


@pytest.mark.parametrize("profile", ["entra", "entra-array"])
async def test_entra_synthetic_profile(directory, db_session, profile):
    client, source, _ = directory
    source.profile = profile
    await db_session.commit()
    assert (await client.get("Users", params={"filter": 'userName eq "random-probe"'})).json()[
        "totalResults"
    ] == 0
    who = await create_user(client, externalId="person-a")
    assert (await client.post("Users", json=user())).status_code == 409
    for predicate in ('userName eq "staff"', 'externalId eq "person-a"'):
        rows = (await client.get("Users", params={"filter": predicate})).json()
        assert [row["id"] for row in rows["Resources"]] == [who]
    member = {"value": who}
    groups = []
    for label in ("North", "South"):
        data = {"schemas": [GROUP], "displayName": label, "members": [member]}
        groups.append("Groups/" + (await client.post("Groups", json=data)).json()["id"])
    old = profile == "entra-array"
    operation = {"path": "members", "value": [member]} if old else {"path": f'members[value eq "{who}"]'}
    operation["op"] = "Remove"
    reply = await client.patch(groups[0], json={"schemas": [MSG + "PatchOp"], "Operations": [operation]})
    assert reply.status_code == 204
    assert not (await client.get(groups[0])).json().get("members")
    assert (await client.get(groups[1])).json()["members"][0]["value"] == who
    path = "Users/" + who
    reply = await client.patch(path, json=patch("active", "False"))
    assert reply.status_code == (200 if old else 400)
    payload = {"schemas": [MSG + "PatchOp"], "Operations": [{"op": "Replace", "value": {"active": False}}]}
    assert (await client.patch(path, json=payload)).json()["active"] is False


@pytest.mark.parametrize("profile", ["AIW", "OIN"])
async def test_okta_synthetic_profile(directory, db_session, profile):
    client, source, _ = directory
    source.profile = "okta"
    at = now()
    db_session.add_all(
        [
            Person(
                **fields(source, at),
                user_name=f"other{i}",
                comparison_key=f"other{i}",
                active=True,
                profile={},
            )
            for i in range(100)
        ]
    )
    await db_session.commit()
    who = await create_user(client, name="personal")
    path = "Users/" + who
    for n in (2, 100):
        reply = await client.get("Users", params={"startIndex": 1, "count": n})
        assert len(reply.json()["Resources"]) == n
    page = (await client.get("Users?count=100&startIndex=101")).json()
    assert page["totalResults"] == 101 and len(page["Resources"]) == 1
    group = {"schemas": [GROUP], "displayName": "Drop", "members": [{"value": who}]}
    target = "Groups/" + (await client.post("Groups", json=group)).json()["id"]
    assert (await client.put(target, json={**group, "members": []})).status_code == 200
    current = (await client.get(path)).json()
    if profile == "AIW":
        response = await client.put(path, json={**current, "active": False})
    else:
        response = await client.patch(path, json=patch("active", False))
    assert response.status_code == 200 and response.json()["active"] is False
    assert (await client.get(path)).status_code == 200


async def test_transport_and_precondition_matrix(directory):
    client, _, _ = directory
    path = "Users/" + await create_user(client)
    full = (await client.get(path)).headers["etag"]
    short = (await client.get(path + "?attributes=userName")).headers["etag"]
    assert short != full
    assert (await client.get(path, headers={"If-None-Match": full})).status_code == 304
    for previous in ("W/" + full, short):
        assert (
            await client.patch(path, json=patch("active", False), headers={"If-Match": previous})
        ).status_code == 412
    probes = [
        (client.get("Users?cursor=bad"), 400),
        (client.post("Bulk", json={}), 501),
        (client.post("Users", content=b"{}", headers={"Content-Type": "text/plain"}), 415),
        (client.post("Users", content=b"x" * 65537, headers={"Content-Type": "application/json"}), 413),
        (client.post("Users", json=user("bad", roles=["admin"])), 400),
        (
            client.post(
                "Groups",
                json={"schemas": [GROUP], "displayName": "wrong", "members": [{"value": str(uuid4())}]},
            ),
            400,
        ),
    ]
    for request, expected in probes:
        response = await request
        assert response.status_code == expected and response.json()["status"] == str(expected)
        assert "no-store" in response.headers["cache-control"]
    assert (await client.get(path)).headers["etag"] == full
    assert (
        await client.patch(path, json=patch("active", False), headers={"If-Match": "*"})
    ).status_code == 200


async def test_expired_does_not_replay_a_positive_command(directory, harness):
    client, _, _ = directory
    path = "Users/" + await create_user(client)
    hdr = {"Idempotency-Key": "staff-edit"}
    assert (await client.patch(path, json=patch("title", "operator"), headers=hdr)).status_code == 200
    harness.now += timedelta(days=200)
    assert (await client.patch(path, json=patch("title", "operator"), headers=hdr)).status_code == 403
    assert (await client.put(path, json=user(title="operator", active=False))).status_code == 200
    assert (await client.put(path, json=user(title="changed", active=False))).status_code == 403

async def test_distributed_concurrency_limit_is_shared_across_verbs(directory, live_redis):
    from redis.asyncio import Redis
    from app.api.v1.routers.provisioning import rate

    client, source, _ = directory
    keys = [uuid4().hex for _ in range(4)]
    slots = ""
    try:
        for index, key in enumerate(keys):
            slots = await rate(str(source.id), bool(index % 2), key)
        rejected = await client.post("Users", json=user())
        assert rejected.status_code == 429 and rejected.headers["retry-after"]
    finally:
        async with Redis.from_url(live_redis) as cache:
            await cache.zrem(slots, *keys)
    assert (await client.get("Users")).json()["totalResults"] == 0
    async with Redis.from_url(live_redis) as cache:
        assert not await cache.zcard(slots)

async def test_local_disable_is_not_reassigned_to_the_source(db_session, test_viewer):
    from app.services.scim.lifecycle import disable

    test_viewer.access_mode = "managed"
    test_viewer.is_active = False
    test_viewer.access_version += 1
    await db_session.commit()
    before = test_viewer.access_version
    assert await disable(db_session, {test_viewer.id}, now()) == {}
    await db_session.refresh(test_viewer)
    assert not test_viewer.is_active and test_viewer.access_version == before

async def test_restored_owner_is_bound_to_the_post_restore_epoch(directory, db_session, test_viewer):
    from app.models.access import AccessPolicy
    from app.services.session_recovery import quarantine_restored_session_state

    client, source, _ = directory
    await create_user(client)
    employee = test_viewer
    employee.access_mode = "managed"
    binding = await db_session.scalar(select(Binding))
    binding.mode, binding.user_id, binding.admission = "owner", employee.id, "approved"
    await db_session.commit()
    epoch = employee.access_version
    revision = await db_session.scalar(select(AccessPolicy.revision))
    await quarantine_restored_session_state(db_session, source.installation_id, revision)
    await db_session.commit()
    await db_session.refresh(employee)
    await db_session.refresh(binding)
    assert not employee.is_active and binding.admission == "blocked"
    assert epoch < binding.user_version == employee.access_version
    assert (await client.get("Users")).status_code == 401

async def test_preapproval_waits_for_a_second_fresh_login_with_mfa(
    directory, client, monkeypatch, db_session, test_admin
):
    import asyncio

    from app.core import totp
    from app.core.crypto import encrypt_value
    from app.models.access import AccessPolicy
    from app.models.identity import IdentityLink
    from app.models.user import User
    from app.services.access_sessions import SessionBinding
    from app.services.scim.administration import Administration, Command

    directory_client, s, _ = directory
    s.configuration = {"auto_bind": True, "new_owner": True}
    policy = await db_session.get(AccessPolicy, 1)
    policy.protected_enrollment = True
    test_admin.local_recovery_ready = True
    await db_session.commit()
    external = str(uuid4())
    item = await create_user(directory_client, externalId=external)
    service = Administration(
        db_session, SessionBinding(test_admin.id, uuid4(), test_admin.access_version, "password", int(now().timestamp()) + 60)
    )
    command = Command(
        action="preapprove", revision=policy.revision, targets=[UUID(item)], reference="synthetic-case"
    )
    await service.execute(command, test_admin, s.installation_id, s)
    await db_session.commit()

    def assertion():
        return test_external_identity.claims("candidate@example.invalid", "verified-pair", now()) | {
            "oid": external, "tid": s.org,
        }

    assert (await test_external_identity.callback(client, monkeypatch, assertion())).status_code == 200
    binding = await db_session.scalar(select(Binding))
    employee = await db_session.get(User, binding.user_id)
    link = await db_session.get(IdentityLink, binding.link_id)
    assert binding.admission == link.state == "pending"
    secret = totp.generate_secret()
    employee.totp_secret = encrypt_value(secret)
    employee.totp_enabled_at = now()
    await db_session.commit()
    await asyncio.sleep(1.01)
    bad = await test_external_identity.callback(client, monkeypatch, assertion() | {"tid": str(uuid4())})
    assert bad.status_code == 403
    response = await test_external_identity.callback(client, monkeypatch, assertion())
    assert response.status_code == 401
    result = await client.post("/api/v1/auth/oidc/mfa", json={
        "challenge": response.headers["X-OIDC-Challenge"], "totp_code": totp.code_at(secret, totp.current_step())
    })
    assert result.status_code == 200
    await db_session.refresh(binding)
    await db_session.refresh(link)
    assert binding.admission == link.state == "approved"
    assert link.approved_by == test_admin.id
    assert binding.link_version == link.version
