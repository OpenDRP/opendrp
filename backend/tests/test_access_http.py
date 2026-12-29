"""The closed composition must enforce the same server boundaries on every entry."""
from uuid import uuid4

from celery import Celery
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
import pytest

from app.api.deps import get_db
from app.api.v1.routers.access import attach_access
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.permissions import Capability
from app.main import app
from tests.route_table import operations, route_capabilities, unprotected_operations


PREFIX = "/api/v1/access"
ADMIN = {
    "GET /scim", "POST /scim/preview", "POST /scim/apply",
    "GET /identity", "POST /identity/preview", "POST /identity/apply",
    "GET /reviews", "GET /reviews/options", "POST /reviews/preview", "POST /reviews/apply",
    "GET /delegation/limits", "POST /delegation/limits/preview", "POST /delegation/limits/apply",
    "GET /choices", "POST /enrollment", "GET /actions", "GET /objects/{kind}",
    "GET /effective/{subject}", "POST /preview", "POST /apply", "DELETE /reports/{item}",
    "GET /session-policies", "POST /session-policies/preview", "POST /session-policies/apply",
    "GET /session-policies/provider", "POST /session-policies/provider/preview",
    "POST /session-policies/provider/apply", "POST /reauth/provider-assurance",
    "POST /session-policies/transition/preview", "POST /session-policies/transition/apply", "POST /reauth/policy-transition",
}


def isolated():
    target = FastAPI()
    register_exception_handlers(target)
    attach_access(target, Celery(broker="memory://"))
    return target


def test_only_explicit_isolated_composition(monkeypatch):
    assert not any(PREFIX in p for p in operations(app.routes))
    target = isolated()
    with pytest.raises(RuntimeError):
        attach_access(target, Celery(broker="memory://"))
    monkeypatch.setattr(settings, "APP_ENV", "production")
    with pytest.raises(RuntimeError):
        isolated()
    assert not unprotected_operations(target.routes, {})
    api = target.openapi()["paths"]
    gates = route_capabilities(target)
    assert set(gates) == {f"{method.upper()} {path}" for path, methods in api.items() for method in methods}
    confirmation = f"POST {PREFIX}/reauth/global"
    assert gates[confirmation] == {Capability.SELF_SERVICE}
    assert len(set(gates) - {confirmation}) == 57
    from app.services.session_policy_routes import classified

    assert all(classified(*key.split(" ", 1)) for key in gates)
    assert {f'POST {PREFIX}/reauth/export', f'POST {PREFIX}/reauth/report-download'} <= set(gates)
    assert all(Capability.SELF_SERVICE in values for values in gates.values())
    assert {key.replace(PREFIX, "") for key, values in gates.items() if Capability.ADMINISTER in values} == ADMIN
    for path, method, mime in (("/reports/{item}/pdf", "get", "application/pdf"), ("/export", "post", "text/csv")):
        assert set(api[PREFIX + path][method]["responses"]["200"]["content"]) == {mime}


@pytest.fixture
async def portal(db_session):
    target = isolated()

    async def database():
        yield db_session

    target.dependency_overrides[get_db] = database
    async with AsyncClient(transport=ASGITransport(app=target), base_url="https://testserver") as http:
        yield target, http


async def test_every_operation_requires_a_human_session(portal, auth_headers_admin):
    target, http = portal
    for operation in operations(target.routes):
        method, path = operation.split(" ")
        path = path.format(item=uuid4(), subject=uuid4(), kind="role")
        assert (await http.request(method, path)).status_code in (401, 403)
    assert (await http.get(PREFIX + "/me", headers=auth_headers_admin)).status_code == 403


async def sign_in(client, account):
    response = await client.post("/api/v1/auth/login", json={"email": account.email, "password": "TestPass123!"})
    assert response.status_code == 200
    return {"Authorization": "Bearer " + response.json()["access_token"]}


async def test_global_reader_never_becomes_administrator(portal, client, test_viewer, monkeypatch):
    _, http = portal
    auth = await sign_in(client, test_viewer)
    me = await http.get(PREFIX + "/me", headers=auth)
    assert me.status_code == 200 and "no-store" in me.headers["cache-control"]
    assert not me.json()["administrator"] and not me.json()["actions"]
    for route in ADMIN:
        method, path = route.split(" ")
        url = PREFIX + path.format(item=uuid4(), subject=uuid4(), kind="role")
        assert (await http.request(method, url, headers=auth)).status_code == 403
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    assert (await http.get(PREFIX + "/me", headers=auth)).status_code == 403


async def test_enrollment_rechecks_recovery_subscription_and_gate(portal, client, test_admin, db_session):
    _, http = portal
    test_admin.local_recovery_ready = True
    await db_session.commit()
    auth = await sign_in(client, test_admin)
    choices = (await http.get(PREFIX + "/choices", headers=auth)).json()
    assert not choices["protected"] and choices["may_enroll"]
    url = PREFIX + "/enrollment"
    request = {"revision": choices["revision"]}
    assert (await http.post(url, headers=auth, json=request | {"administrator": True})).status_code == 422
    assert (await http.post(url, headers=auth, json=request)).status_code == 403
    assert (await http.get(PREFIX + "/choices", headers=auth)).json() == choices
    test_admin.must_enrol_mfa = True
    await db_session.commit()
    assert (await http.get(PREFIX + "/choices", headers=auth)).status_code == 403
