"""Regression checks for the report presentation schema, authorization and renderer."""

import asyncio
import re
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.exceptions import ConflictException, ForbiddenException
from app.licensing.service import LicenseService
from app.licensing.verifier import fingerprint
from app.models import AuditLog, Job, Report, ReportBrandingProfile, ReportBrandingVersion, User
from app.schemas.report import ReportCreate
from app.services.report_branding import ReportBrandingService
from app.services.report_submission import create_report_job
from tests.test_licensing import NOW, _claims, _document


@pytest.fixture
async def profile(db_session):
    db_session.add(ReportBrandingVersion(version=1, display_name="OpenDRP", accent_color="#16A34A"))
    await db_session.flush()
    db_session.add(ReportBrandingProfile(id=1, current_version=1))
    await db_session.commit()


async def license_for(db, monkeypatch, edition="enterprise"):
    # Exercise Foundation's actual signature and storage path with ephemeral keys.
    signer = Ed25519PrivateKey.generate()
    keys = {"test-only": signer.public_key()}
    service = LicenseService(db, keys, lambda: NOW)
    status = await service.status()
    doc = _document(signer, _claims(
        status["deployment_id"], edition=edition, limits={"max_tenants": 2} if edition == "mssp" else {},
    ))
    await service.activate(doc, status["version"], fingerprint(doc), user_id=uuid4(), ip_address="127.0.0.1")
    return service, keys


async def edit(service, actor, expected, name="Example Harbor", logo=None):
    return await service.replace(
        actor=actor, expected_version=expected, display_name=name,
        accent_color="#087e83", normalized_logo_png=logo, ip_address="127.0.0.1",
    )


@pytest.mark.parametrize("body, template, sections", [
    ({}, "standard", None),
    ({"report_name": "  Existing   report ", "legacy_extra": 1}, "standard", None),
    ({"template": "standard"}, "standard", None),
    ({"template": "executive_v1"}, "executive_v1", ["assets", "phishing", "breaches", "exposure"]),
    ({"template": "executive_v1", "sections": ["exposure", "assets"]}, "executive_v1", ["assets", "exposure"]),
    ({"template": "executive_v1", "sections": []}, "executive_v1", []),
])
def test_template_contract(body, template, sections):
    data = ReportCreate.model_validate(body)
    assert (data.template, data.sections) == (template, sections)
    if "report_name" in body:
        assert data.report_name == "Existing report"


@pytest.mark.parametrize("body", [
    {"template": None}, {"template": "other"}, {"template": "standard", "sections": []},
    {"template": "executive_v1", "sections": None},
    {"template": "executive_v1", "sections": ["assets", "assets"]},
    {"template": "executive_v1", "sections": ["dns"]},
    {"template": "executive_v1", "sections": "assets"},
    {"template": "executive_v1", "profile_version": 1},
])
def test_invalid_template_options(body):
    with pytest.raises(ValidationError):
        ReportCreate.model_validate(body)


@pytest.mark.asyncio
async def test_profile_and_submission_are_closed_without_entitlement(db_session, profile, test_admin, test_viewer):
    service = ReportBrandingService(db_session)
    assert (await service.current()).version == 1
    with pytest.raises(ForbiddenException):
        await edit(service, test_viewer, 1)
    with pytest.raises(ForbiddenException, match="license_feature_unavailable"):
        await edit(service, test_admin, 1)
    await db_session.refresh(test_viewer)
    with pytest.raises(ForbiddenException, match="license_feature_unavailable"):
        await create_report_job(db_session, ReportCreate(template="executive_v1"), test_viewer)
    await db_session.rollback()
    assert (await service.current()).version == 1
    assert (await db_session.execute(select(func.count()).select_from(Report))).scalar_one() == 0
    assert (await db_session.execute(select(func.count()).select_from(Job))).scalar_one() == 0


@pytest.mark.parametrize("edition", ["enterprise", "mssp"])
@pytest.mark.asyncio
async def test_pinned_version_and_job_are_atomic(db_session, profile, test_admin, test_viewer, monkeypatch, edition):
    license_service, _ = await license_for(db_session, monkeypatch, edition)
    service = ReportBrandingService(db_session, license_service)
    viewer_id = test_viewer.id
    admin_id = test_admin.id
    # The new report and Job share the caller's transaction. A rolled-back
    # submission must not leave either a report or a job.
    data = ReportCreate(template="executive_v1", sections=["exposure", "assets"])
    await create_report_job(db_session, data, test_viewer, license_service=license_service)
    await db_session.rollback()
    assert (await db_session.execute(select(func.count()).select_from(Report))).scalar_one() == 0
    assert (await db_session.execute(select(func.count()).select_from(Job))).scalar_one() == 0
    viewer = await db_session.get(User, viewer_id)
    admin = await db_session.get(User, admin_id)
    report, job = await create_report_job(db_session, data, viewer, license_service=license_service)
    rid, jid = report.id, job.id
    await db_session.commit()
    assert report.branding_version == 1 and report.sections == ["assets", "exposure"]
    assert job.params["report_id"] == str(rid)
    changed = await edit(service, admin, 1, logo=b"already-normalized-fixture")
    assert (changed.version, changed.accent_color) == (2, "#087E83")
    assert (await db_session.get(Report, rid)).branding_version == 1
    assert (await db_session.get(Job, jid)).params["report_id"] == str(rid)
    assert (await db_session.get(ReportBrandingVersion, 1)).display_name == "OpenDRP"
    # A new report pins version 2; an old report still points to version 1.
    second, _ = await create_report_job(db_session, data, viewer, license_service=license_service)
    await db_session.commit()
    assert second.branding_version == 2
    assert (await db_session.get(ReportBrandingVersion, 2)).logo_png == b"already-normalized-fixture"
    third = await edit(service, admin, 2, name="New display")
    assert third.version == 3 and third.logo_png is None
    assert await db_session.get(ReportBrandingVersion, 1) is not None
    assert await db_session.get(ReportBrandingVersion, 2) is not None
    count = (await db_session.execute(select(func.count()).select_from(AuditLog).where(
        AuditLog.action == "report.branding.updated",
    ))).scalar_one()
    assert count == 2


@pytest.mark.asyncio
async def test_conflict_cap_and_audit_failure_preserve_current(db_session, profile, test_admin, monkeypatch):
    license_service, _ = await license_for(db_session, monkeypatch)
    service = ReportBrandingService(db_session, license_service)
    admin_id = test_admin.id
    current, _ = await create_report_job(
        db_session, ReportCreate(template="executive_v1"), test_admin, license_service=license_service,
    )
    first_id = current.id
    await db_session.commit()
    await edit(service, test_admin, 1)
    with pytest.raises(ConflictException, match="branding_version_conflict"):
        await edit(service, test_admin, 1)
    admin = await db_session.get(User, admin_id)
    second, _ = await create_report_job(
        db_session, ReportCreate(template="executive_v1"), admin, license_service=license_service,
    )
    await db_session.commit()
    second_id = second.id
    monkeypatch.setattr("app.services.report_branding.MAX_BRANDING_VERSIONS", 2)
    with pytest.raises(ConflictException, match="branding_history_full"):
        await edit(service, admin, 2)
    assert (await service.current()).version == 2
    assert await db_session.get(ReportBrandingVersion, 3) is None
    await db_session.delete(await db_session.get(Report, first_id))
    await db_session.commit()
    admin = await db_session.get(User, admin_id)
    async def fail(*args, **kwargs):
        raise AuditPersistenceError("synthetic refusal")
    with monkeypatch.context() as patch:
        patch.setattr(AuditLogger, "emit", fail)
        with pytest.raises(AuditPersistenceError):
            await edit(service, admin, 2)
    assert (await service.current()).version == 2
    assert await db_session.get(ReportBrandingVersion, 1) is not None
    admin = await db_session.get(User, admin_id)
    result = await edit(service, admin, 2)
    assert result.version == 3
    assert await db_session.get(ReportBrandingVersion, 1) is None
    assert (await db_session.get(Report, second_id)).branding_version == 2
    await db_session.delete(await db_session.get(ReportBrandingVersion, 2))
    with pytest.raises(IntegrityError):
        await db_session.flush()
    await db_session.rollback()


@pytest.mark.asyncio
async def test_two_editors_same_version(db_session, profile, test_admin, monkeypatch):
    from app.core.database import AsyncSessionLocal
    _, keys = await license_for(db_session, monkeypatch)
    admin_id = test_admin.id
    async def contender(name):
        async with AsyncSessionLocal() as db:
            actor = await db.get(User, admin_id)
            try:
                updated = await edit(ReportBrandingService(db, LicenseService(db, keys, lambda: NOW)), actor, 1, name)
                return updated.version
            except ConflictException:
                return "conflict"
    results = await asyncio.gather(contender("First"), contender("Second"))
    assert sorted(map(str, results)) == ["2", "conflict"]
    await db_session.rollback()
    assert (await ReportBrandingService(db_session).current()).version == 2


@pytest.mark.asyncio
async def test_public_executive_request_is_refused_without_entitlement(client, auth_headers_admin, db_session):
    response = await client.post("/api/v1/reports/generate", json={"template": "executive_v1"}, headers=auth_headers_admin)
    assert response.status_code == 403
    assert (await db_session.execute(select(func.count()).select_from(Report))).scalar_one() == 0
    assert (await db_session.execute(select(func.count()).select_from(Job))).scalar_one() == 0

# Stage 4 exercises the real Foundation verification with process-local keys.
@pytest.fixture
async def signed_reporting(db_session, profile, monkeypatch):
    now = [NOW]
    original = LicenseService.__init__
    signer = Ed25519PrivateKey.generate()
    keys = {"test-only": signer.public_key()}

    def init(self, db, keys=keys, clock=None):
        original(self, db, keys, clock or (lambda: now[0]))

    monkeypatch.setattr(LicenseService, "__init__", init)

    async def activate(edition):
        service = LicenseService(db_session)
        status = await service.status()
        claims = _claims(status["deployment_id"], edition=edition,
                         limits={"max_tenants": 2} if edition == "mssp" else {})
        doc = _document(signer, claims)
        await service.activate(doc, status["version"], fingerprint(doc),
                               user_id=uuid4(), ip_address="127.0.0.1")
        return now

    return activate


def _profile_body(version=1, **fields):
    return {"expected_version": version, "display_name": "Example Harbor",
            "accent_color": "#087e83", **fields}


@pytest.mark.parametrize("edition", ["enterprise", "mssp"])
@pytest.mark.parametrize("state, allowed", [("active", True), ("grace", True), ("expired", False)])
@pytest.mark.asyncio
async def test_reporting_http_entitlement(
    client, db_session, signed_reporting, auth_headers_admin, auth_headers_analyst,
    auth_headers_viewer, edition, state, allowed, monkeypatch,
):
    from datetime import datetime, timezone
    from unittest.mock import MagicMock

    schedule = MagicMock(return_value=MagicMock(id="test-task"))
    monkeypatch.setattr("app.tasks.report_tasks.generate_report_task.apply_async", schedule)
    now = await signed_reporting(edition)
    if state == "grace":
        now[0] = datetime(2027, 2, 2, tzinfo=timezone.utc)
    elif state == "expired":
        now[0] = datetime(2027, 4, 1, tzinfo=timezone.utc)
    base = "/api/v1/reports"
    for headers in (auth_headers_admin, auth_headers_analyst, auth_headers_viewer):
        caps = await client.get(base + "/capabilities", headers=headers)
        assert caps.status_code == 200 and caps.headers["cache-control"] == "no-store"
        assert caps.json() == {
            "can_generate_standard": True, "can_generate_executive": allowed,
            "can_manage_branding": allowed and headers == auth_headers_admin,
            "executive_denial": None if allowed else "license_feature_unavailable",
        }
        response = await client.post(base + "/generate", json={"template": "executive_v1"}, headers=headers)
        assert response.status_code == (202 if allowed else 403)
    for headers in (auth_headers_analyst, auth_headers_viewer):
        assert (await client.get(base + "/branding", headers=headers)).status_code == 403
        assert (await client.put(base + "/branding", json=_profile_body(), headers=headers)).status_code == 403
    edit_response = await client.put(base + "/branding", json=_profile_body(), headers=auth_headers_admin)
    assert edit_response.status_code == (200 if allowed else 403), edit_response.text
    assert (await db_session.execute(select(func.count()).select_from(Report))).scalar_one() == (3 if allowed else 0)
    assert schedule.call_count == (3 if allowed else 0)


@pytest.mark.asyncio
async def test_community_invalid_unavailable_leave_standard_independent(
    client, db_session, auth_headers_admin, monkeypatch,
):
    from unittest.mock import MagicMock
    from app.models import InstallationLicense

    base = "/api/v1/reports"
    for state in ("community", "invalid", "unavailable"):
        if state == "invalid":
            row = await db_session.get(InstallationLicense, 1)
            from app.core.crypto import encrypt_value
            row.document = encrypt_value("synthetic invalid document")
            row.fingerprint = "0" * 64
            row.sequence = 1
            await db_session.commit()
        elif state == "unavailable":
            await db_session.delete(await db_session.get(InstallationLicense, 1))
            await db_session.commit()
        caps = await client.get(base + "/capabilities", headers=auth_headers_admin)
        denial = "license_unavailable" if state == "unavailable" else "license_feature_unavailable"
        assert caps.json() == {"can_generate_standard": True, "can_generate_executive": False,
                               "can_manage_branding": False, "executive_denial": denial}
        response = await client.post(base + "/generate", json={"template": "executive_v1"},
                                     headers=auth_headers_admin)
        assert response.status_code == (503 if state == "unavailable" else 403)
        schedule = MagicMock(return_value=MagicMock(id=str(uuid4())))
        monkeypatch.setattr("app.tasks.report_tasks.generate_report_task.apply_async", schedule)
        standard = await client.post(base + "/generate", json={}, headers=auth_headers_admin)
        assert standard.status_code == 202, standard.text
        schedule.assert_called_once()


def _synthetic_png(mode="RGBA", size=(24, 16), metadata=False):
    import io
    from PIL import Image, PngImagePlugin

    info = PngImagePlugin.PngInfo()
    if metadata:
        info.add_text("Comment", "synthetic metadata")
    with Image.new(mode, size) as image:
        stream = io.BytesIO()
        image.save(stream, format="PNG", pnginfo=info)
    return stream.getvalue()


@pytest.mark.parametrize("mode", ["RGB", "RGBA"])
def test_png_normalizes_pixels_without_metadata(mode):
    import io
    from PIL import Image
    from app.services.report_logo import normalize_logo

    raw = _synthetic_png(mode, metadata=True)
    clean = normalize_logo(raw)
    assert clean != raw and b"synthetic metadata" not in clean
    with Image.open(io.BytesIO(raw)) as before, Image.open(io.BytesIO(clean)) as after:
        assert after.mode == before.mode and after.size == before.size
        assert after.tobytes() == before.tobytes()
        assert not after.info and after.n_frames == 1
    assert normalize_logo(clean) == clean


@pytest.mark.parametrize("raw", [
    b"", b"not an image", b"x" * (512 * 1024 + 1),
    _synthetic_png("L"), _synthetic_png("RGB", (1025, 1)),
    _synthetic_png("RGBA")[:-1], _synthetic_png("RGB") + b"trailing bytes",
])
def test_png_rejects_input_outside_contract(raw):
    from app.services.report_logo import InvalidLogo, normalize_logo

    with pytest.raises(InvalidLogo):
        normalize_logo(raw)


@pytest.mark.asyncio
async def test_branding_api_upload_retention_refusal_and_removal(
    client, db_session, signed_reporting, auth_headers_admin,
):
    import base64
    from app.schemas.report_branding import MAX_BRANDING_BODY
    from app.services.report_logo import normalize_logo

    await signed_reporting("enterprise")
    base = "/api/v1/reports/branding"
    headers = auth_headers_admin
    raw = _synthetic_png(metadata=True)
    encoded = base64.b64encode(raw).decode("ascii")
    initial = await client.get(base, headers=headers)
    assert initial.json()["version"] == 1 and not initial.json()["has_logo"]
    uploaded = await client.put(base, json=_profile_body(logo_png_b64=encoded), headers=headers)
    assert uploaded.status_code == 200, uploaded.text
    assert uploaded.json() == {"version": 2, "display_name": "Example Harbor",
                               "accent_color": "#087E83", "has_logo": True}
    assert uploaded.headers["cache-control"] == "no-store"
    current = await ReportBrandingService(db_session).current()
    assert current.logo_png == normalize_logo(raw)
    for body in (
        _profile_body(2, logo_png_b64="!invalid"),
        _profile_body(2, logo_png_b64=base64.b64encode(b"not PNG").decode("ascii")),
        _profile_body(2, display_name="abc\n"),
        _profile_body(2, display_name="<script>"),
        _profile_body(2, accent_color="red"),
        _profile_body(2, logo_url="https://example.invalid/logo.png"),
    ):
        rejected = await client.put(base, json=body, headers=headers)
        assert rejected.status_code == 400, rejected.text
        assert rejected.headers["cache-control"] == "no-store"
    large = await client.put(base, content=b" " * (MAX_BRANDING_BODY + 1),
                             headers={**headers, "Content-Type": "application/json"})
    assert large.status_code == 413
    duplicate = await client.put(base, content=b'{"expected_version":2,"expected_version":2}',
                                 headers={**headers, "Content-Type": "application/json"})
    assert duplicate.status_code == 400
    conflict = await client.put(base, json=_profile_body(1), headers=headers)
    assert conflict.status_code == 409
    assert (await client.get(base, headers=headers)).json() == uploaded.json()
    kept = await client.put(base, json=_profile_body(2, display_name="New text"), headers=headers)
    assert kept.status_code == 200 and kept.json()["has_logo"]
    removed = await client.put(base, json=_profile_body(3, logo_png_b64=None), headers=headers)
    assert removed.status_code == 200 and not removed.json()["has_logo"]
    events = (await db_session.execute(select(AuditLog).where(AuditLog.action == "report.branding.updated"))).scalars().all()
    assert len(events) == 3
    assert all(set(event.details) <= {"previous_version", "version", "has_logo", "request_id", "actor_email"} for event in events)
    assert all(encoded not in str(event.details) for event in events)


@pytest.mark.asyncio
async def test_reporting_token_demo_and_rate_boundaries(
    client, signed_reporting, auth_headers_admin, auth_headers_viewer, test_viewer, monkeypatch,
):
    from app.core.config import settings
    from app.core.request_rate_limit import RequestRateLimitVerdict

    await signed_reporting("enterprise")
    base = "/api/v1/reports"
    created = await client.post("/api/v1/api-tokens", json={"name": "report-test", "role": "analyst"},
                                headers=auth_headers_admin)
    assert created.status_code == 201
    service_headers = {"X-API-Key": created.json()["token"]}
    for headers in ({}, service_headers):
        response = await client.get(base + "/capabilities", headers=headers)
        if headers:
            assert response.status_code == 200
            assert not response.json()["can_generate_standard"]
            assert not response.json()["can_manage_branding"]
        else:
            assert response.status_code == 401
        assert (await client.put(base + "/branding", json=_profile_body(), headers=headers)).status_code in (401, 403)
    with monkeypatch.context() as patch:
        patch.setattr(settings, "DEMO_MODE", True)
        patch.setattr(settings, "DEMO_VIEWER_EMAIL", test_viewer.email)
        assert not (await client.get(base + "/capabilities", headers=auth_headers_viewer)).json()["can_generate_standard"]
        assert (await client.put(base + "/branding", json=_profile_body(), headers=auth_headers_admin)).status_code == 403

    async def limit(*args, **kwargs):
        if str(args[0]).startswith("report-branding:"):
            return RequestRateLimitVerdict(allowed=False)
        return RequestRateLimitVerdict(allowed=True)

    monkeypatch.setattr("app.core.request_rate_limit.RequestRateLimiter.check", limit)
    assert (await client.put(base + "/branding", json=_profile_body(), headers=auth_headers_admin)).status_code == 429


@pytest.mark.asyncio
async def test_worker_rechecks_persisted_actor_and_license(
    db_session, signed_reporting, test_viewer, test_admin, monkeypatch,
):
    from datetime import datetime, timezone
    from app.services.report_service import ReportService
    from app.tasks.report_tasks import generate_report_task

    now = await signed_reporting("mssp")
    viewer_id = test_viewer.id
    admin_id = test_admin.id
    async def submit():
        actor = await db_session.get(User, viewer_id, populate_existing=True)
        report, job = await create_report_job(db_session, ReportCreate(template="executive_v1"), actor)
        rid, jid = report.id, job.id
        await db_session.commit()
        return rid, jid

    rid, jid = await submit()

    async def unexpected(*args, **kwargs):
        pytest.fail("The standard renderer must never render a paid template")

    monkeypatch.setattr(ReportService, "generate_and_save", unexpected)

    async def run(reason):
        with pytest.raises(ValueError, match=reason):
            await asyncio.to_thread(generate_report_task.run, str(rid), str(admin_id), "synthetic@example.invalid", str(jid))
        await db_session.rollback()
        actual = await db_session.get(Report, rid, populate_existing=True)
        actual_job = await db_session.get(Job, jid, populate_existing=True)
        assert actual.status == "failed" and actual.file_path == ""
        assert actual_job.error_message == reason

    now[0] = datetime(2027, 4, 1, tzinfo=timezone.utc)
    await run("license_feature_unavailable")
    now[0] = NOW
    rid, jid = await submit()
    actor = await db_session.get(User, viewer_id)
    actor.is_active = False
    await db_session.commit()
    await run("report_actor_forbidden")


    # A fresh attempt re-evaluates the license service. Missing installation
    # state stays retryable and the existing retry budget is bounded.
    from celery.exceptions import Retry
    from app.models import InstallationLicense

    actor = await db_session.get(User, viewer_id)
    actor.is_active = True
    await db_session.commit()
    rid, jid = await submit()
    await db_session.delete(await db_session.get(InstallationLicense, 1))
    await db_session.commit()

    def attempt(retries):
        generate_report_task.push_request(id=str(uuid4()), retries=retries, is_eager=True, called_directly=False)
        try:
            return generate_report_task.run(str(rid), str(admin_id), "synthetic@example.invalid", str(jid))
        finally:
            generate_report_task.pop_request()

    with pytest.raises(Retry):
        await asyncio.to_thread(attempt, 0)
    await db_session.rollback()
    actual = await db_session.get(Report, rid, populate_existing=True)
    actual_job = await db_session.get(Job, jid, populate_existing=True)
    assert actual.status == "pending" and actual.file_path == ""
    assert actual_job.status == "pending"
    with pytest.raises(ConnectionError, match="license_unavailable"):
        await asyncio.to_thread(attempt, 1)
    await db_session.rollback()
    actual = await db_session.get(Report, rid, populate_existing=True)
    actual_job = await db_session.get(Job, jid, populate_existing=True)
    assert actual.status == "failed" and actual.file_path == ""
    assert actual_job.error_message == "license_unavailable"


def test_logo_maximum_dimensions():
    import io
    from PIL import Image
    from app.services.report_logo import normalize_logo

    clean = normalize_logo(_synthetic_png("RGBA", (1024, 1024)))
    with Image.open(io.BytesIO(clean)) as image:
        assert image.size == (1024, 1024) and image.mode == "RGBA"



@pytest.mark.parametrize("edition, grace", [("enterprise", False), ("mssp", True)])
@pytest.mark.asyncio
async def test_paid_worker_renders_pinned_profile_and_downloads(
    client, db_session, signed_reporting, auth_headers_admin, auth_headers_viewer,
    test_viewer, test_admin, tmp_path, monkeypatch, edition, grace,
):
    from datetime import date, datetime, timezone
    import base64
    from unittest.mock import MagicMock
    from uuid import UUID
    from app.core.config import settings
    from app.models import Breach
    from app.tasks.report_tasks import generate_report_task

    now = await signed_reporting(edition)
    if grace:
        now[0] = datetime(2027, 2, 2, tzinfo=timezone.utc)
    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    schedule = MagicMock(return_value=MagicMock(id="synthetic-task"))
    monkeypatch.setattr(generate_report_task, "apply_async", schedule)
    db_session.add(Breach(
        source_id="hibp", breach_name="synthetic-incident", title="Synthetic incident",
        domain="example.test", breach_date=date(2026, 10, 1), matched_email="subject@example.test",
        severity="critical", status="active",
    ))
    await db_session.commit()
    logo = base64.b64encode(_synthetic_png("RGBA", (200, 20))).decode("ascii")
    branding = await client.put("/api/v1/reports/branding", headers=auth_headers_admin,
                                json=_profile_body(logo_png_b64=logo))
    assert branding.status_code == 200
    response = await client.post("/api/v1/reports/generate", headers=auth_headers_viewer,
                                 json={"template": "executive_v1", "sections": []})
    assert response.status_code == 202, response.text
    schedule.assert_called_once()
    rid, jid = (UUID(response.json()[key]) for key in ("report_id", "job_id"))
    before = await db_session.get(Report, rid, populate_existing=True)
    assert before.branding_version == 2 and before.sections == []
    after = await client.put("/api/v1/reports/branding", headers=auth_headers_admin,
                             json=_profile_body(2, display_name="Later profile", logo_png_b64=None))
    assert after.status_code == 200 and after.json()["version"] == 3
    await db_session.commit()

    actual = await asyncio.to_thread(
        generate_report_task.run, str(rid), str(test_admin.id), "forged@example.test", str(jid),
    )
    assert actual["status"] == "completed"
    await db_session.rollback()
    report = await db_session.get(Report, rid, populate_existing=True)
    job = await db_session.get(Job, jid, populate_existing=True)
    assert report.status == "completed" and job.status == "success"
    assert report.created_by == test_viewer.id and report.branding_version == 2
    assert report.truncation_metadata["sections"]["breaches"]["total"] == 1
    assert report.truncation_metadata["sections"]["breaches"]["rendered"] == 0
    file = tmp_path / report.file_path
    downloaded = await client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers_viewer)
    assert downloaded.status_code == 200 and downloaded.headers["content-type"] == "application/pdf"
    assert downloaded.content == file.read_bytes()
    # Match a complete URI action emitted by fpdf2, not text elsewhere in the PDF.
    targets = re.findall(rb"/S\s+/URI\s+/URI\s+\(([^()]*)\)", downloaded.content)
    assert any(target == b"https://haveibeenpwned.com/" for target in targets)
    assert b"/Subtype /Image" in downloaded.content


def test_executive_priority_rules_have_fixed_precedence():
    from app.services.report_executive import priority_actions

    summary = {"critical_open_breaches": 4, "open_phishing": 2, "open_breaches": 7}
    result = priority_actions({"executive_summary": summary})
    assert [title for title, _ in result] == [
        "Critical exposure review", "Phishing review", "Other account exposure review",
    ]
    assert [detail.split()[0] for _, detail in result] == ["4", "2", "3"]
    assert priority_actions({"executive_summary": {
        "critical_open_breaches": 0, "open_phishing": 0, "open_breaches": 0,
    }})[0][0] == "Coverage check"


@pytest.mark.asyncio
async def test_executive_aggregates_are_complete_when_detail_is_limited(db_session, monkeypatch):
    from datetime import date, datetime, timezone, timedelta
    from app.core.config import settings
    from app.models import Breach, BreachCatalogue, DrpPhishingDomain
    from app.services.report_service import ReportService
    from app.services.report_executive import priority_actions

    monkeypatch.setattr(settings, "REPORT_MAX_ROWS", 1)
    now = datetime.now(timezone.utc)
    for i in range(3):
        db_session.add(Breach(
            source_id="hibp" if i == 2 else "synthetic", breach_name=f"synthetic-{i}",
            title=f"Synthetic {i}", domain="example.test", breach_date=date(2026, 10, 1),
            matched_email=f"a{i}@example.test", severity="critical",
            status="active", created_at=now - timedelta(days=i),
        ))
        db_session.add(DrpPhishingDomain(
            phishing_domain=f"synthetic-{i}.example.test", matched_asset="example.test",
            detection_source="synthetic", status="active", created_at=now - timedelta(days=i),
        ))
    db_session.add(BreachCatalogue(source="hibp", breach_name="synthetic-old",
                                  title="Synthetic old", added_date=now-timedelta(days=30), last_synced_at=now))
    await db_session.commit()
    data = await ReportService(db_session, snapshot_time=now).gather_report_data(executive=True)
    assert data["kpi"]["total_breaches"] == 3 and len(data["breaches"]) == 1
    assert data["kpi"]["total_phishing"] == 3 and len(data["phishing"]) == 1
    assert data["hibp_findings"] and data["executive_summary"]["hibp_catalogue"]
    assert data["executive_summary"]["critical_open_breaches"] == 3
    assert data["executive_summary"]["open_phishing"] == 3
    assert priority_actions(data)[0][1].startswith("3 critical")
    assert data["truncation"]["truncated"]



@pytest.mark.parametrize("failure, expected", [
    ("corrupt-logo", "invalid_logo"),
    ("output-limit", "report_too_large"),
    ("missing-font", "pdf_unsupported_text"),
])
@pytest.mark.asyncio
async def test_executive_render_refusal_leaves_no_artifact(db_session, tmp_path, monkeypatch, failure, expected):
    from app.core.config import settings
    from app.services.report_executive import ExecutivePresentation
    from app.services.report_service import ReportService

    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    if failure == "output-limit":
        monkeypatch.setattr("app.services.report_service.MAX_REPORT_BYTES", 32)
    elif failure == "missing-font":
        monkeypatch.setattr("app.services.report_executive._find_unicode_pdf_font", lambda: None)
    presentation = ExecutivePresentation(
        sections=(), version=1,
        display_name="Северный берег" if failure == "missing-font" else "Example Harbor",
        accent_color="#087E83",
        logo_png=b"synthetic invalid PNG" if failure == "corrupt-logo" else None,
    )
    with pytest.raises(ValueError, match=expected):
        await ReportService(db_session).generate_and_save(
            report_id=uuid4(), user_email="analyst@example.test", presentation=presentation,
        )
    assert list(tmp_path.iterdir()) == []



@pytest.mark.asyncio
async def test_weekly_report_starts_clean_snapshot_without_paid_license(db_session, tmp_path, monkeypatch):
    from uuid import UUID
    from app.core.config import settings
    from app.tasks.report_tasks import send_weekly_executive_digest

    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    # force=True covers the renderer and PostgreSQL transaction boundary.
    # The real Redis guard is exercised separately in the isolated integration.
    result = await asyncio.to_thread(send_weekly_executive_digest.run, True)
    assert result["status"] == "completed"
    await db_session.rollback()
    report = await db_session.get(Report, UUID(result["report_id"]), populate_existing=True)
    assert report.template == "standard" and report.branding_version is None
    assert (tmp_path / report.file_path).read_bytes().startswith(b"%PDF-")



@pytest.mark.asyncio
async def test_paid_delivery_is_single_owner_and_completed_is_immutable(
    client, db_session, signed_reporting, auth_headers_viewer, test_viewer, tmp_path, monkeypatch,
):
    import hashlib
    import threading
    from datetime import datetime, timezone
    from app.core.config import settings
    from app.services.report_service import ReportService
    from app.tasks.report_tasks import generate_report_task

    now = await signed_reporting("enterprise")
    aid = test_viewer.id
    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    report, job = await create_report_job(db_session, ReportCreate(template="executive_v1"), test_viewer)
    rid, jid = report.id, job.id
    await db_session.commit()
    entered, release = threading.Event(), threading.Event()
    calls = 0
    original = ReportService.generate_and_save

    async def paused(self, **kwargs):
        nonlocal calls
        calls += 1
        entered.set()
        assert await asyncio.to_thread(release.wait, 15)
        return await original(self, **kwargs)

    monkeypatch.setattr(ReportService, "generate_and_save", paused)
    args = (str(rid), str(aid), "viewer@example.test", str(jid))
    running = asyncio.create_task(asyncio.to_thread(generate_report_task.run, *args))
    try:
        assert await asyncio.to_thread(entered.wait, 15)
        duplicate = await asyncio.to_thread(generate_report_task.run, *args)
        assert duplicate["status"] == "already_running"
    finally:
        release.set()
    result = await running
    assert result["status"] == "completed" and calls == 1
    artifact = tmp_path / result["file"]
    original_hash = hashlib.sha256(artifact.read_bytes()).hexdigest()
    now[0] = datetime(2027, 4, 1, tzinfo=timezone.utc)
    repeated = await asyncio.to_thread(generate_report_task.run, *args)
    assert repeated == result and calls == 1
    await db_session.rollback()
    ready = await db_session.get(Report, rid, populate_existing=True)
    actual_job = await db_session.get(Job, jid, populate_existing=True)
    assert ready.status == "completed" and actual_job.status == "success"
    assert actual_job.result_summary["file"] == result["file"]
    response = await client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers_viewer)
    assert response.status_code == 200 and hashlib.sha256(response.content).hexdigest() == original_hash
    denied = await client.post("/api/v1/reports/generate", json={"template":"executive_v1"}, headers=auth_headers_viewer)
    assert denied.status_code == 403
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == original_hash
    events = (await db_session.execute(select(AuditLog).where(AuditLog.action == "report.generate.completed"))).scalars().all()
    assert sum(e.details.get("report_id") == str(rid) for e in events) == 1
    # Simulate loss of the file. A historical redelivery must not regenerate it.
    artifact.unlink()
    missing = await asyncio.to_thread(generate_report_task.run, *args)
    assert missing["error"] == "artifact_unavailable" and calls == 1
    await db_session.rollback()
    assert (await db_session.get(Report, rid, populate_existing=True)).status == "completed"


@pytest.mark.asyncio
async def test_paid_delete_during_render_fences_publication_and_cancels_job(
    client, db_session, signed_reporting, auth_headers_admin, test_viewer, tmp_path, monkeypatch,
):
    import threading
    from app.core.config import settings
    from app.models import AuditLog, ReportArtifactCleanup
    from app.services.report_service import ReportService
    from app.tasks.report_tasks import ReportDeletedDuringGeneration, generate_report_task

    await signed_reporting("enterprise")
    aid = test_viewer.id
    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    report, job = await create_report_job(db_session, ReportCreate(template="executive_v1"), test_viewer)
    rid, jid = report.id, job.id
    await db_session.commit()
    entered, release = threading.Event(), threading.Event()
    original = ReportService.generate_and_save

    async def paused(self, **kwargs):
        entered.set()
        assert await asyncio.to_thread(release.wait, 15)
        return await original(self, **kwargs)

    monkeypatch.setattr(ReportService, "generate_and_save", paused)
    running = asyncio.create_task(asyncio.to_thread(
        generate_report_task.run, str(rid), str(aid), "viewer@example.test", str(jid)
    ))
    try:
        assert await asyncio.to_thread(entered.wait, 15)
        await db_session.rollback()
        response = await client.delete(f"/api/v1/reports/{rid}", headers=auth_headers_admin)
        assert response.status_code == 204
    finally:
        release.set()
    with pytest.raises(ReportDeletedDuringGeneration):
        await running
    await db_session.rollback()
    assert (await db_session.get(Report, rid, populate_existing=True)).status == "deleted"
    assert (await db_session.get(Job, jid, populate_existing=True)).status == "cancelled"
    assert not list(tmp_path.iterdir())
    assert (await db_session.execute(select(ReportArtifactCleanup))).scalars().all() == []
    events = (await db_session.execute(select(AuditLog).where(AuditLog.action == "report.delete"))).scalars().all()
    event = next(event for event in events if event.details.get("report_id") == str(rid))
    assert event.details["artifact_cleanup_pending"] is True


@pytest.mark.asyncio
async def test_paid_job_mismatch_does_not_change_either_job(db_session, signed_reporting, test_viewer):
    from app.tasks.report_tasks import generate_report_task

    await signed_reporting("mssp")
    aid = test_viewer.id
    first, first_job = await create_report_job(db_session, ReportCreate(template="executive_v1"), test_viewer)
    second, second_job = await create_report_job(db_session, ReportCreate(template="executive_v1"), test_viewer)
    rid, jid, other = first.id, first_job.id, second_job.id
    await db_session.commit()
    response = await asyncio.to_thread(generate_report_task.run, str(rid), str(aid), "viewer@example.test", str(other))
    assert response["error"] == "report_job_mismatch"
    await db_session.rollback()
    assert (await db_session.get(Job, jid, populate_existing=True)).status == "pending"
    assert (await db_session.get(Job, other, populate_existing=True)).status == "pending"
    assert (await db_session.get(Report, rid, populate_existing=True)).status == "pending"


@pytest.mark.asyncio
async def test_report_outcome_reenqueued_after_delivery_is_not_duplicated(db_session):
    from app.models import ReportAuditOutbox
    from app.tasks.report_tasks import _enqueue_report_audit, deliver_report_audit_outbox

    rid = uuid4()
    kwargs = {"event_key": f"{rid}:report.generate.retry:1", "action":"report.generate.retry",
              "report_id":rid, "job_id":None, "details":{"report_id":str(rid),"status":"pending"}}
    await _enqueue_report_audit(db_session, **kwargs)
    await db_session.commit()
    assert await deliver_report_audit_outbox(db_session)==1
    await _enqueue_report_audit(db_session, **kwargs)
    await db_session.commit()
    assert await deliver_report_audit_outbox(db_session)==0
    assert not (await db_session.execute(select(ReportAuditOutbox))).scalars().all()
    events = (await db_session.execute(select(AuditLog).where(AuditLog.action == "report.generate.retry"))).scalars().all()
    assert sum(e.details.get("event_key") == kwargs["event_key"] for e in events)==1
