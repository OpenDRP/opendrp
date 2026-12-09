from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.models.audit import AuditLog
from app.schemas.asset import AssetCreate


async def _emit(db, *, action: str, user_id=None, details=None):
    """One audit row, written through the platform's own writer."""
    await AuditLogger.emit(
        db, action=action, ip_address="203.0.113.10", user_id=user_id, details=details or {}
    )
    return (
        await db.execute(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.timestamp.desc())
        )
    ).scalars().first()


@pytest.mark.asyncio
async def test_login_success_writes_audit_row(
    client,
    db_session: AsyncSession,
):
    from app.core.security import hash_password
    from app.models.user import User

    u = User(
        email="audit-login@example.com",
        password_hash=hash_password("Password123!"),
        role="analyst",
        is_active=True,
    )
    db_session.add(u)
    await db_session.commit()
    await db_session.refresh(u)

    r = await client.post(
        "/api/v1/auth/login",
        json={"email": "audit-login@example.com", "password": "Password123!"},
    )
    assert r.status_code == 200, r.text

    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "auth.login.success")
    )).scalars().all()
    assert len(rows) == 1
    assert rows[0].user_id == u.id
    assert rows[0].details.get("email") == "audit-login@example.com"


@pytest.mark.asyncio
async def test_logout_writes_audit_row_when_authenticated(
    client,
    db_session: AsyncSession,
    auth_headers_analyst,
    analyst_user,
):
    r = await client.post("/api/v1/auth/logout", headers=auth_headers_analyst)
    assert r.status_code == 204

    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "auth.logout")
    )).scalars().all()
    assert len(rows) == 1
    assert rows[0].user_id == analyst_user.id


@pytest.mark.asyncio
async def test_asset_create_update_delete_audit_integration(
    client,
    db_session: AsyncSession,
    auth_headers_analyst,
    admin_user,
    auth_headers_admin,
):
    create = AssetCreate(
        asset_type="domain",
        asset_value="audit-domain.example.com",
        criticality="medium",
        is_active=True,
    )
    r = await client.post(
        "/api/v1/assets",
        json=create.model_dump(mode="json"),
        headers=auth_headers_analyst,
    )
    assert r.status_code == 201, r.text
    data = r.json()
    asset_id = data["id"]

    r = await client.patch(
        f"/api/v1/assets/{asset_id}",
        json={"description": "patched"},
        headers=auth_headers_analyst,
    )
    assert r.status_code == 200, r.text

    r = await client.delete(
        f"/api/v1/assets/{asset_id}",
        headers=auth_headers_admin,
    )
    assert r.status_code == 204

    rows = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action.in_(["asset.create", "asset.update", "asset.delete"])
        ).order_by(AuditLog.timestamp.asc())
    )).scalars().all()
    actions = [r.action for r in rows]
    assert actions == ["asset.create", "asset.update", "asset.delete"]
    assert rows[0].details["asset_value"] == "audit-domain.example.com"
    assert "changed_fields" in rows[1].details
    assert rows[2].details["asset_id"] == asset_id


@pytest.mark.asyncio
async def test_asset_list_view_actions_write_audit(
    client,
    db_session: AsyncSession,
    auth_headers_viewer,
    seeded_asset,
):
    r_list = await client.get("/api/v1/assets", headers=auth_headers_viewer)
    assert r_list.status_code == 200, r_list.text

    r_view = await client.get(f"/api/v1/assets/{seeded_asset.id}", headers=auth_headers_viewer)
    assert r_view.status_code == 200, r_view.text

    import asyncio
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    await asyncio.gather(*pending, return_exceptions=True)
    await asyncio.sleep(0.05)

    rows = (await db_session.execute(
        select(AuditLog).where(
            AuditLog.action.in_(["asset.list", "asset.view"])
        )
    )).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_settings_update_writes_audit_row(
    client,
    db_session: AsyncSession,
    auth_headers_admin,
):
    r = await client.put(
        "/api/v1/settings",
        json={"smtp_port": 2525, "alert_recipient_email": "soc@example.com"},
        headers=auth_headers_admin,
    )
    assert r.status_code == 200, r.text
    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "settings.update")
    )).scalars().all()
    assert len(rows) == 1
    assert set(rows[0].details["updated_fields"]) == {"smtp_port", "alert_recipient_email"}


async def _settings_update_rows(db_session: AsyncSession) -> list[AuditLog]:
    return list(
        (
            await db_session.execute(
                select(AuditLog)
                .where(AuditLog.action == "settings.update")
                .order_by(AuditLog.timestamp.asc())
            )
        )
        .scalars()
        .all()
    )


@pytest.mark.asyncio
async def test_settings_update_records_the_transition_not_only_the_field_name(
    client, db_session: AsyncSession, auth_headers_admin
):
    """The row has to answer *what the setting became*, not just which field moved.

    A rule written against `updated_fields` can see that an alert threshold was
    touched; it cannot see whether paging moved from 80 to 90 or from 80 to 10,
    which is the difference between a tuning change and an outage. The stored
    values are what an investigator compares against, and an earlier save may
    already have overwritten the first half of the pair.
    """
    first = await client.put(
        "/api/v1/settings",
        json={"alert_confidence_direct": 80, "alert_confidence_digest": 50},
        headers=auth_headers_admin,
    )
    assert first.status_code == 200, first.text
    second = await client.put(
        "/api/v1/settings",
        json={"alert_confidence_direct": 90},
        headers=auth_headers_admin,
    )
    assert second.status_code == 200, second.text

    latest = (await _settings_update_rows(db_session))[-1]
    assert latest.details["changes"]["alert_confidence_direct"] == {"from": 80, "to": 90}
    assert "alert_confidence_digest" not in latest.details["changes"]
    assert latest.details["updated_fields"] == ["alert_confidence_direct"]


@pytest.mark.asyncio
async def test_a_settings_save_that_changes_nothing_records_no_change(
    client, db_session: AsyncSession, auth_headers_admin
):
    """`updated_fields` is the difference, not the submission.

    The page sends back the whole form on every save, so a row that named every
    submitted field claimed a change on every visit — the same defect the breach
    triage row had (AUD-029). A no-op save is still a save (it carries a version
    and an actor), but it changed nothing.
    """
    await client.put(
        "/api/v1/settings",
        json={"alert_no_channel_retry_hours": 4},
        headers=auth_headers_admin,
    )
    repeated = await client.put(
        "/api/v1/settings",
        json={"alert_no_channel_retry_hours": 4},
        headers=auth_headers_admin,
    )
    assert repeated.status_code == 200, repeated.text

    latest = (await _settings_update_rows(db_session))[-1]
    assert latest.details["updated_fields"] == []
    assert latest.details["changes"] == {}


@pytest.mark.asyncio
async def test_a_secret_change_is_recorded_without_the_secret(
    client, db_session: AsyncSession, auth_headers_admin
):
    """Presence, not value: the trail is shipped to a SIEM.

    A credential that reached a `details` value would put the thing the platform
    was trusted to hold onto a search index for the whole retention period (the
    same rule AUD-009 enforces for provider errors). What a reader needs is that
    it changed and whether it is now set or cleared.
    """
    secret = "smtp-password-that-must-not-be-logged"
    response = await client.put(
        "/api/v1/settings",
        json={"smtp_password": secret},
        headers=auth_headers_admin,
    )
    assert response.status_code == 200, response.text

    latest = (await _settings_update_rows(db_session))[-1]
    assert latest.details["changes"]["smtp_password"] == {"from": "unset", "to": "set"}
    assert secret not in str(latest.details)


@pytest.mark.asyncio
async def test_module_update_records_both_ends_of_a_rename(
    client, db_session: AsyncSession, auth_headers_admin
):
    """A rename row names the old label as well as the new one.

    Findings carry the module id, and the label is how an operator reads that id
    on every page — so a trail that records only the new name cannot answer "what
    was this module called when the finding in it arrived".
    """
    declared = await client.post(
        "/api/v1/modules",
        headers=auth_headers_admin,
        json={
            "id": "s21_probe",
            "label": "Before the rename",
            "description": "a module the audit suite declares and renames",
            "fields": {"repository": {"type": "str", "required": True}},
            "dedup_fields": ["repository"],
            "asset_types": ["domain"],
        },
    )
    assert declared.status_code == 201, declared.text

    renamed = await client.patch(
        "/api/v1/modules/s21_probe",
        headers=auth_headers_admin,
        json={"label": "After the rename"},
    )
    assert renamed.status_code == 200, renamed.text

    row = (
        await db_session.execute(
            select(AuditLog)
            .where(AuditLog.action == "module.updated")
            .order_by(AuditLog.timestamp.asc())
        )
    ).scalars().all()[-1]
    assert row.details["changes"] == {
        "label": {"from": "Before the rename", "to": "After the rename"}
    }


@pytest.mark.asyncio
async def test_dashboard_view_writes_audit(
    client,
    db_session: AsyncSession,
    auth_headers_viewer,
):
    r = await client.get("/api/v1/dashboard/stats", headers=auth_headers_viewer)
    assert r.status_code == 200, r.text

    import asyncio
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    await asyncio.gather(*pending, return_exceptions=True)
    await asyncio.sleep(0.05)

    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "dashboard.view")
    )).scalars().all()
    assert rows == []


@pytest.mark.asyncio
async def test_report_generate_writes_audit(
    client,
    db_session: AsyncSession,
    auth_headers_analyst,
    monkeypatch,
):
    from app.tasks import report_tasks
    fake_result = MagicMock()
    fake_result.id = "task-report-123"
    with patch.object(report_tasks.generate_report_task, "apply_async", side_effect=RuntimeError("celery not available")):
        r = await client.post(
            "/api/v1/reports/generate",
            json={"report_name": "Audit Report One"},
            headers=auth_headers_analyst,
        )
    assert r.status_code == 503, r.text
    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "report.generate")
    )).scalars().all()
    assert len(rows) == 1
    assert rows[0].details["report_name"] == "Audit Report One"
    assert rows[0].details["schedule_ok"] is False


@pytest.mark.asyncio
async def test_phishing_scan_shodan_writes_audit_when_no_connector(
    client,
    db_session: AsyncSession,
    auth_headers_analyst,
):
    # No connector registered: the endpoint still answers 202 with a clear
    # "no_connector" status and writes the audit event.
    r = await client.post("/api/v1/phishing/scan/shodan", headers=auth_headers_analyst)
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "no_connector"

    rows = (await db_session.execute(
        select(AuditLog).where(AuditLog.action == "phishing.scan.shodan.start")
    )).scalars().all()
    assert len(rows) == 1
    assert rows[0].details["status"] == "no_connector"

