"""Regression tests for ExecPlan 049 Stage 2 (v0.8.0 Day-2 reliability & SMB value)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch
import uuid

import pytest

from app.core.config import settings
from app.models.alert_delivery import AlertDelivery, AlertDeliveryStatus
from app.models.connector import Connector, ConnectorStatus
from app.models.dns_observation import DNSObservation
from app.models.job import Job, JobStatus
from app.models.report import Report
from app.models.settings import SystemSettings
from app.models.source_account import SourceAccount
from app.models.source_observation import SourceObservation
from app.services.alert_service import AlertService
from app.tasks import report_tasks, retention_tasks, scheduler_tasks


@pytest.mark.asyncio
async def test_alert_service_send_system_notification_dispatches_enabled_channels(db_session):
    row = SystemSettings(
        email_alerts_enabled=True,
        telegram_alerts_enabled=True,
        telegram_chat_ids=["-1001234567"],
        webhook_alerts_enabled=True,
        webhook_format="slack",
    )
    row.alert_recipient_email_decrypted = "secops@example.com"
    row.telegram_bot_token_decrypted = "123456:ABCDEF_valid_bot_token_value"
    row.webhook_url_decrypted = "https://hooks.slack.com/services/T00/B00/XXX"
    db_session.add(row)
    await db_session.commit()

    svc = AlertService(db_session)
    with (
        patch.object(svc, "send_email", AsyncMock(return_value=True)) as mock_email,
        patch.object(svc, "_send_telegram", AsyncMock(return_value=True)) as mock_tg,
        patch.object(svc, "_send_webhook", AsyncMock(return_value=True)) as mock_wh,
    ):
        res = await svc.send_system_notification(
            subject="[OpenDRP] Test notice",
            body="All good",
            category="platform_health",
        )

    assert res == {"email": True, "telegram": True, "webhook": True}
    mock_email.assert_awaited_once()
    mock_tg.assert_awaited_once()
    assert mock_tg.await_args.kwargs.get("chat_id") == "-1001234567"
    mock_wh.assert_awaited_once()

    # Channel failures are isolated so one broken channel does not block others
    with (
        patch.object(svc, "send_email", AsyncMock(side_effect=RuntimeError("smtp down"))),
        patch.object(svc, "_send_telegram", AsyncMock(side_effect=RuntimeError("tg down"))),
        patch.object(svc, "_send_webhook", AsyncMock(side_effect=RuntimeError("wh down"))),
    ):
        res_err = await svc.send_system_notification(
            subject="[OpenDRP] Failure isolation",
            body="Testing exceptions",
        )
    assert res_err == {"email": False, "telegram": False, "webhook": False}

    with patch.object(svc, "_get_settings", AsyncMock(return_value=None)):
        assert await svc.send_system_notification(subject="s", body="b") == {
            "email": False,
            "telegram": False,
            "webhook": False,
        }


@pytest.mark.asyncio
async def test_weekly_executive_digest_notifies_channels_and_marks_failed_on_error(db_session):
    @asynccontextmanager
    async def fake_session_cm():
        yield db_session

    raw_digest = report_tasks.send_weekly_executive_digest.__wrapped__.__wrapped__
    notify_mock = AsyncMock(return_value={"email": True, "telegram": False, "webhook": False})
    with (
        patch("app.core.database.AsyncSessionLocal", fake_session_cm),
        patch.object(report_tasks, "_acquire_weekly_digest_guard", AsyncMock(return_value=True)),
        patch(
            "app.services.report_service.ReportService.generate_and_save",
            AsyncMock(return_value=("weekly.pdf", {"truncated": False})),
        ),
        patch("app.services.alert_service.AlertService.send_system_notification", notify_mock),
    ):
        out = await raw_digest(force=True)

    assert out["status"] == "completed"
    assert out["notified_channels"]["email"] is True
    notify_mock.assert_awaited_once()

    # On generation failure, report row must be marked 'failed' rather than left in 'generating'
    with (
        patch("app.core.database.AsyncSessionLocal", fake_session_cm),
        patch.object(report_tasks, "_acquire_weekly_digest_guard", AsyncMock(return_value=True)),
        patch(
            "app.services.report_service.ReportService.generate_and_save",
            AsyncMock(side_effect=RuntimeError("render boom")),
        ),
    ):
        fail_out = await raw_digest(force=True)

    assert fail_out["status"] == "failed"
    failed_row = await db_session.get(Report, uuid.UUID(fail_out["report_id"]))
    assert failed_row is not None
    assert failed_row.status == "failed"


@pytest.mark.asyncio
async def test_platform_health_self_monitoring_alerts_and_deduplicates(db_session, monkeypatch):
    now = datetime.now(timezone.utc)
    conn = Connector(
        name="phishing-dnstwist",
        connector_type="phishing",
        default_job_type="phishing.dnstwist",
        status=ConnectorStatus.ENABLED,
        last_seen_at=now - timedelta(minutes=20),
    )
    acc = SourceAccount(
        source_id="shodan",
        name="primary-shodan",
        access_state="invalid_credentials",
    )
    delivery = AlertDelivery(
        id=uuid.uuid4(),
        threat_type="phishing",
        channel="email",
        status=AlertDeliveryStatus.delivering,
        payload={},
        updated_at=now - timedelta(minutes=25),
    )
    db_session.add_all([conn, acc, delivery])
    await db_session.commit()

    @asynccontextmanager
    async def fake_session_cm():
        yield db_session

    seen: set[str] = set()

    def _fake_cooldown(key: str, ttl: int) -> bool:
        if key in seen:
            return False
        seen.add(key)
        return True

    notify_mock = AsyncMock(return_value={"email": True, "telegram": False, "webhook": False})
    monkeypatch.setattr(settings, "SELF_MONITORING_ALERTS_ENABLED", True)
    raw_health_task = scheduler_tasks.check_platform_health_alerts_task.__wrapped__.__wrapped__
    with (
        patch("app.core.database.AsyncSessionLocal", fake_session_cm),
        patch.object(scheduler_tasks, "_reported_issues", return_value=set()),
        patch.object(scheduler_tasks, "_acquire_self_monitoring_cooldown", side_effect=_fake_cooldown),
        patch("app.services.alert_service.AlertService.send_system_notification", notify_mock),
    ):
        first = await raw_health_task(_now=now)
        second = await raw_health_task(_now=now)

    assert len(first["issues"]) == 3
    assert len(first["alerted"]) == 3
    assert notify_mock.await_count == 1
    assert second["alerted"] == []

    monkeypatch.setattr(settings, "SELF_MONITORING_ALERTS_ENABLED", False)
    disabled = await raw_health_task(_now=now)
    assert disabled["status"] == "disabled"


@pytest.mark.asyncio
async def test_retention_prunes_old_terminal_jobs_and_observations(db_session, monkeypatch):
    now = datetime.now(timezone.utc)
    old_ts = now - timedelta(days=200)
    recent_ts = now - timedelta(days=5)

    old_done_job = Job(
        job_type="phishing.dnstwist",
        status=JobStatus.success.value,
        created_at=old_ts,
    )
    old_running_job = Job(
        job_type="phishing.dnstwist",
        status=JobStatus.running.value,
        created_at=old_ts,
    )
    recent_done_job = Job(
        job_type="phishing.dnstwist",
        status=JobStatus.success.value,
        created_at=recent_ts,
    )
    old_dns = DNSObservation(
        observation_key="dns-old-1",
        observation_type="a_record",
        subject="old.example.com",
        source="dns-resolver",
        first_seen_at=old_ts,
        last_seen_at=old_ts,
        created_at=old_ts,
    )
    live_dns = DNSObservation(
        observation_key="dns-live-1",
        observation_type="a_record",
        subject="live.example.com",
        source="dns-resolver",
        first_seen_at=old_ts,
        last_seen_at=recent_ts,
        created_at=old_ts,
    )
    old_src = SourceObservation(
        module="dns",
        source="dns-rdap",
        observation_key="src-old-1",
        subject="old.example.com",
        matched_asset="old.example.com",
        first_seen_at=old_ts,
        last_seen_at=old_ts,
        created_at=old_ts,
    )
    db_session.add_all([old_done_job, old_running_job, recent_done_job, old_dns, live_dns, old_src])
    await db_session.commit()

    monkeypatch.setattr(settings, "JOBS_RETENTION_DAYS", 90)
    monkeypatch.setattr(settings, "OBSERVATIONS_RETENTION_DAYS", 180)
    res = await retention_tasks.purge_operational_history(db_session, now=now)

    assert res["jobs"].deleted_rows == 1
    assert res[DNSObservation.__tablename__].deleted_rows == 1
    assert res[SourceObservation.__tablename__].deleted_rows == 1
    assert await db_session.get(Job, old_running_job.id) is not None
    assert await db_session.get(Job, recent_done_job.id) is not None
    assert await db_session.get(DNSObservation, live_dns.id) is not None


@pytest.mark.asyncio
async def test_alerts_health_includes_webhook_channel(client, db_session, auth_headers_admin):
    row = SystemSettings(webhook_alerts_enabled=True, webhook_format="slack")
    row.webhook_url_decrypted = "https://hooks.slack.com/services/T00/B00/XXX"
    db_session.add(row)
    await db_session.commit()

    resp = await client.get("/api/v1/alerts/health", headers=auth_headers_admin)
    assert resp.status_code == 200
    channels = {item["channel"]: item for item in resp.json()["items"]}
    assert "webhook" in channels
    assert channels["webhook"]["enabled"] is True
    assert channels["webhook"]["configured"] is True
    assert channels["webhook"]["health"] == "healthy"
    assert channels["webhook"]["probe_state"] == "skipped"

    # Dashboard overview must validate the same AlertChannelHealth schema cleanly.
    dash_resp = await client.get("/api/v1/dashboard/overview", headers=auth_headers_admin)
    assert dash_resp.status_code == 200

    # Enabled webhook without URL must emit valid 'not_configured' state.
    row.webhook_url_decrypted = ""
    await db_session.commit()
    resp_unconf = await client.get("/api/v1/alerts/health", headers=auth_headers_admin)
    assert resp_unconf.status_code == 200
    wh_unconf = {item["channel"]: item for item in resp_unconf.json()["items"]}["webhook"]
    assert wh_unconf["health"] == "not_configured"
    dash_unconf = await client.get("/api/v1/dashboard/overview", headers=auth_headers_admin)
    assert dash_unconf.status_code == 200


@pytest.mark.asyncio
async def test_quick_onboard_triggers_initial_scans_when_enabled(client, auth_headers_admin):
    with patch(
        "app.services.connector_service.ConnectorService.enqueue_ready_sources",
        AsyncMock(return_value={"job_ids": ["job-1"], "sources": [{"connector": "phishing-dnstwist", "status": "queued", "job_ids": ["job-1"]}]}),
    ) as enqueue_mock:
        resp = await client.post(
            "/api/v1/assets/quick-onboard",
            json={"primary_domain": "smb-test.example.com", "trigger_initial_scan": True},
            headers=auth_headers_admin,
        )
    assert resp.status_code == 201
    data = resp.json()
    assert len(data["created_assets"]) == 3
    assert len(data["queued_jobs"]) >= 1
    assert enqueue_mock.await_count >= 1


@pytest.mark.asyncio
async def test_onboarding_isolates_failure_and_reports_gaps(client, auth_headers_admin):
    calls = []

    async def enqueue(**kwargs):
        module = kwargs["connector_type"]
        calls.append(module)
        if module == "dns":
            raise RuntimeError("private failure")
        if module == "phishing":
            return {"job_ids": ["accepted"], "sources": [{"connector": "worker", "status": "queued"}]}
        return {"job_ids": [], "sources": []}

    with patch("app.services.connector_service.ConnectorService.enqueue_ready_sources", side_effect=enqueue):
        for active, domain in [(True, "site.example"), (False, "skip.example")]:
            res = await client.post("/api/v1/assets/quick-onboard", headers=auth_headers_admin,
                                    json={"primary_domain": domain, "trigger_initial_scan": active})
            assert res.status_code == 201
            assert "private failure" not in res.text
            result = res.json()
            states = {s["module"]: s["status"] for s in result["scan_results"]}
            if active:
                assert result["queued_jobs"] == ["accepted"]
                assert states["dns"] == "error"
                assert states["brand_abuse"] == "no_source"
                assert states["phishing"] == "queued"
            else:
                assert set(states.values()) == {"skipped"}
    assert len(calls) == 5


@pytest.mark.asyncio
async def test_quick_setup_history_is_private_and_requires_exact_evidence(client, auth_headers_admin, auth_headers_analyst, db_session):
    worker = Connector(name="setup-check", connector_type="dns", default_job_type="dns.setup",
                       status="enabled", last_seen_at=datetime.now(timezone.utc))
    db_session.add(worker)
    await db_session.commit()
    url = "/api/v1/assets/quick-onboard"
    response = await client.post(url, headers=auth_headers_admin, json={"primary_domain": "site.example"})
    assert response.status_code == 201
    setup = response.json()
    job_id = next(s for s in setup["scan_results"] if s["connector"] == worker.name)["job_ids"][0]

    async def reload():
        result = await client.get(url + "/latest", headers=auth_headers_admin)
        assert result.status_code == 200
        history = result.json()
        assert history["setup_id"] == setup["setup_id"]
        return next(s for s in history["scan_results"] if s["connector"] == worker.name)

    assert (await reload())["coverage"] == "unknown"
    assert (await client.get(url + "/latest", headers=auth_headers_analyst)).json()["scan_results"] == []
    retry = "/api/v1/modules/dns/scan?connector=setup-check&setup_id=" + setup["setup_id"]
    assert (await client.post(retry, headers=auth_headers_analyst)).status_code == 404
    job = await db_session.get(Job, uuid.UUID(job_id))
    job.finished_at = datetime.now(timezone.utc)
    for status, checked, proof in [("success", "other.example", "unknown"),
                                   ("partial", "site.example", "unknown"),
                                   ("success", "site.example", "checked")]:
        job.status = status
        job.result_summary = {"checked_domain": checked}
        await db_session.commit()
        row = await reload()
        assert row["coverage"] == proof
        assert row["job_status"] == status
    job.params = {**job.params, "domains": ["other.example"]}
    await db_session.commit()
    assert (await reload())["coverage"] == "unknown"
    result = await client.post(retry, headers=auth_headers_admin)
    assert result.status_code == 202
    row = await reload()
    assert row["job_ids"] == result.json()["job_ids"] and row["coverage"] == "unknown"
