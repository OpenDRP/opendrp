from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from app.models.job import Job
from app.services.connector_service import ConnectorService
from app.tasks import scheduler_tasks


@pytest.mark.asyncio
async def test_delayed_tick_uses_original_occurrence(monkeypatch):
    monkeypatch.setattr(scheduler_tasks, "_load_schedules", AsyncMock(return_value={"schedule_phishing": {"days": [1], "hour": 2, "minute": 30}}))
    monkeypatch.setattr(scheduler_tasks, "_acquire_with_token", lambda module, now: (True, "owner"))
    enqueue = AsyncMock(return_value={"job_ids": ["job"], "sources": []})
    monkeypatch.setattr(ConnectorService, "enqueue_ready_sources", enqueue)
    from app.core.audit import AuditLogger
    monkeypatch.setattr(AuditLogger, "emit", AsyncMock())
    await __import__("asyncio").to_thread(scheduler_tasks.refresh_scan_schedules_task.run, _now=datetime(2026, 10, 12, 2, 34, tzinfo=timezone.utc))
    assert enqueue.await_count == 1
    assert enqueue.await_args.kwargs["params"]["scheduled_at"] == "2026-10-12T02:30:00+00:00"


@pytest.mark.asyncio
async def test_same_scheduled_occurrence_returns_existing_job(db_session):
    service = ConnectorService(db_session)
    connector = await service.register(name="schedule-test", connector_type="phishing", api_version="1", default_job_type="phishing.schedule-test")
    params = {"trigger": "scheduled", "scheduled_at": "2026-10-12T02:30:00+00:00"}
    first = await service.enqueue_module_scan(connector_type="phishing", connector_name=connector.name, created_by=None, title="Scheduled", params=params)
    second = await service.enqueue_module_scan(connector_type="phishing", connector_name=connector.name, created_by=None, title="Scheduled", params=params)
    assert first[0].id == second[0].id
    assert len(list((await db_session.execute(select(Job).where(Job.schedule_key.is_not(None)))).scalars())) == 1


def test_schedule_age_uses_last_due_minute_after_grace():
    now = datetime(2026, 10, 12, 3, 15, tzinfo=timezone.utc)
    spec = {"days": [1], "hour": 3, "minute": 0}
    assert scheduler_tasks.last_due(spec, now, 15) == now.replace(minute=0)
    assert scheduler_tasks.last_due(spec, now, 16) == now.replace(day=5, minute=0)
    assert scheduler_tasks.last_due({"days": []}, now, 1) is None


def test_unseen_and_missing_collections_are_distinct():
    from types import SimpleNamespace
    from datetime import timedelta

    now = datetime(2026, 10, 12, 3, 15, tzinfo=timezone.utc)
    start = now - timedelta(days=2)
    worker = SimpleNamespace(token_created_at=start, last_seen_at=None, last_success_at=None,
                             connector_type="dns", name="example", created_at=start)
    due = {"dns": now.replace(minute=0)}
    assert scheduler_tasks.collection_issue(worker, now, 120, due)[0] == "first_heartbeat:example"
    worker.last_seen_at = now
    assert scheduler_tasks.collection_issue(worker, now, 120, due)[0] == "collection_overdue:example"
    worker.last_success_at = now
    assert scheduler_tasks.collection_issue(worker, now, 120, due) is None
    worker.last_seen_at = start
    assert scheduler_tasks.collection_issue(worker, now, 120, due)[0] == "connector_offline:example"


def test_maintenance_skips_only_the_requested_utc_interval():
    from app.core.config import maintenance_window
    from app.services.collection_health import in_maintenance

    slot = maintenance_window("2026-10-12T02:30Z/2026-10-12T03:00Z")
    now = datetime(2026, 10, 12, 3, 0, tzinfo=timezone.utc)
    assert in_maintenance(now.replace(hour=2, minute=30), slot)
    assert not in_maintenance(now, slot)
    spec = {"days": [1], "hour": 2, "minute": 30}
    assert scheduler_tasks.last_due(spec, now, 10, slot) == now.replace(day=5, hour=2, minute=30)
    assert scheduler_tasks.last_due(spec, now, 10) == now.replace(hour=2, minute=30)
    for invalid in ("bad", "2026-10-12T03:00Z/2026-10-12T02:00Z", "2026-10-12T02:00/2026-10-12T03:00"):
        with pytest.raises(ValueError):
            maintenance_window(invalid)


@pytest.mark.asyncio
async def test_no_replay_after_window_or_during_maintenance(monkeypatch):
    import inspect
    from app.core.config import settings

    now = datetime(2026, 10, 12, 2, 41, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduler_tasks, "_recover_stale_connector_jobs", AsyncMock())
    monkeypatch.setattr(scheduler_tasks, "_load_schedules", AsyncMock(return_value={
        "schedule_phishing": {"days": [1], "hour": 2, "minute": 30},
    }))
    monkeypatch.setattr(scheduler_tasks, "_acquire_with_token", lambda *_: pytest.fail("unexpected dispatch"))
    refresh = inspect.unwrap(scheduler_tasks.refresh_scan_schedules_task.run)
    assert (await refresh(_now=now))["fired"] == []
    monkeypatch.setattr(settings, "COLLECTION_MAINTENANCE_UTC", "2026-10-12T02:30Z/2026-10-12T02:35Z")
    for minute in (32, 38):
        assert (await refresh(_now=now.replace(minute=minute)))["fired"] == []


@pytest.mark.asyncio
async def test_maintenance_preserves_known_alert_until_worker_really_recovers(db_session, monkeypatch):
    from contextlib import asynccontextmanager
    import inspect
    from unittest.mock import Mock
    from app.core.config import settings
    from app.models import Connector, SourceAccount

    now = datetime(2026, 10, 12, 3, 0, tzinfo=timezone.utc)
    acc = SourceAccount(source_id="hibp", name="off", access_state="invalid_credentials")
    db_session.add(acc)
    await db_session.flush()
    db_session.add(Connector(name="paused", connector_type="breaches", status="disabled",
                             default_job_type="breaches.paused", source_account_id=acc.id))
    worker = Connector(name="live", connector_type="dns", status="enabled", default_job_type="dns.live",
                       token_created_at=now.replace(day=11), last_seen_at=now)
    db_session.add(worker)
    await db_session.commit()

    @asynccontextmanager
    async def session():
        yield db_session

    monkeypatch.setattr("app.core.database.AsyncSessionLocal", session)
    monkeypatch.setattr(settings, "SELF_MONITORING_ALERTS_ENABLED", True)
    monkeypatch.setenv("BACKUP_MONITOR_MODE", "external")
    monkeypatch.setattr(settings, "COLLECTION_GRACE_MINUTES", 10)
    monkeypatch.setattr(settings, "COLLECTION_MAINTENANCE_UTC", "2026-10-12T02:50Z/2026-10-12T03:01Z")
    monkeypatch.setattr(scheduler_tasks, "_load_schedules", AsyncMock(return_value={
        "schedule_dns_security": {"days": [1], "hour": 2, "minute": 30}
    }))
    monkeypatch.setattr(scheduler_tasks, "_acquire_self_monitoring_cooldown", lambda *_: False)
    key = "collection_overdue:live"
    reported = Mock(return_value={key})
    monkeypatch.setattr(scheduler_tasks, "_reported_issues", reported)
    notify = AsyncMock(return_value={"email": True})
    monkeypatch.setattr("app.services.alert_service.AlertService.send_system_notification", notify)
    check = inspect.unwrap(scheduler_tasks.check_platform_health_alerts_task.run)
    result = await check(_now=now)
    assert result["alerted"] == []
    assert not any("hibp" in item for item in result["issues"])
    notify.assert_not_called()
    result = await check(_now=now.replace(minute=1))
    assert any("no successful collection" in item for item in result["issues"])
    assert result["alerted"] == []
    worker.last_success_at = now
    await db_session.commit()
    result = await check(_now=now.replace(minute=1))
    assert result["alerted"] == ["Resolved or disabled: " + key]
    reported.assert_called_with((set(), {key}))
