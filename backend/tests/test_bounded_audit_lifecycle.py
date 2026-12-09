import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app.core.audit import (
    MAX_DETAIL_ITEMS,
    MAX_DETAIL_STRING,
    MAX_DETAILS_JSON,
    AuditLogger,
    _fit_details,
    bound_details,
)
from app.models.audit import AuditLog
from app.models.alert_delivery import AlertDelivery, AlertDeliveryStatus
from app.models.job import ScheduleOccurrence
from app.services.connector_service import ConnectorService
from app.tasks.retention_tasks import purge_terminal_alert_history


def test_a_details_tree_is_bounded_value_by_value():
    """A half-trusted caller cannot choose the size of an immutable audit row."""
    bounded = bound_details(
        {
            "long": "x" * 500,
            "items": list(range(50)),
            "deep": {"a": {"b": {"c": {"d": "x"}}}},
        }
    )
    assert len(bounded["long"]) == MAX_DETAIL_STRING
    assert bounded["items"] == list(range(MAX_DETAIL_ITEMS))
    assert bounded["deep"]["a"]["b"]["c"] == "…"


def test_the_total_details_cap_marks_what_it_dropped():
    bounded, cut = _fit_details({f"key{i}": "x" * 200 for i in range(64)})

    assert cut is True
    assert bounded["details_truncated"] is True
    assert len(json.dumps(bounded)) <= MAX_DETAILS_JSON


@pytest.mark.asyncio
async def test_an_oversized_details_tree_reaches_the_trail_bounded(db_session):
    await AuditLogger.emit(
        db_session,
        action="asset.view",
        ip_address="test",
        details={f"key{i}": "x" * 200 for i in range(64)},
        require_persistence=True,
    )

    row = (
        await db_session.execute(select(AuditLog).order_by(AuditLog.timestamp.desc()))
    ).scalars().first()
    assert row is not None
    assert row.details["details_truncated"] is True
    # The chain fields are added after the cap and are fixed-size, so the stored
    # row exceeds the cap only by their own length.
    assert len(json.dumps(row.details)) < MAX_DETAILS_JSON + 1_000


@pytest.mark.asyncio
async def test_processed_cleanup_never_deletes_pending_or_ambiguous(db_session):
    old = datetime.now(timezone.utc) - timedelta(days=200)
    for status in (AlertDeliveryStatus.pending, AlertDeliveryStatus.delivering, AlertDeliveryStatus.ambiguous, AlertDeliveryStatus.sent, AlertDeliveryStatus.failed):
        db_session.add(AlertDelivery(channel="telegram", target="1234", threat_type="phishing", payload={}, status=status, created_at=old, updated_at=old))
    await db_session.commit()
    result = await purge_terminal_alert_history(db_session, now=datetime.now(timezone.utc))
    assert result["alert_deliveries"].deleted_rows == 2
    remaining = set((await db_session.execute(select(AlertDelivery.status))).scalars())
    assert remaining == {"pending", "delivering", "ambiguous"}


@pytest.mark.asyncio
async def test_schedule_occurrence_survives_job_deletion(db_session):
    service = ConnectorService(db_session)
    connector = await service.register(name="durable-sched", connector_type="phishing", api_version="1", default_job_type="phishing.durable-sched")
    params = {"scheduled_at": "2026-10-12T02:30:00+00:00", "trigger": "scheduled"}
    rows = await service.enqueue_module_scan(connector_type="phishing", connector_name=connector.name, created_by=None, title="Scheduled", params=params)
    job = rows[0]
    # SQLite test connections do not enforce FK actions; simulate SET NULL.
    await db_session.execute(update(ScheduleOccurrence).values(job_id=None))
    await db_session.delete(job)
    await db_session.commit()
    assert await service.enqueue_module_scan(connector_type="phishing", connector_name=connector.name, created_by=None, title="Scheduled", params=params) == []
    assert (await db_session.execute(select(ScheduleOccurrence))).scalar_one()
