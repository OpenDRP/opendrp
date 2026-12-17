"""Regression tests for ExecPlan 050 Wave 4 (v0.9.0)."""

from __future__ import annotations

from collections import namedtuple
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import func, select

from app.core.audit import AuditLogger
from app.core.config import settings
from app.models.audit import AuditLog
from app.tasks import scheduler_tasks

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
import setup as setup_wizard  # noqa: E402


@pytest.mark.asyncio
async def test_audit_log_reads_false_skips_routine_reads_but_keeps_mutations(
    db_session, monkeypatch
):
    monkeypatch.setattr(settings, "AUDIT_LOG_READS", False)

    await AuditLogger.emit(
        db_session,
        action="dashboard.view",
        ip_address="127.0.0.1",
        details={"source": "test"},
    )
    await AuditLogger.emit(
        db_session,
        action="asset.list",
        ip_address="127.0.0.1",
        details={"source": "test"},
    )
    await AuditLogger.emit(
        db_session,
        action="asset.create",
        ip_address="127.0.0.1",
        details={"value": "acme.com"},
    )
    await AuditLogger.emit(
        db_session,
        action="auth.login.success",
        ip_address="127.0.0.1",
        details={"email": "admin@acme.com"},
    )

    rows = (await db_session.execute(select(AuditLog.action))).scalars().all()
    assert "dashboard.view" not in rows
    assert "asset.list" not in rows
    assert "asset.create" in rows
    assert "auth.login.success" in rows

    # require_persistence=True always persists even for read actions
    await AuditLogger.emit(
        db_session,
        action="dashboard.view",
        ip_address="127.0.0.1",
        require_persistence=True,
    )
    count = (
        await db_session.execute(
            select(func.count(AuditLog.id)).where(AuditLog.action == "dashboard.view")
        )
    ).scalar_one()
    assert count == 1


def test_platform_health_alerts_detect_low_disk_and_stale_backup(
    tmp_path, monkeypatch
):
    dump = tmp_path / "opendrp-20261201T000000Z.dump"
    dump.write_bytes(b"PGDMP")
    stale_ts = (datetime.now(timezone.utc) - timedelta(hours=30)).timestamp()
    os.utime(dump, (stale_ts, stale_ts))

    monkeypatch.setenv("BACKUP_MONITOR_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "SELF_MONITORING_ALERTS_ENABLED", True)

    DiskUsage = namedtuple("usage", ["total", "used", "free"])
    low_disk = DiskUsage(total=20 * 1024**3, used=19 * 1024**3, free=1 * 1024**3)

    with (
        patch("shutil.disk_usage", return_value=low_disk),
        patch.object(scheduler_tasks, "_acquire_self_monitoring_cooldown", return_value=True),
        patch(
            "app.services.alert_service.AlertService.send_system_notification",
            AsyncMock(return_value={"email": True, "telegram": False, "webhook": False}),
        ),
    ):
        result = scheduler_tasks.check_platform_health_alerts_task.run()

    joined = "\n".join(result["issues"])
    assert "Low free disk space" in joined
    assert "hours old" in joined


def test_local_backup_requires_fresh_complete_manifest(tmp_path):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    old = (now - timedelta(hours=4)).timestamp()
    os.utime(tmp_path, (old, old))
    check = scheduler_tasks.backup_issue
    assert check(tmp_path, now, 3600, True)[0] == "backup_missing"
    stamp = now.strftime("%Y%m%dT%H%M%SZ-v1")
    (tmp_path / "latest.id").write_text(stamp)
    assert check(tmp_path, now, 3600, True)[0] == "backup_incomplete"
    record = "2 " + "a" * 64
    (tmp_path / f"opendrp-{stamp}.manifest").write_text(
        f"id={stamp}\nversion=0.9.1\nrevision=0001_initial_schema\ndatabase={record}\nreports={record}\n"
    )
    (tmp_path / f"opendrp-{stamp}.dump").write_bytes(b"ok")
    (tmp_path / f"reports-{stamp}.tgz").write_bytes(b"ok")
    assert check(tmp_path, now, 3600, True) is None
    assert check(tmp_path, now + timedelta(hours=4), 3600, True)[0] == "backup_stale"


def test_setup_derives_public_domain_and_factors_report_worker_concurrency():
    answers = setup_wizard.Answers(
        public_url="https://drp.acme.example",
        release_version="0.9.0",
    )
    values = setup_wizard.installation_values(answers)
    assert values["PUBLIC_DOMAIN"] == "drp.acme.example"

    steps_text = "\n".join(setup_wizard.next_steps(answers, Path(".env")))
    assert "docker-compose.tls.yml" in steps_text

    # REPORT_WORKER_CONCURRENCY is factored into DB pool budget when present
    findings = [
        f
        for f in setup_wizard.validate_values(
            {
                "APP_ENV": "production",
                "UVICORN_WORKERS": "1",
                "DB_POOL_SIZE": "50",
                "DB_MAX_OVERFLOW": "10",
                "REPORT_WORKER_CONCURRENCY": "8",
            }
        )
        if "connection budget" in str(f)
    ]
    # (1 + 2) * 60 + 8 + 20 = 208 > 200
    assert len(findings) == 1
    assert "208" in str(findings[0])
