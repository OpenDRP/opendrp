from pathlib import Path

import pytest
from sqlalchemy import func, select

from app.core.config import settings
from app.models import Asset, Breach, DrpPhishingDomain, User
from app.models.dns_observation import DNSObservation
from app.models.job import Job
from app.models.report import Report
from scripts.seed_showcase import populate


@pytest.mark.asyncio
async def test_showcase_is_explicit_and_fresh_only(db_session, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setenv("DEMO_DATASET", "showcase")
    args = (db_session, "owner@example.org", "TestOnlyDemoPassword42!")
    with pytest.raises(RuntimeError, match="opt-in"):
        await populate(*args)
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.delenv("DEMO_DATASET")
    with pytest.raises(RuntimeError, match="opt-in"):
        await populate(*args)
    monkeypatch.setenv("DEMO_DATASET", "showcase")
    await populate(*args)
    with pytest.raises(RuntimeError, match="fresh"):
        await populate(*args)
    for model, expected in [(User, 2), (Asset, 15), (DrpPhishingDomain, 30), (Breach, 16),
                            (DNSObservation, 4), (Job, 30), (Report, 1)]:
        assert await db_session.scalar(select(func.count(model.id))) == expected
    assert set(await db_session.scalars(select(Job.status))) == {"success"}
    report = (await db_session.scalars(select(Report))).one()
    assert report.status == "completed"
    assert Path(tmp_path, report.file_path).read_bytes().startswith(b"%PDF")
