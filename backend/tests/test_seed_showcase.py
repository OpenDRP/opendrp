from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import func, select, update

from app.core.config import settings
from app.models import Asset, Breach, DrpPhishingDomain, User
from app.models.dns_observation import DNSObservation
from app.models.finding import Finding
from app.models.job import Job
from app.models.report import Report
from app.models.source_observation import SourceObservation
from scripts.seed_showcase import populate
from scripts.showcase_contract import ASSETS, HISTORY, JOBS, MODULES, check_history


@pytest.mark.asyncio
async def test_showcase_is_explicit_and_fresh_only(client, db_session, monkeypatch, tmp_path):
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
    now = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)
    await populate(*args, now=now)
    with pytest.raises(RuntimeError, match="fresh"):
        await populate(*args)
    counts = {
        User: 2, Asset: ASSETS, DrpPhishingDomain: HISTORY["phishing"][2], Breach: HISTORY["breaches"][2],
        DNSObservation: HISTORY["dns"][2], Job: JOBS, Report: HISTORY["reports"][2], Finding: sum(MODULES.values()),
    }
    for model, expected in counts.items():
        assert await db_session.scalar(select(func.count(model.id))) == expected
    reports = list(await db_session.scalars(select(Report).order_by(Report.created_at)))
    for report in reports:
        assert report.status == "completed"
        pdf = Path(tmp_path, report.file_path).read_bytes()
        assert pdf.startswith(b"%PDF") and pdf.rstrip().endswith(b"%%EOF")
    assert len({r.file_path for r in reports}) == 3
    assert [r.created_at.date() for r in reports] == [(now - timedelta(days=d)).date() for d in (20, 10, 0)]

    for login in (await client.post("/api/v1/auth/demo-login"),
                  await client.post("/api/v1/auth/login", json={"email": args[1], "password": args[2]})):
        assert login.status_code == 200
        session = login.json()
        assert session["user"]["is_showcase"]
        headers = {"Authorization": "Bearer " + session["access_token"]}

        async def get(path, **params):
            response = await client.get("/api/v1/" + path, headers=headers, params={"size": 50, **params})
            assert response.status_code == 200, path
            return response.json()

        report_ids = set()
        for section, (kind, runs, _) in HISTORY.items():
            page = await get("jobs", job_type_in=kind)
            check_history(section, page)
            for job in page["items"]:
                assert datetime.fromisoformat(job["finished_at"]).replace(tzinfo=timezone.utc) <= now
                if section == "reports":
                    report_ids.add(job["result_summary"]["report_id"])
        assert report_ids == {str(r.id) for r in reports}
        for path, key, section in (
            ("dns/observations", "source", "dns"), ("phishing/threats", "detection_source", "phishing"),
            ("exposure/observations", "source", "exposure"),
        ):
            for source, total in (("demo", HISTORY[section][2]), ("missing", 0)):
                page = await get(path, **{key: source})
                if section != "exposure":
                    assert page["has_demo_source"] is True
                assert page["total"] == len(page["items"]) == total
                assert all(row[key] == source for row in page["items"])
        for module, count in MODULES.items():
            page = await get("findings", module=module)
            assert page["total"] == len({row["id"] for row in page["items"]}) == count
            assert all(row["connector_name"] == "demo" and row["matched_asset"] for row in page["items"])
        path = "phishing/threats"
        for order in ("desc", "asc"):
            rows = (await get(path, sort="confidence", order=order))["items"]
            scores = [row["confidence"] for row in rows]
            assert scores == sorted(scores, reverse=order == "desc")
            assert set(scores) == {10, 35, 45, 70, 85}
            assert all(row["confidence"] == sum(row["signals"].values()) and row["sources"] == ["demo"]
                       for row in rows)
        assert (await get(path, min_confidence=85))["total"] == 9
        assert (await get(path, min_confidence=86))["total"] == 0
        assert (await get(path, min_confidence=45, status="investigating"))["total"] == 9
        assert (await get(path, signal="title_match"))["total"] == 36
        assert (await get(path))["total"] == HISTORY["phishing"][2]
        if session["user"]["role"] == "admin":
            for route in ("modules/phishing/scan", "modules/exposure/scan", "breaches/scan", "dns/scan"):
                result = await client.post("/api/v1/" + route, headers=headers)
                assert result.status_code == 403, route
        assert (await get("jobs"))["total"] == JOBS

    # A healthy global count does not catch a missing module.
    await db_session.execute(update(Job).where(Job.job_type == "dns.resolver").values(job_type="demo.snapshot"))
    await db_session.commit()
    assert (await get("jobs"))["total"] == JOBS
    with pytest.raises(RuntimeError, match="Missing dns history"):
        check_history("dns", await get("jobs", job_type_in="dns.resolver"))


@pytest.mark.asyncio
async def test_fixed_showcase_timeline(db_session, monkeypatch, tmp_path):
    """Check a second fresh load against the same fixed schedule, independent of UUIDs."""
    monkeypatch.setattr(settings, "REPORTS_STORE_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setenv("DEMO_DATASET", "showcase")
    now = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)
    await populate(db_session, "owner@example.org", "TestOnlyDemoPassword42!", now=now)
    jobs = list(await db_session.scalars(select(Job).order_by(Job.finished_at)))
    times = [job.finished_at.replace(tzinfo=timezone.utc) for job in jobs]
    assert len(set(times)) == JOBS
    assert now - timedelta(days=30) < times[0] < times[-1] == now
    assert len({at.date() for at in times}) == 30
    ids = {job.id: job.job_type for job in jobs}
    for row in await db_session.scalars(select(SourceObservation)):
        assert ids[row.job_id] == HISTORY[row.module][0]
        assert row.first_seen_at <= row.observed_at <= row.last_seen_at
    for model, column in ((DrpPhishingDomain, DrpPhishingDomain.phishing_domain),
                          (Asset, Asset.asset_value), (Finding, Finding.dedup_key),
                          (DNSObservation, DNSObservation.observation_key)):
        keys = list(await db_session.scalars(select(column)))
        assert len(keys) == len(set(keys))
        latest = await db_session.scalar(select(func.max(model.created_at)))
        assert latest.replace(tzinfo=timezone.utc) <= now
    reports = list(await db_session.scalars(select(Report).order_by(Report.created_at)))
    for index, report in enumerate(reports, start=1):
        metadata = report.truncation_metadata
        assert metadata["snapshot_at"] == (now - timedelta(days=30 - 10 * index)).isoformat()
        assert metadata["sections"]["phishing"]["total"] == index * 15
        assert metadata["sections"]["breaches"]["total"] == index * 8
