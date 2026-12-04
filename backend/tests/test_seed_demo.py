"""Unit tests for the opt-in demo environment seeder (`scripts/seed_demo.py`)."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.asset import Asset
from app.models.connector import Connector, ConnectorStatus
from app.models.job import Job
from app.models.source_account import SourceAccount
from app.models.user import User, role_name
from scripts import seed_demo


def test_seed_demo_refuses_when_demo_mode_disabled(monkeypatch, capsys) -> None:
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    rc = seed_demo.main()
    assert rc == 2
    assert "DEMO_MODE is false" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_seed_demo_data_creates_viewer_optional_admin_and_three_assets_idempotently(
    db_session, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "demo@opendrp.dev")

    first = await seed_demo.seed_demo_data(
        db_session,
        admin_email="admin@opendrp.dev",
        admin_password="StrongAdminPassword123!",
        enable_providers=set(),
        trigger_scans=False,
    )
    assert first == {
        "viewer_created": 1,
        "admin_created": 1,
        "assets_created": 3,
        "connectors_enabled": [],
        "scans_queued": [],
        "viewer_email": "demo@opendrp.dev",
    }

    viewer = (
        await db_session.execute(select(User).where(User.email == "demo@opendrp.dev"))
    ).scalar_one()
    admin = (
        await db_session.execute(select(User).where(User.email == "admin@opendrp.dev"))
    ).scalar_one()
    assert role_name(viewer.role) == "viewer"
    assert role_name(admin.role) == "admin"

    assets = list((await db_session.execute(select(Asset))).scalars().all())
    assert {
        (getattr(a.asset_type, "value", a.asset_type), a.asset_value, a.normalized_value)
        for a in assets
    } == {
        ("domain", "hibp-integration-tests.com", "hibp-integration-tests.com"),
        ("keyword_domain", "pwned", "pwned"),
        ("keyword_title", "Have I Been Pwned", "Have I Been Pwned"),
    }

    second = await seed_demo.seed_demo_data(
        db_session,
        admin_email="admin@opendrp.dev",
        admin_password="StrongAdminPassword123!",
        enable_providers=set(),
        trigger_scans=False,
    )
    assert second == {
        "viewer_created": 0,
        "admin_created": 0,
        "assets_created": 0,
        "connectors_enabled": [],
        "scans_queued": [],
        "viewer_email": "demo@opendrp.dev",
    }


@pytest.mark.asyncio
async def test_seed_demo_approves_and_enables_keyed_connectors_when_configured(
    db_session, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "demo@opendrp.dev")

    db_session.add_all(
        [
            Connector(
                name="breaches-hibp",
                connector_type="breaches",
                default_job_type="breaches.hibp",
                provider="hibp",
                status=ConnectorStatus.DISABLED,
            ),
            Connector(
                name="phishing-shodan",
                connector_type="phishing",
                default_job_type="phishing.shodan",
                provider="shodan",
                status=ConnectorStatus.DISABLED,
            ),
        ]
    )
    await db_session.commit()

    first = await seed_demo.seed_demo_data(
        db_session,
        enable_providers={"hibp"},
        trigger_scans=False,
    )
    assert first["connectors_enabled"] == ["breaches-hibp"]

    hibp = (
        await db_session.execute(select(Connector).where(Connector.name == "breaches-hibp"))
    ).scalar_one()
    shodan = (
        await db_session.execute(select(Connector).where(Connector.name == "phishing-shodan"))
    ).scalar_one()
    assert hibp.status == ConnectorStatus.ENABLED
    assert hibp.source_account_id is not None
    assert shodan.status == ConnectorStatus.DISABLED
    assert shodan.source_account_id is None

    hibp_acct = (
        await db_session.execute(
            select(SourceAccount).where(SourceAccount.id == hibp.source_account_id)
        )
    ).scalar_one()
    assert hibp_acct.source_id == "hibp"
    assert hibp_acct.name == "default"
    assert hibp_acct.credential_ref == "HIBP_API_KEY"
    assert hibp_acct.policy["approved"] is True

    second = await seed_demo.seed_demo_data(
        db_session,
        enable_providers={"hibp", "shodan"},
        trigger_scans=False,
    )
    assert second["connectors_enabled"] == ["breaches-hibp", "phishing-shodan"]

    await db_session.refresh(shodan)
    assert shodan.status == ConnectorStatus.ENABLED
    assert shodan.source_account_id is not None

    shodan_acct = (
        await db_session.execute(
            select(SourceAccount).where(SourceAccount.id == shodan.source_account_id)
        )
    ).scalar_one()
    assert shodan_acct.source_id == "shodan"
    assert shodan_acct.credential_ref == "SHODAN_API_KEY"
    assert shodan_acct.policy["approved"] is True


@pytest.mark.asyncio
async def test_seed_demo_enqueues_initial_scans_once_idempotently(
    db_session, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "DEMO_MODE", True)
    monkeypatch.setattr(settings, "DEMO_VIEWER_EMAIL", "demo@opendrp.dev")

    now = datetime.now(timezone.utc)
    db_session.add_all(
        [
            Connector(
                name="breaches-hibp",
                connector_type="breaches",
                default_job_type="breaches.hibp",
                provider="hibp",
                status=ConnectorStatus.DISABLED,
                last_seen_at=now,
                readiness={
                    "credentials_configured": True,
                    "credential_state": "valid",
                    "capabilities": ["domain"],
                },
            ),
            Connector(
                name="dns-rdap",
                connector_type="dns",
                default_job_type="dns.rdap",
                provider=None,
                status=ConnectorStatus.ENABLED,
                last_seen_at=now,
            ),
        ]
    )
    await db_session.commit()

    first = await seed_demo.seed_demo_data(
        db_session,
        enable_providers={"hibp"},
        trigger_scans=True,
    )
    assert set(first["scans_queued"]) == {"breaches-hibp", "dns-rdap"}

    jobs = list((await db_session.execute(select(Job))).scalars().all())
    assert len(jobs) == 2

    second = await seed_demo.seed_demo_data(
        db_session,
        enable_providers={"hibp"},
        trigger_scans=True,
    )
    assert second["scans_queued"] == []
    jobs_after = list((await db_session.execute(select(Job))).scalars().all())
    assert len(jobs_after) == 2
