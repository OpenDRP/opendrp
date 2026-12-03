"""Unit tests for the opt-in demo environment seeder (`scripts/seed_demo.py`)."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.asset import Asset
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
    )
    assert first == {
        "viewer_created": 1,
        "admin_created": 1,
        "assets_created": 3,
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
    )
    assert second == {
        "viewer_created": 0,
        "admin_created": 0,
        "assets_created": 0,
        "viewer_email": "demo@opendrp.dev",
    }
