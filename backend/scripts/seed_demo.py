"""Idempotent demo-environment seeder (only allowed when ``DEMO_MODE=true``).

Creates:
* the shared read-only demo viewer account (``settings.DEMO_VIEWER_EMAIL``),
* an optional private administrator account (``DEMO_ADMIN_EMAIL`` / ``DEMO_ADMIN_PASSWORD``),
* the starter demo assets for local walkthroughs.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import sys
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.security import hash_password
from app.models.asset import Asset
from app.models.job import Job
from app.models.user import User, UserRole
from app.schemas.asset import validate_and_normalize_asset_value
from app.services.connector_service import ConnectorService

DEMO_ASSETS: tuple[tuple[str, str, str], ...] = (
    ("domain", "hibp-integration-tests.com", "critical"),
    ("keyword_domain", "pwned", "high"),
    ("keyword_title", "Have I Been Pwned", "high"),
)

DEMO_INITIAL_SCAN_TYPES: tuple[str, ...] = ("dns", "phishing")

async def seed_demo_data(
    db: AsyncSession,
    *,
    admin_email: str | None = None,
    admin_password: str | None = None,
    trigger_scans: bool = True,
    starter_assets: bool = True,
) -> dict[str, Any]:
    """Populate the demo viewer, optional admin, starter assets, keyed connectors, and initial scans."""
    viewer_email = settings.DEMO_VIEWER_EMAIL.strip().lower()
    viewer_created = 0
    existing_viewer = (
        await db.execute(select(User).where(func.lower(User.email) == viewer_email))
    ).scalar_one_or_none()
    if existing_viewer is None:
        db.add(
            User(
                email=viewer_email,
                password_hash=hash_password(secrets.token_urlsafe(32)),
                role=UserRole.viewer.value,
                is_active=True,
            )
        )
        viewer_created = 1

    admin_created = 0
    clean_admin_email = (admin_email or "").strip().lower()
    if clean_admin_email and admin_password:
        existing_admin = (
            await db.execute(select(User).where(func.lower(User.email) == clean_admin_email))
        ).scalar_one_or_none()
        if existing_admin is None:
            db.add(
                User(
                    email=clean_admin_email,
                    password_hash=hash_password(admin_password),
                    role=UserRole.admin.value,
                    is_active=True,
                )
            )
            admin_created = 1

    assets_created = 0
    for asset_type, asset_value, criticality in (DEMO_ASSETS if starter_assets else ()):
        normalized = validate_and_normalize_asset_value(asset_type, asset_value)
        existing_asset = (
            await db.execute(
                select(Asset).where(
                    Asset.asset_type == asset_type,
                    Asset.normalized_value == normalized,
                )
            )
        ).scalar_one_or_none()
        if existing_asset is None:
            db.add(
                Asset(
                    asset_type=asset_type,
                    asset_value=asset_value,
                    normalized_value=normalized,
                    criticality=criticality,
                    is_active=True,
                )
            )
            assets_created += 1


    await db.commit()

    scans_queued: list[str] = []
    if trigger_scans:
        existing_jobs = (
            await db.execute(select(func.count(Job.id)))
        ).scalar_one()
        if existing_jobs == 0:
            svc = ConnectorService(db)
            for connector_type in DEMO_INITIAL_SCAN_TYPES:
                result = await svc.enqueue_ready_sources(
                    connector_type=connector_type,
                    created_by=None,
                    title=f"Initial demo {connector_type} scan",
                    params={"trigger": "demo_seed"},
                )
                for src in result.get("sources", []):
                    if src.get("status") == "queued" and src.get("connector"):
                        scans_queued.append(str(src["connector"]))

    return {
        "viewer_created": viewer_created,
        "admin_created": admin_created,
        "assets_created": assets_created,
        "connectors_enabled": [],
        "scans_queued": scans_queued,
        "viewer_email": viewer_email,
    }


async def _run() -> dict[str, Any]:
    async with AsyncSessionLocal() as db:
        return await seed_demo_data(
            db,
            admin_email=os.environ.get("DEMO_ADMIN_EMAIL"),
            admin_password=os.environ.get("DEMO_ADMIN_PASSWORD"),
        )


def main() -> int:
    if not settings.DEMO_MODE:
        print(
            "[ERROR] Refusing to run seed_demo: DEMO_MODE is false.",
            file=sys.stderr,
        )
        return 2

    summary = asyncio.run(_run())
    print(
        "[OK] Demo seeded: "
        f"viewer={summary['viewer_email']} (created={summary['viewer_created']}), "
        f"admin_created={summary['admin_created']}, "
        f"assets_created={summary['assets_created']}, "
        f"connectors_enabled={summary['connectors_enabled']}, "
        f"scans_queued={summary['scans_queued']}"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
