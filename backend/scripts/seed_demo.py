"""Idempotent demo-environment seeder (only allowed when ``DEMO_MODE=true``).

Creates:
* the shared read-only demo viewer account (``settings.DEMO_VIEWER_EMAIL``),
* an optional private administrator account (``DEMO_ADMIN_EMAIL`` / ``DEMO_ADMIN_PASSWORD``),
* the starter demo assets for HIBP and Shodan/DNSTwist walkthroughs.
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
from app.models.user import User, UserRole
from app.schemas.asset import validate_and_normalize_asset_value

DEMO_ASSETS: tuple[tuple[str, str, str], ...] = (
    ("domain", "hibp-integration-tests.com", "critical"),
    ("keyword_domain", "pwned", "high"),
    ("keyword_title", "Have I Been Pwned", "high"),
)


async def seed_demo_data(
    db: AsyncSession,
    *,
    admin_email: str | None = None,
    admin_password: str | None = None,
) -> dict[str, Any]:
    """Populate the demo viewer, optional admin, and starter assets idempotently."""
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
    for asset_type, asset_value, criticality in DEMO_ASSETS:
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
    return {
        "viewer_created": viewer_created,
        "admin_created": admin_created,
        "assets_created": assets_created,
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
        f"assets_created={summary['assets_created']}"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
