"""Transactional storage for report presentation snapshots.

Only trusted, normalized logo bytes may reach this internal service.
The public API validates uploads before entering the version transaction.
"""

import re
import unicodedata

from fastapi import HTTPException
from sqlalchemy import delete, exists, func, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import BadRequestException, ConflictException, ForbiddenException
from app.core.mfa_policy import mfa_required_by_policy
from app.core.access import decide_legacy, legacy_subject
from app.core.permissions import Capability
from app.licensing.policy import EXECUTIVE_FEATURE, allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.report import Report
from app.models.report_branding import (
    MAX_BRANDING_LOGO_BYTES, MAX_BRANDING_VERSIONS,
    ReportBrandingProfile, ReportBrandingVersion,
)
from app.models.user import User


class ReportBrandingService:
    def __init__(self, db: AsyncSession, license_service: LicenseService | None = None):
        self.db = db
        self.license_service = license_service or LicenseService(db)

    async def require_feature(self, *, lock: bool = False) -> None:
        try:
            row = await self.license_service.row(lock=lock)
            claims = self.license_service.current(row)
        except SQLAlchemyError:
            raise HTTPException(503, "license_unavailable") from None
        except LicenseError as exc:
            if str(exc) == "license_unavailable":
                raise HTTPException(503, "license_unavailable") from None
            raise ForbiddenException("license_feature_unavailable") from None
        if claims is None or not allows_feature(
            claims, state_at(claims, self.license_service.clock()), EXECUTIVE_FEATURE
        ):
            raise ForbiddenException("license_feature_unavailable")

    @staticmethod
    def actor_allowed(actor: User, capability: Capability) -> bool:
        from app.api.v1.routers.auth_common import _is_demo_locked_user

        return bool(
            actor.is_active and decide_legacy(legacy_subject(actor), capability).allowed
            and not getattr(actor, "is_service_token", False)
            and not actor.must_change_password
            and not mfa_required_by_policy(actor.role, actor.totp_enabled_at)
            and not _is_demo_locked_user(actor)
            and not (settings.DEMO_MODE and capability == Capability.ADMINISTER)
        )

    @classmethod
    def require_actor(cls, actor: User, capability: Capability) -> None:
        if not cls.actor_allowed(actor, capability):
            raise ForbiddenException("report_actor_forbidden")

    async def _lock_profile(self) -> int:
        # A no-op write serializes both editors and snapshot pinning in PostgreSQL
        # and SQLite. Hold this lock until the encompassing transaction finishes.
        result = await self.db.execute(
            update(ReportBrandingProfile)
            .where(ReportBrandingProfile.id == 1)
            .values(current_version=ReportBrandingProfile.current_version)
            .returning(ReportBrandingProfile.current_version)
        )
        version = result.scalar_one_or_none()
        if version is None:
            raise HTTPException(503, "branding_unavailable")
        return version

    async def current(self) -> ReportBrandingVersion:
        version = (await self.db.execute(
            select(ReportBrandingVersion)
            .join(ReportBrandingProfile, ReportBrandingProfile.current_version == ReportBrandingVersion.version)
            .where(ReportBrandingProfile.id == 1)
        )).scalar_one_or_none()
        if version is None:
            raise HTTPException(503, "branding_unavailable")
        return version

    async def pin_current(self, actor: User) -> int:
        """Return a version under lock; the caller must insert its report in this transaction."""
        self.require_actor(actor, Capability.VIEW_PLATFORM)
        version = await self._lock_profile()
        await self.require_feature(lock=True)
        return version

    async def replace(
        self, *, actor: User, expected_version: int, display_name: str,
        accent_color: str, normalized_logo_png: bytes | None, ip_address: str | None,
        preserve_logo: bool = False,
    ) -> ReportBrandingVersion:
        self.require_actor(actor, Capability.ADMINISTER)
        if type(expected_version) is not int or expected_version < 1:
            raise BadRequestException("Invalid branding version")
        name = display_name.strip()
        if (
            not 1 <= len(name) <= 120
            or any(unicodedata.category(ch).startswith("C") or ch in "<>" for ch in display_name)
            or "://" in name
        ):
            raise BadRequestException("Invalid branding display name")
        if not re.fullmatch(r"#[0-9A-Fa-f]{6}", accent_color):
            raise BadRequestException("Invalid branding accent color")
        if normalized_logo_png is not None and (
            not isinstance(normalized_logo_png, bytes)
            or not 1 <= len(normalized_logo_png) <= MAX_BRANDING_LOGO_BYTES
        ):
            raise BadRequestException("Invalid normalized logo size")

        try:
            old_version = await self._lock_profile()
            await self.require_feature(lock=True)
            if old_version != expected_version:
                raise ConflictException("branding_version_conflict")
            if preserve_logo:
                normalized_logo_png = (await self.current()).logo_png
            new = ReportBrandingVersion(
                version=old_version + 1, display_name=name,
                accent_color=accent_color.upper(), logo_png=normalized_logo_png,
            )
            self.db.add(new)
            await self.db.flush()
            await self.db.execute(
                update(ReportBrandingProfile).where(ReportBrandingProfile.id == 1)
                .values(current_version=new.version)
            )
            # All versions with report references are immutable; the FK protects
            # them against accidental deletion. Pinning obtains the same lock.
            await self.db.execute(
                delete(ReportBrandingVersion).where(
                    ReportBrandingVersion.version != new.version,
                    ~exists().where(Report.branding_version == ReportBrandingVersion.version),
                )
            )
            count = (await self.db.execute(select(func.count()).select_from(ReportBrandingVersion))).scalar_one()
            if count > MAX_BRANDING_VERSIONS:
                raise ConflictException("branding_history_full")
            await AuditLogger.emit(
                self.db, action="report.branding.updated", user_id=actor.id,
                ip_address=ip_address, details={
                    "previous_version": old_version, "version": new.version,
                    "has_logo": normalized_logo_png is not None,
                }, require_persistence=True, commit=False,
            )
            await self.db.commit()
            return new
        except Exception:
            await self.db.rollback()
            raise
