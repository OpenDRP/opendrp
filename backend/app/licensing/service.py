"""Transactional administrative license operations."""

from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from math import ceil
from typing import Any
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.crypto import decrypt_value, encrypt_value
from app.licensing.policy import FEATURES, allows_feature, replacement_allowed, state_at
from app.licensing.verifier import (
    LicenseClaims, LicenseError, LicenseErrorCode, TRUSTED_KEYS, fingerprint, normalize, verify,
)
from app.models.installation_license import InstallationLicense


class LicenseService:
    def __init__(
        self,
        db: AsyncSession,
        keys: Mapping[str, Ed25519PublicKey] = TRUSTED_KEYS,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ):
        self.db = db
        self.keys = keys
        self.clock = clock

    async def row(self, *, lock: bool = False) -> InstallationLicense:
        statement = select(InstallationLicense).where(InstallationLicense.id == 1)
        if lock:
            statement = statement.with_for_update()
        row = (await self.db.execute(statement.execution_options(populate_existing=True))).scalar_one_or_none()
        if row is None:
            raise LicenseError("license_unavailable")
        try:
            deployment = UUID(row.deployment_id)
        except (ValueError, TypeError, AttributeError):
            raise LicenseError("license_unavailable") from None
        if deployment.version != 4 or str(deployment) != row.deployment_id:
            raise LicenseError("license_unavailable")
        return row

    def current(self, row: InstallationLicense) -> LicenseClaims | None:
        if row.document is None:
            if row.fingerprint is not None or row.sequence != 0:
                raise LicenseError("license_unavailable")
            return None
        try:
            document = decrypt_value(row.document)
        except RuntimeError:
            raise LicenseError("license_unavailable") from None
        if not document or not document.isascii() or fingerprint(document) != row.fingerprint:
            raise LicenseError("invalid_stored_license")
        claims = verify(document, row.deployment_id, self.keys)
        if claims.sequence != row.sequence:
            raise LicenseError("invalid_stored_license")
        return claims

    def card(self, row: InstallationLicense, claims: LicenseClaims | None, now: datetime) -> dict[str, Any]:
        state = state_at(claims, now) if claims else "community"
        return {
            "state": state,
            "edition": claims.edition if claims else "community",
            "deployment_id": row.deployment_id,
            "version": row.version,
            "license_id": claims.license_id if claims else None,
            "display_name": claims.display_name if claims else None,
            "expires_at": claims.expires_at if claims else None,
            "grace_end": claims.grace_end if claims else None,
            "days_remaining": max(0, ceil((claims.end - now).total_seconds() / 86400))
            if claims else None,
            "limits": claims.limits if claims else {},
            "features": sorted(name for name in FEATURES if allows_feature(claims, state, name)),
            "activation_available": bool(self.keys),
        }

    async def status(self) -> dict[str, Any]:
        row = await self.row()
        try:
            claims = self.current(row)
        except LicenseError as exc:
            card = self.card(row, None, self.clock())
            card.update(
                state="unavailable" if exc.code == LicenseErrorCode.LICENSE_UNAVAILABLE else "invalid",
                edition=None, activation_available=False,
            )
            return card
        return self.card(row, claims, self.clock())

    def candidate(
        self, row: InstallationLicense, document: str, now: datetime,
    ) -> tuple[str, LicenseClaims]:
        compact = normalize(document)
        new = verify(compact, row.deployment_id, self.keys)
        if state_at(new, now) != "active":
            raise LicenseError("license_not_active")
        old = self.current(row)
        if fingerprint(compact) == row.fingerprint:
            return compact, new
        if new.sequence <= row.sequence:
            raise LicenseError("stale_sequence")
        if old and not replacement_allowed(old, new):
            raise LicenseError("incompatible_replacement")
        return compact, new

    async def preview(self, document: str) -> dict[str, Any]:
        row = await self.row()
        now = self.clock()
        compact, claims = self.candidate(row, document, now)
        return {"license": self.card(row, claims, now), "fingerprint": fingerprint(compact)}

    async def activate(
        self, document: str, expected_version: int, expected_fingerprint: str,
        *, user_id: UUID, ip_address: str,
    ) -> dict[str, Any]:
        compact = normalize(document)
        digest = fingerprint(compact)
        if digest != expected_fingerprint:
            raise LicenseError("preview_mismatch")
        from app.services.admin_invariants import lock_active_admin_set
        from app.services.session_policy_lifecycle import settle_schedules_before_license_replacement

        await lock_active_admin_set(self.db)
        row = await self.row(lock=True)
        now = self.clock()
        if digest == row.fingerprint:
            return self.card(row, self.current(row), now)
        if expected_version != row.version:
            raise LicenseError("license_conflict")
        compact, claims = self.candidate(row, compact, now)
        old = self.current(row)
        await settle_schedules_before_license_replacement(self.db, row, old, now, user_id)
        # The predicate also protects concurrent writes when row locking is not
        # available (SQLite is used by the ordinary test suite).
        result = await self.db.execute(
            update(InstallationLicense)
            .where(InstallationLicense.id == 1, InstallationLicense.version == expected_version)
            .values(document=encrypt_value(compact), fingerprint=digest,
                    sequence=claims.sequence, version=expected_version + 1, updated_at=now)
            .returning(InstallationLicense.id)
        )
        if result.scalar_one_or_none() is None:
            raise LicenseError("license_conflict")
        await AuditLogger.emit(
            self.db, action="license.replaced" if old else "license.activated",
            user_id=user_id, ip_address=ip_address,
            details={"previous_edition": old.edition if old else "community",
                     "edition": claims.edition, "fingerprint_prefix": digest[:12]},
            require_persistence=True, commit=False,
        )
        await self.db.commit()
        return await self.status()
