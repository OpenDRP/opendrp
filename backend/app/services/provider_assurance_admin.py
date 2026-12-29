"""Versioned configuration of the one verified IdP in the closed composition."""
from datetime import datetime, timedelta, timezone
import hmac

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException
from app.core.session_policy import Factor, utc
from app.licensing.service import LicenseService
from app.models.access import AccessPolicy
from app.models.session_policy import FamilyAssurance, ProviderAssuranceProfile
from app.models.token import RefreshTokenFamily
from app.schemas.session_policy import ProviderProfileApply, ProviderProfilePreview
from app.services.access_policy import policy_change
from app.services.access_sessions import SessionBinding
from app.services.identity import configured_provider
from app.services.session_policy_drafts import PolicyDrafts, _digest
from app.services.session_receipts import consume_receipt, receipt_still_current, request_digest


def _command(request: ProviderProfilePreview) -> dict:
    command = request.command.model_dump(mode="json")
    command["accepted_acr"] = sorted(command["accepted_acr"])
    command["required_amr"] = sorted(command["required_amr"])
    return command


def confirmation_target(request: ProviderProfilePreview) -> str:
    return request_digest("session-policy.provider", {
        "revision": request.revision, "provider": configured_provider(), "command": _command(request),
    })


class ProviderAssuranceAdmin:
    def __init__(self, db: AsyncSession, binding: SessionBinding, license_service: LicenseService | None = None):
        self.db = db
        self.binding = binding
        self.drafts = PolicyDrafts(db, binding, license_service)

    async def _authority(self, at: datetime, *, expanding: bool):
        actor, assurance, installation, license_version = await self.drafts._authority(
            at, require_entitlement=expanding,
        )
        key = configured_provider()
        if not actor.local_recovery_ready or self.binding.method != "password" or key is None:
            raise ForbiddenException("access_recovery_admin_required")
        return actor, assurance, installation, license_version, key

    async def _plan(self, request: ProviderProfilePreview, at: datetime, expiry: datetime):
        actor, assurance, iid, license_version, key = await self._authority(at, expanding=request.command.enabled)
        current = await self.db.get(ProviderAssuranceProfile, (iid, key), populate_existing=True, with_for_update=True)
        version = current.version if current else 0
        if version != request.command.expected_version:
            raise ConflictException("access_policy_revision_conflict")
        command = _command(request)
        if not request.command.enabled and (
            current is None or set(current.accepted_acr) != request.command.accepted_acr
            or set(current.required_amr) != request.command.required_amr
            or current.max_age_seconds != request.command.max_age_seconds
        ):
            raise ForbiddenException("invalid_assurance_profile_retirement")
        affected = sorted(str(item) for item in await self.db.scalars(
            select(FamilyAssurance.family_id).join(
                RefreshTokenFamily, RefreshTokenFamily.family_id == FamilyAssurance.family_id,
            ).where(FamilyAssurance.installation_id == iid, FamilyAssurance.provider_key == key,
                    FamilyAssurance.factor == Factor.VERIFIED_IDP.value,
                    RefreshTokenFamily.revoked.is_(False)),
        ))
        body = {
            "actor": str(actor.id), "family": str(self.binding.family_id), "assurance": assurance.version,
            "installation": str(iid), "provider": key, "license_version": license_version,
            "revision": request.revision, "command": command, "affected": affected, "expiry": utc(expiry).isoformat(),
        }
        plan = {"digest": _digest(body), "expiry": body["expiry"], "affected_families": len(affected),
                "provider_key": key, "version": version}
        return plan, actor, assurance, iid, key, current

    async def status(self) -> dict:
        _, _, iid, _, key = await self._authority(datetime.now(timezone.utc), expanding=False)
        row = await self.db.get(ProviderAssuranceProfile, (iid, key), populate_existing=True)
        return {
            "provider_key": key, "issuer": (settings.OIDC_ISSUER_URL or "").strip(),
            "client_id": (settings.OIDC_CLIENT_ID or "").strip(),
            "version": row.version if row else 0, "enabled": row.enabled if row else False,
            "accepted_acr": row.accepted_acr if row else [],
            "required_amr": row.required_amr if row else [],
            "max_age_seconds": row.max_age_seconds if row else 300,
        }

    async def preview(self, request: ProviderProfilePreview) -> dict:
        now = datetime.now(timezone.utc)
        try:
            await self._authority(now, expanding=request.command.enabled)
            policy = await self.db.get(AccessPolicy, 1, populate_existing=True)
            if policy is None or policy.revision != request.revision:
                raise ConflictException("access_policy_revision_conflict")
            plan, _, _, _, _, _ = await self._plan(request, now, now + timedelta(minutes=5))
            return plan
        finally:
            await self.db.rollback()

    async def apply(self, request: ProviderProfileApply, receipt_token: str | None) -> dict:
        now = datetime.now(timezone.utc)
        if request.expiry.tzinfo is None or not now < utc(request.expiry) <= now + timedelta(minutes=5):
            raise ConflictException("access_preview_expired")
        details = {"provider": configured_provider(), "enabled": request.command.enabled,
                   "previous_version": request.command.expected_version}
        async with policy_change(
            self.db, expected_revision=request.revision, actor_id=self.binding.user_id,
            operation="provider_assurance_profile", audit_details=details,
        ) as revision:
            now = datetime.now(timezone.utc)
            if now >= utc(request.expiry):
                raise ConflictException("access_preview_expired")
            plan, actor, assurance, iid, key, profile = await self._plan(request, now, request.expiry)
            if not hmac.compare_digest(request.digest, plan["digest"]):
                raise ConflictException("access_preview_mismatch")
            confirmation = await consume_receipt(
                self.db, row=assurance, user_id=actor.id, purpose="identity",
                target_hash=confirmation_target(request), revision=request.revision,
                token=receipt_token, at=now,
            )
            version = request.command.expected_version + 1
            if profile is None:
                profile = ProviderAssuranceProfile(installation_id=iid, provider_key=key,
                    issuer=(settings.OIDC_ISSUER_URL or "").strip(), client_id=(settings.OIDC_CLIENT_ID or "").strip())
                self.db.add(profile)
            profile.version = version
            profile.accepted_acr = sorted(request.command.accepted_acr)
            profile.required_amr = sorted(request.command.required_amr)
            profile.max_age_seconds = request.command.max_age_seconds
            profile.enabled = request.command.enabled
            profile.changed_at = now
            profile.approved_by = actor.id
            affected_ids = select(FamilyAssurance.family_id).where(
                FamilyAssurance.installation_id == iid, FamilyAssurance.provider_key == key,
                FamilyAssurance.factor == Factor.VERIFIED_IDP.value,
            )
            await self.db.execute(update(RefreshTokenFamily).where(
                RefreshTokenFamily.family_id.in_(affected_ids), RefreshTokenFamily.revoked.is_(False),
            ).values(revoked=True, revoked_at=now, revoked_reason="provider_assurance_profile_changed"))
            details.update(version=version, affected_families=plan["affected_families"], digest=plan["digest"])
            if not receipt_still_current(confirmation, assurance, datetime.now(timezone.utc)):
                raise ForbiddenException("reauthentication_required")
        return {"version": version, "revision": revision, "enabled": request.command.enabled}
