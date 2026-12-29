"""Internal, audited drafts for session policies; no enforcement activation.

A draft is durable but has no permission or authentication effect. It remains
unmounted until the complete enforcement and recovery paths are accepted.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import json
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessMode
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException
from app.core.session_policy import Factor, utc
from app.licensing.policy import SESSION_POLICY_FEATURE, allows_feature, state_at
from app.licensing.service import LicenseService
from app.models.access import AccessPolicy, AccessUserGroup, AccessUserGroupMember
from app.models.session_policy import FamilyAssurance, SessionPolicy
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.schemas.session_policy import DraftApply, DraftPreview, PolicyDraft
from app.services.access_policy import policy_change, require_policy_admin
from app.services.access_portal import validate_family
from app.services.access_sessions import SessionBinding
from app.services.admin_invariants import lock_active_admin_set


def _digest(value: dict) -> str:
    body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(settings.JWT_SECRET_KEY.encode(), b"opendrp-session-policy-draft-v1\0" + body, sha256).hexdigest()


class PolicyDrafts:
    def __init__(self, db: AsyncSession, binding: SessionBinding, license_service: LicenseService | None = None):
        self.db = db
        self.binding = binding
        self.license = license_service or LicenseService(db)
        if self.license.db is not db:
            raise ValueError("license and policy must share the transaction")

    async def _authority(self, at: datetime, *, require_entitlement: bool = True) -> tuple[User, FamilyAssurance, UUID, int]:
        await lock_active_admin_set(self.db)
        actor = await require_policy_admin(self.db, self.binding.user_id)
        await validate_family(self.db, actor, self.binding)
        license_row = await self.license.row(lock=True)
        installation = UUID(license_row.deployment_id)
        # The signed Foundation entitlement governs configuration, independently
        # of the authentication restrictions already present.
        if require_entitlement:
            claims = self.license.current(license_row)
            if claims is None or not allows_feature(
                claims, state_at(claims, at), SESSION_POLICY_FEATURE,
            ):
                raise ForbiddenException("access_entitlement_required")
        evidence = await self.db.get(
            FamilyAssurance, self.binding.family_id, with_for_update=True, populate_existing=True,
        )
        if (
            evidence is None or evidence.installation_id != installation
            or evidence.access_version != actor.access_version
            or evidence.factor != Factor.LOCAL_TOTP.value
            or evidence.verified_at is None or actor.totp_enabled_at is None
            or utc(evidence.verified_at) < utc(actor.totp_enabled_at)
            or not utc(evidence.verified_at) <= at < utc(evidence.verified_at) + timedelta(minutes=5)
        ):
            raise ForbiddenException("reauthentication_required")
        return actor, evidence, installation, license_row.version

    async def _selector_query(self, command: PolicyDraft, *, allow_inactive: bool = False):
        query = select(User.id).where(User.is_active.is_(True))
        if command.selector == "managed":
            query = query.where(User.access_mode == AccessMode.MANAGED.value)
        elif command.selector == "legacy_role":
            query = query.where(User.access_mode == AccessMode.LEGACY.value, User.role == command.role)
        elif command.selector == "user":
            query = query.where(User.id == command.selector_id)
        elif command.selector == "manual_group":
            group = await self.db.get(AccessUserGroup, command.selector_id, populate_existing=True)
            if group is None or not group.is_active:
                if not allow_inactive:
                    raise ForbiddenException("invalid_policy_selector")
                query = query.where(User.id.is_(None))
            else:
                query = query.where(User.id.in_(select(AccessUserGroupMember.user_id).where(
                    AccessUserGroupMember.group_id == group.id,
                )))
        return query

    async def _impact(self, command: PolicyDraft, *, allow_inactive: bool = False) -> dict:
        query = await self._selector_query(command, allow_inactive=allow_inactive)
        ids = sorted(str(uid) for uid in (await self.db.scalars(query)).all())
        if command.selector == "user" and not ids and not allow_inactive:
            raise ForbiddenException("invalid_policy_selector")
        families = await self.db.execute(
            select(RefreshTokenFamily.family_id).where(
                RefreshTokenFamily.user_id.in_(query),
                RefreshTokenFamily.revoked.is_(False),
            )
        )
        family_ids = sorted(str(item) for item in families.scalars())
        recovery = await self.db.scalar(select(User.id).where(
            User.role == "admin", User.access_mode == AccessMode.LEGACY.value,
            User.is_active.is_(True), User.local_recovery_ready.is_(True),
        ).limit(1))
        return {
            "affected_users": len(ids),
            "active_families": len(family_ids),
            "membership_digest": sha256(json.dumps([ids, family_ids]).encode()).hexdigest(),
            "local_recovery_candidate_exists": recovery is not None,
        }

    async def _plan(self, request: DraftPreview, at: datetime, expiry: datetime) -> dict:
        actor, evidence, installation, license_version = await self._authority(at)
        if await self.db.get(SessionPolicy, request.command.id) is not None:
            raise ConflictException("access_policy_revision_conflict")
        impact = await self._impact(request.command)
        command = request.command.model_dump(mode="json")
        command["factors"] = sorted(command["factors"])
        command["operations"] = sorted(command["operations"])
        body = {
            "command": command, "revision": request.revision, "actor": str(actor.id),
            "family": str(self.binding.family_id), "proof_version": evidence.version,
            "installation": str(installation), "license_version": license_version,
            "expiry": utc(expiry).isoformat(), "impact": impact,
        }
        return {"digest": _digest(body), "expiry": body["expiry"], "impact": impact}

    async def listing(self) -> dict:
        _, _, iid, _ = await self._authority(datetime.now(timezone.utc), require_entitlement=False)
        policy = await self.db.get(AccessPolicy, 1, populate_existing=True)
        if policy is None:
            raise HTTPException(503, "access_policy_unavailable")
        rows = await self.db.scalars(select(SessionPolicy).where(SessionPolicy.installation_id == iid)
                                     .order_by(SessionPolicy.created_at, SessionPolicy.id).limit(500))
        return {"revision": policy.revision, "items": [
            {"id": row.id, "version": row.version, "selector": row.selector, "selector_id": row.selector_id,
             "role": row.legacy_role, "phase": row.phase, "idle_minutes": row.idle_minutes,
             "absolute_hours": row.absolute_hours, "proof_minutes": row.proof_minutes,
             "factors": row.factors, "operations": row.operations,
             "effective_at": row.effective_at, "transition_end": row.transition_end}
            for row in rows
        ]}

    async def preview(self, request: DraftPreview) -> dict:
        at = datetime.now(timezone.utc)
        try:
            await lock_active_admin_set(self.db)
            row = await self.db.get(AccessPolicy, 1, populate_existing=True)
            if row is None:
                raise HTTPException(503, "access_policy_unavailable")
            if row.revision != request.revision:
                raise ConflictException("access_policy_revision_conflict")
            return await self._plan(request, at, at + timedelta(minutes=5))
        finally:
            await self.db.rollback()

    async def apply(self, request: DraftApply) -> dict:
        at = datetime.now(timezone.utc)
        if request.expiry.tzinfo is None or not at < utc(request.expiry) <= at + timedelta(minutes=5):
            raise ConflictException("access_preview_expired")
        async with policy_change(
            self.db, expected_revision=request.revision, actor_id=self.binding.user_id,
            operation="session_policy_draft", audit_details={"target_id": str(request.command.id)},
        ) as revision:
            now = datetime.now(timezone.utc)
            if now >= utc(request.expiry):
                raise ConflictException("access_preview_expired")
            plan = await self._plan(request, now, request.expiry)
            if not hmac.compare_digest(request.digest, plan["digest"]):
                raise ConflictException("access_preview_mismatch")
            actor, _, installation, _ = await self._authority(now)
            command = request.command
            self.db.add(SessionPolicy(
                id=command.id, installation_id=installation, version=1, selector=command.selector,
                selector_id=command.selector_id, legacy_role=command.role, phase="draft",
                idle_minutes=command.idle_minutes, absolute_hours=command.absolute_hours,
                proof_minutes=command.proof_minutes,
                factors=sorted(factor.value for factor in command.factors),
                operations=sorted(command.operations), effective_at=command.effective_at,
                transition_end=command.transition_end, created_by=actor.id, created_at=now,
            ))
        return {"id": str(request.command.id), "revision": revision, "phase": "draft"}
