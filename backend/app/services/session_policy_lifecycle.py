"""Audited scheduling and terminal retirement of approved session policies."""
from datetime import datetime, timedelta, timezone
import hmac
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.exceptions import ConflictException, ForbiddenException
from app.core.session_policy import utc
from app.licensing.policy import SESSION_POLICY_FEATURE, allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseClaims, LicenseError
from app.models.access import AccessPolicy
from app.models.installation_license import InstallationLicense
from app.models.session_policy import SessionPolicy
from app.models.token import RefreshTokenFamily
from app.schemas.session_policy import PolicyDraft, PolicyTransitionApply, PolicyTransitionPreview
from app.services.access_policy import policy_change
from app.services.access_sessions import SessionBinding
from app.services.session_policies import ensure_policy_recovery
from app.services.session_policy_drafts import PolicyDrafts, _digest
from app.services.session_receipts import consume_receipt, receipt_still_current, request_digest


def confirmation_target(request: PolicyTransitionPreview) -> str:
    return request_digest("session-policy.transition", {
        "revision": request.revision, "command": request.command.model_dump(mode="json"),
    })


def specification(row: SessionPolicy) -> PolicyDraft:
    return PolicyDraft.model_validate({
        "id": row.id, "selector": row.selector, "selector_id": row.selector_id, "role": row.legacy_role,
        "idle_minutes": row.idle_minutes, "absolute_hours": row.absolute_hours, "proof_minutes": row.proof_minutes,
        "factors": row.factors, "operations": row.operations, "effective_at": utc(row.effective_at),
        "transition_end": utc(row.transition_end),
    })


class SessionPolicyLifecycle:
    def __init__(self, db: AsyncSession, binding: SessionBinding, license_service: LicenseService | None = None):
        self.db = db
        self.binding = binding
        self.drafts = PolicyDrafts(db, binding, license_service)

    async def _plan(self, request: PolicyTransitionPreview, at: datetime, expiry: datetime):
        schedule = request.command.operation == "schedule"
        actor, evidence, iid, license_version = await self.drafts._authority(at, require_entitlement=schedule)
        row = await self.db.get(SessionPolicy, request.command.id, populate_existing=True, with_for_update=True)
        if (row is None or row.installation_id != iid or row.version != request.command.expected_version
                or row.phase == "retired" or schedule and row.phase != "draft"):
            raise ConflictException("access_policy_revision_conflict")
        grace_end = None
        if schedule:
            start, cutoff = request.command.effective_at, request.command.transition_end
            claims = self.drafts.license.current(await self.drafts.license.row(lock=True))
            if (start is None or cutoff is None or start < at or claims is None
                    or cutoff >= claims.grace_end):
                raise ForbiddenException("invalid_policy_activation_window")
            await ensure_policy_recovery(self.db, additional=row)
            grace_end = claims.grace_end
        spec = specification(row)
        impact = await self.drafts._impact(spec, allow_inactive=not schedule)
        normalized_spec = spec.model_dump(mode="json")
        normalized_spec["factors"] = sorted(normalized_spec["factors"])
        normalized_spec["operations"] = sorted(normalized_spec["operations"])
        body = {
            "actor": str(actor.id), "family": str(self.binding.family_id), "assurance": evidence.version,
            "installation": str(iid), "license_version": license_version, "revision": request.revision,
            "command": request.command.model_dump(mode="json"), "specification": normalized_spec,
            "prior_phase": row.phase, "impact": impact, "expiry": utc(expiry).isoformat(),
        }
        return {"digest": _digest(body), "expiry": body["expiry"], "impact": impact,
                "phase": row.phase, "version": row.version}, actor, evidence, row, license_version, grace_end

    async def preview(self, request: PolicyTransitionPreview) -> dict:
        at = datetime.now(timezone.utc)
        try:
            await self.drafts._authority(at, require_entitlement=request.command.operation == "schedule")
            policy = await self.db.get(AccessPolicy, 1, populate_existing=True)
            if policy is None or policy.revision != request.revision:
                raise ConflictException("access_policy_revision_conflict")
            plan, _, _, _, _, _ = await self._plan(request, at, at + timedelta(minutes=5))
            return plan
        finally:
            await self.db.rollback()

    async def apply(self, request: PolicyTransitionApply, receipt_token: str | None) -> dict:
        at = datetime.now(timezone.utc)
        if request.expiry.tzinfo is None or not at < utc(request.expiry) <= at + timedelta(minutes=5):
            raise ConflictException("access_preview_expired")
        details = {"target_id": str(request.command.id), "transition": request.command.operation,
                   "previous_version": request.command.expected_version}
        async with policy_change(
            self.db, expected_revision=request.revision, actor_id=self.binding.user_id,
            operation="session_policy_transition", audit_details=details,
        ) as revision:
            now = datetime.now(timezone.utc)
            if now >= utc(request.expiry):
                raise ConflictException("access_preview_expired")
            plan, actor, evidence, row, license_version, grace_end = await self._plan(request, now, request.expiry)
            if not hmac.compare_digest(plan["digest"], request.digest):
                raise ConflictException("access_preview_mismatch")
            receipt = await consume_receipt(
                self.db, row=evidence, user_id=actor.id, purpose="policy", target_hash=confirmation_target(request),
                revision=request.revision, token=receipt_token, at=now,
            )
            previous_phase = row.phase
            if request.command.operation == "schedule":
                assert request.command.effective_at is not None and request.command.transition_end is not None
                assert grace_end is not None
                row.phase = "scheduled"
                row.effective_at = request.command.effective_at
                row.transition_end = request.command.transition_end
                row.approval_license_version = license_version
                row.approval_grace_end = grace_end
                row.approved_by = actor.id
                row.approved_at = now
            else:
                # A family already subject to a rule cannot be relaxed by
                # retirement. End current in-scope families; independent
                # assignments are untouched and new sign-in uses current policy.
                if previous_phase == "enforced" or (previous_phase == "scheduled" and now >= utc(row.effective_at)):
                    users = await self.drafts._selector_query(specification(row), allow_inactive=True)
                    await self.db.execute(update(RefreshTokenFamily).where(
                        RefreshTokenFamily.user_id.in_(users), RefreshTokenFamily.revoked.is_(False),
                    ).values(revoked=True, revoked_at=now, revoked_reason="session_policy_retired"))
                row.phase = "retired"
                row.retired_by = actor.id
                row.retired_at = now
            row.version += 1
            version, phase = row.version, row.phase
            details.update(previous_phase=previous_phase, phase=phase, version=version,
                           effective_at=utc(row.effective_at).isoformat(), transition_end=utc(row.transition_end).isoformat(),
                           preview_digest=plan["digest"], affected_families=plan["impact"]["active_families"])
            if not receipt_still_current(receipt, evidence, datetime.now(timezone.utc)):
                raise ForbiddenException("reauthentication_required")
        return {"id": str(request.command.id), "version": version, "phase": phase, "revision": revision}


async def settle_schedules_before_license_replacement(
    db: AsyncSession, stored: InstallationLicense, old_claims: LicenseClaims | None, at: datetime, actor_id: UUID,
) -> None:
    """Run under the administrator and license writer locks before replacing a document.

    A due, valid approval becomes durable enforcement. A still-pending
    approval is retired, requiring a new decision against the replacement.
    This preserves established restrictions through later license changes.
    """
    rows = list(await db.scalars(select(SessionPolicy).where(
        SessionPolicy.installation_id == UUID(stored.deployment_id), SessionPolicy.phase == "scheduled",
    ).with_for_update().execution_options(populate_existing=True)))
    if not rows:
        return
    policy = await db.get(AccessPolicy, 1, populate_existing=True, with_for_update=True)
    if policy is None:
        raise LicenseError("license_unavailable")
    policy.revision += 1
    policy.updated_at = at
    for row in rows:
        if row.approval_license_version != stored.version:
            raise LicenseError("license_unavailable")
        if at >= utc(row.transition_end):
            boundary = utc(row.transition_end)
            if (old_claims is None or row.approval_grace_end is None or utc(row.approval_grace_end) <= boundary
                    or not allows_feature(old_claims, state_at(old_claims, boundary), SESSION_POLICY_FEATURE)):
                raise LicenseError("license_unavailable")
            row.phase = "enforced"
        else:
            row.phase = "retired"
            row.retired_by = actor_id
            row.retired_at = at
        row.version += 1
        await AuditLogger.emit(
            db, action="access.policy.change", user_id=actor_id, ip_address=None,
            details={"operation": "session_policy_license_transition", "target_id": str(row.id),
                     "phase": row.phase, "version": row.version, "revision": policy.revision},
            require_persistence=True, commit=False,
        )
