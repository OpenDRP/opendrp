"""Transaction boundary for future access-policy writers.

No router calls this service in the current stage. Entitlement checks and
validated mutation commands belong to the internal management service.
The service owns the transaction and fails closed on stale policy state.
"""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import uuid
from typing import TYPE_CHECKING

from sqlalchemy import select, update
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import decide_legacy, legacy_subject
from app.core.audit import AuditLogger
from app.core.request_context import current_request_id, new_request_id
from app.models.installation_license import InstallationLicense
from app.core.exceptions import ConflictException, ForbiddenException
from app.core.mfa_policy import mfa_required_by_policy
from app.core.permissions import Capability
from app.models.access import AccessPolicy
from app.models.user import User
from app.services.admin_invariants import lock_active_admin_set

if TYPE_CHECKING:
    from app.services.session_receipts import AdministrativeEffect


async def event_context(db: AsyncSession, actor_id: uuid.UUID) -> dict:
    actor, method = db.info.get("sign_in", (None, None))
    return {
        "method": method if actor == actor_id else "internal",
        "installation_id": await db.scalar(select(InstallationLicense.deployment_id).where(InstallationLicense.id == 1)),
        "request_id": current_request_id() or new_request_id(),
    }


def refusal_reason(exc: HTTPException) -> str:
    # Never include client-controlled payloads or object names in this field.
    if isinstance(exc.detail, str) and exc.detail.startswith("access_") and exc.detail.isidentifier():
        return exc.detail
    return {403: "forbidden", 404: "unavailable", 409: "conflict", 503: "unavailable"}.get(
        exc.status_code, "rejected",
    )


async def record_denial(
    db: AsyncSession, actor_id: uuid.UUID, operation: str, target_id: uuid.UUID,
    reason: str, *, method: str | None = None, revision: int | None = None,
) -> None:
    """Only after rolling back the denied operation. Never log a command body."""
    context = await event_context(db, actor_id)
    if method:
        context["method"] = method
    if revision is None:
        revision = await db.scalar(select(AccessPolicy.revision).where(AccessPolicy.id == 1))
    actor_exists = await db.scalar(select(User.id).where(User.id == actor_id))
    await AuditLogger.emit(
        db, action="access.denied", ip_address=None, user_id=actor_exists,
        details={**context, "subject_id": str(actor_id), "operation": operation,
                 "target_id": str(target_id), "result": "denied", "reason": reason, "revision": revision},
    )


async def require_policy_admin(db: AsyncSession, actor_id: uuid.UUID) -> User:
    """Read the current human administrator under the policy writer lock."""
    actor = await db.get(User, actor_id, populate_existing=True)
    if (
        actor is None or not actor.is_active
        or actor.must_change_password or actor.must_enrol_mfa
        or mfa_required_by_policy(actor.role, actor.totp_enabled_at)
        or not decide_legacy(legacy_subject(actor), Capability.ADMINISTER).allowed
    ):
        raise ForbiddenException("access_policy_actor_forbidden")
    return actor


@asynccontextmanager
async def policy_change(
    db: AsyncSession,
    *,
    expected_revision: int,
    actor_id: uuid.UUID,
    operation: str,
    ip_address: str | None = None,
    audit_details: dict | None = None,
    confirmation: AdministrativeEffect | None = None,
) -> AsyncIterator[int]:
    """Commit one mutation, its new revision and its mandatory audit together.

    The supplied session must have no pending writes. The caller is responsible
    for the authenticated, licensed command and any preview and reauthentication
    requirements. Re-read the actor inside the same lock used for administrator
    changes. The body may flush but must not commit or own another transaction.
    """
    if db.new or db.dirty or db.deleted:
        raise RuntimeError("policy change requires a session without pending writes")
    try:
        await lock_active_admin_set(db)
        actor = await require_policy_admin(db, actor_id)
        confirmed = await confirmation.authorize(db, actor, expected_revision) if confirmation else None
        revision = (
            await db.execute(
                update(AccessPolicy)
                .where(AccessPolicy.id == 1, AccessPolicy.revision == expected_revision)
                .values(revision=AccessPolicy.revision + 1, updated_at=datetime.now(timezone.utc))
                .returning(AccessPolicy.revision)
            )
        ).scalar_one_or_none()
        if revision is None:
            if await db.get(AccessPolicy, 1, populate_existing=True) is None:
                raise HTTPException(503, "access_policy_unavailable")
            raise ConflictException("access_policy_revision_conflict")
        yield revision
        await db.flush()
        from app.services.session_policies import ensure_policy_recovery

        await ensure_policy_recovery(db)
        await AuditLogger.emit(
            db,
            action="access.policy.change",
            ip_address=ip_address,
            user_id=actor_id,
            details={**(audit_details or {}), **await event_context(db, actor_id),
                     "operation": operation, "reason": "validated", "result": "applied",
                     "previous_revision": expected_revision, "revision": revision},
            require_persistence=True,
            commit=False,
        )
        from app.services.session_receipts import require_confirmation_current

        require_confirmation_current(confirmed)
        await db.commit()
    except BaseException:
        await db.rollback()
        raise
