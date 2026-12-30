"""Host-operated quarantine after restoration of an EAM installation.

The caller must hold ingress and workers closed. This operation does not infer
post-snapshot authority, activate a policy, retire historical evidence, or
authorize reopening the installation.
"""
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictException
from app.models.access import AccessPolicy
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership, IdentityProviderControl
from app.models.session_policy import FamilyAssurance
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.admin_invariants import lock_active_admin_set
from app.services.identity import installation, suspend_links


async def quarantine_restored_session_state(db: AsyncSession, installation_id: UUID, expected_revision: int) -> dict:
    """Stage revocation and independent external-source quarantine under one lock.

    The host command must write its mandatory audit and commit together with
    these effects. Receipt rows and assurance history are preserved while all
    restored human families and their stored evidence generations are invalidated.
    """
    await lock_active_admin_set(db)
    installed = await installation(db)
    if UUID(installed.deployment_id) != installation_id:
        raise ConflictException("access_installation_mismatch")
    policy = await db.get(AccessPolicy, 1, populate_existing=True, with_for_update=True)
    if policy is None or policy.revision != expected_revision:
        raise ConflictException("access_policy_revision_conflict")
    if await db.scalar(select(FamilyAssurance.family_id).where(
        FamilyAssurance.installation_id != installation_id,
    ).limit(1)):
        raise ConflictException("access_installation_mismatch")
    at = datetime.now(timezone.utc)
    families = (await db.scalars(update(RefreshTokenFamily).where(
        RefreshTokenFamily.revoked.is_(False),
    ).values(revoked=True, revoked_at=at, revoked_reason="restore_quarantine")
        .returning(RefreshTokenFamily.family_id))).all()
    from app.models.scim import Source
    from app.services.scim.lifecycle import quarantine

    # Invalidate all pre-restore human epochs before a source records its
    # quarantine barrier. Never claim a prior independent local suspension.
    await db.execute(update(User).values(access_version=User.access_version + 1))
    for source in await db.scalars(select(Source).where(Source.state != "retired").with_for_update()):
        if source.installation_id != installation_id:
            raise ConflictException("access_installation_mismatch")
        await quarantine(db, source, at)
    await db.execute(update(FamilyAssurance).where(FamilyAssurance.installation_id == installation_id)
                     .values(version=FamilyAssurance.version + 1))
    links = (await db.scalars(select(IdentityLink).where(
        IdentityLink.installation_id == installation_id, IdentityLink.state.in_(("pending", "approved")),
    ).with_for_update())).all()
    await suspend_links(db, list(links), at)
    mappings = select(IdentityMapping.id).where(IdentityMapping.installation_id == installation_id)
    await db.execute(update(IdentityMembership).where(
        IdentityMembership.mapping_id.in_(mappings), IdentityMembership.state != "retired",
    ).values(state="retired", version=IdentityMembership.version + 1))
    await db.execute(update(IdentityMapping).where(
        IdentityMapping.installation_id == installation_id, IdentityMapping.enabled.is_(True),
    ).values(enabled=False, version=IdentityMapping.version + 1))
    await db.execute(update(IdentityProviderControl).where(
        IdentityProviderControl.installation_id == installation_id,
        IdentityProviderControl.suspended.is_(False),
    ).values(suspended=True, version=IdentityProviderControl.version + 1, changed_at=at))
    policy.revision += 1
    policy.updated_at = at
    from app.models.evidence import Scope
    scope = await db.get(Scope, 1, populate_existing=True, with_for_update=True)
    if scope is not None:
        from uuid import uuid4
        from app.services.evidence.archive import quarantine_scope
        if scope.installation != installation_id:
            raise ConflictException("access_installation_mismatch")
        await quarantine_scope(db, scope, uuid4())
    return {"installation_id": str(installation_id), "previous_revision": expected_revision,
            "revision": policy.revision, "families_revoked": len(families), "links_quarantined": len(links)}


async def retire_blocking_policy(
    db: AsyncSession, *, installation_id: UUID, revision: int, policy_id: UUID,
    version: int, administrator: UUID, password: str, code: str,
) -> dict:
    """Stage a single emergency retirement. Host only, with ingress stopped.

    Refuse if ANY independent local recovery route still works, or removing
    this exact rule would not restore the operator's own local login. No new
    credential, session, assurance or grant is issued by this operation.
    """
    from app.api.v1.routers.auth_common import _decrypted_totp_secret, _mfa_is_locked
    from app.core import totp
    from app.core.security import verify_password_async
    from app.core.session_policy import Factor, utc
    from app.models.session_policy import SessionPolicy
    from app.services.admin_invariants import active_administrators
    from app.services.session_policies import applicable_limits, matching_selectors, limits_from_policy

    await lock_active_admin_set(db)
    if UUID((await installation(db)).deployment_id) != installation_id:
        raise ConflictException("access_installation_mismatch")
    policy = await db.get(AccessPolicy, 1, populate_existing=True, with_for_update=True)
    if policy is None or policy.revision != revision:
        raise ConflictException("access_policy_revision_conflict")
    candidates = list(await db.scalars(active_administrators().where(
        User.local_recovery_ready.is_(True),
    ).order_by(User.id).with_for_update().execution_options(populate_existing=True)))
    actor = next((user for user in candidates if user.id == administrator), None)
    now = datetime.now(timezone.utc)
    if (actor is None or actor.must_change_password or actor.must_enrol_mfa or not actor.totp_enabled_at
            or _mfa_is_locked(actor, now) or not await verify_password_async(password, actor.password_hash)):
        raise ConflictException("session_recovery_refused")
    rule = await db.scalar(select(SessionPolicy).where(
        SessionPolicy.id == policy_id, SessionPolicy.installation_id == installation_id,
        SessionPolicy.version == version, SessionPolicy.phase.in_(("enforced", "scheduled")),
        matching_selectors(actor),
    ).with_for_update().execution_options(populate_existing=True))
    if (rule is None or utc(rule.effective_at) > now or Factor.LOCAL_TOTP in limits_from_policy(rule).factors):
        raise ConflictException("session_recovery_refused")
    for user in candidates:
        limits = await applicable_limits(db, installation_id=installation_id, user=user, at=now)
        # Even a locally repairable account is preferable to relaxing a rule.
        if limits is None or Factor.LOCAL_TOTP in limits.factors:
            raise ConflictException("session_local_path_available")
    secret = _decrypted_totp_secret(actor)
    step = totp.verify(secret, code) if secret else None
    if step is None or (actor.totp_last_used_step is not None and step <= actor.totp_last_used_step):
        raise ConflictException("session_recovery_refused")
    rule.phase, rule.retired_at, rule.retired_by = "retired", now, actor.id
    rule.version += 1
    await db.flush()
    remaining = await applicable_limits(db, installation_id=installation_id, user=actor, at=now)
    if remaining is not None and Factor.LOCAL_TOTP not in remaining.factors:
        raise ConflictException("session_recovery_refused")
    actor.totp_last_used_step = step
    actor.access_version += 1
    families = list(await db.scalars(update(RefreshTokenFamily).where(
        RefreshTokenFamily.user_id == actor.id, RefreshTokenFamily.revoked.is_(False),
    ).values(revoked=True, revoked_at=now, revoked_reason="host_policy_recovery")
        .returning(RefreshTokenFamily.family_id)))
    await db.execute(update(FamilyAssurance).where(
        FamilyAssurance.installation_id == installation_id, FamilyAssurance.family_id.in_(families),
    ).values(version=FamilyAssurance.version + 1))
    policy.revision += 1
    policy.updated_at = now
    return {"installation_id": str(installation_id), "previous_revision": revision,
            "revision": policy.revision, "policy_id": str(policy_id), "previous_version": version,
            "version": rule.version, "administrator": str(actor.id), "families_revoked": len(families)}
