"""Bounded projections and explicit local enrollment for the closed installation."""
from datetime import datetime, timezone
import hmac
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessContext, AccessMode, Action, Subject, SubjectKind, decide_scoped, legacy_subject
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.access import (
    AccessAssetGroup, AccessAssignment, AccessPolicy, AccessReportProof, AccessRole,
    AccessUserGroup, AccessUserGroupMember,
)
from app.models.asset import Asset
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership
from app.services.identity import active_memberships, oidc_session_active
from app.models.connector import Connector
from app.models.report import Report
from app.models.service_token import ServiceApiToken
from app.models.settings import SystemSettings
from app.models.token import RefreshTokenFamily
from app.models.user import User, UserRole, role_name
from app.models.access import DelegatedGrant, DelegationLimit
from app.services import delegation_sources as edges
from app.services.access_lifecycle import _grants
from app.services.access_management import _digest, _entitled
from app.services.access_policy import policy_change, require_policy_admin
from app.services.access_sessions import SessionBinding, live_session
from app.services.admin_invariants import (
    LastActiveAdminError, ensure_admins_after_removal, lock_active_admin_set,
)


class Choice(BaseModel):
    id: UUID
    label: str


class Profile(BaseModel):
    installation: str
    subject: UUID
    revision: int
    administrator: bool
    mode: AccessMode
    license: Literal["active", "grace", "expired", "community", "unavailable"]
    grace_end: datetime | None = None
    assigned: bool = False
    may_delegate: bool = False
    next_change: datetime | None = None
    external_access_until: datetime | None = None
    external_identity_status: Literal["pending", "verified", "reauthentication_required", "unavailable"] | None = None
    server_time: datetime | None = None
    scopes: list[Choice] = Field(default_factory=list)
    actions: list[Action] = Field(default_factory=list)


class GlobalAccess(BaseModel):
    accounts: list[Choice]
    automation: list[Choice]
    connectors: list[Choice]
    channels: list[str]
    oidc: bool
    common_reports: int


class Choices(BaseModel):
    revision: int
    users: list[Choice]
    convertible: list[Choice]
    assets: list[Choice]
    remaining: GlobalAccess
    protected: bool
    may_enroll: bool


class Enrollment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(strict=True, ge=1)
    preview_digest: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")


async def validate_family(db: AsyncSession, user: User, binding: SessionBinding) -> None:
    if settings.DEMO_MODE or user.id != binding.user_id or binding.expires <= datetime.now(timezone.utc).timestamp():
        raise ForbiddenException("access_session_inactive")
    if legacy_subject(user).mode is AccessMode.MANAGED:
        if not await live_session(db, user, binding, lock=True):
            raise ForbiddenException("access_session_inactive")
    elif (user.access_version != binding.version or legacy_subject(user).mode is not AccessMode.LEGACY
          or not await db.scalar(select(RefreshTokenFamily.id).where(
              RefreshTokenFamily.user_id == user.id, RefreshTokenFamily.family_id == binding.family_id,
              RefreshTokenFamily.revoked.is_(False),
          ).with_for_update())):
        raise ForbiddenException("access_session_inactive")
    if (legacy_subject(user).mode is AccessMode.LEGACY and binding.method == "oidc"
            and not await oidc_session_active(db, user.id, binding.family_id, lock=True)):
        raise ForbiddenException("access_session_inactive")


async def current_policy(db: AsyncSession) -> AccessPolicy:
    policy = await db.get(AccessPolicy, 1, populate_existing=True)
    if not policy:
        raise HTTPException(503, "access_policy_unavailable")
    return policy


async def profile(db: AsyncSession, user: User, binding: SessionBinding) -> Profile:
    await lock_active_admin_set(db)
    await db.refresh(user)
    if not user.is_active or user.must_change_password or user.must_enrol_mfa:
        raise ForbiddenException("access_session_inactive")
    await validate_family(db, user, binding)
    policy = await current_policy(db)
    service = LicenseService(db)
    try:
        status = await service.status()
    except LicenseError:
        # Preserve administrative recovery even if the installation record is missing.
        status = {"state": "unavailable", "deployment_id": "unavailable"}
    admin = user.access_mode == "legacy" and user.role == UserRole.admin
    result = Profile(
        installation=status["deployment_id"], subject=user.id, mode=AccessMode(user.access_mode),
        administrator=admin, revision=policy.revision,
        license="unavailable" if status["state"] == "invalid" else status["state"],
        grace_end=status.get("grace_end") if status["state"] == "grace" else None,
    )
    if result.mode is AccessMode.LEGACY or not await _entitled(service):
        return result
    context = AccessContext(UUID(result.installation), policy.revision, True)
    subject = Subject(user.id, SubjectKind.HUMAN, result.mode, installation_id=context.installation_id)
    at = edges.now()
    grant_deadlines: set[datetime] = set()
    grants = await _grants(db, user.id, context, at=at, deadlines=grant_deadlines)
    for action in Action:
        decision = decide_scoped(subject, context, action, grants)
        if decision.allowed:
            result.actions.append(action)
            if (decision.data_filter and decision.data_filter.sensitive_asset_ids
                    and Action.SENSITIVE_READ not in result.actions):
                result.actions.append(Action.SENSITIVE_READ)
    groups = select(AccessUserGroupMember.group_id).join(
        AccessUserGroup, AccessUserGroup.id == AccessUserGroupMember.group_id,
    ).where(AccessUserGroupMember.user_id == user.id, AccessUserGroup.is_active.is_(True))
    external_query = active_memberships(at, context.installation_id, user.id)
    external = external_query.with_only_columns(IdentityMapping.group_id)
    source_ends = list(await db.scalars(external_query.with_only_columns(IdentityMembership.valid_until)))
    if source_ends:
        result.external_identity_status = "verified"
        result.external_access_until = min(edges.utc(v) for v in source_ends)
    else:
        linked = await db.scalars(select(IdentityLink.state).where(
            IdentityLink.user_id == user.id, IdentityLink.installation_id == context.installation_id))
        states = set(linked)
        if "approved" in states:
            result.external_identity_status = "reauthentication_required"
        elif "pending" in states:
            result.external_identity_status = "pending"
        elif states:
            result.external_identity_status = "unavailable"
    all_groups = groups.union(external)
    scopes = select(AccessAssetGroup.id, AccessAssetGroup.name).select_from(AccessAssignment).join(
        AccessAssetGroup, AccessAssignment.asset_group_id == AccessAssetGroup.id,
    ).join(AccessRole, AccessRole.id == AccessAssignment.role_id).where(
        edges.active(at), AccessAssetGroup.is_active.is_(True), AccessRole.is_active.is_(True),
        (AccessAssignment.user_id == user.id) | AccessAssignment.user_group_id.in_(all_groups),
    ).distinct().order_by(AccessAssetGroup.id)
    result.scopes = [Choice(id=i, label=name) for i, name in await db.execute(scopes)]
    labels = {c.id: c.label for c in result.scopes}
    for _, limit, name, _ in await edges.resolved(db, context.installation_id, at, user.id):
        labels[limit.scope_id] = name
    result.scopes = [Choice(id=i, label=labels[i]) for i in sorted(labels)]
    result.assigned = bool(result.scopes)
    deadlines = list(grant_deadlines)
    for starts, ends in await db.execute(select(AccessAssignment.starts_at, AccessAssignment.ends_at).where(
        AccessAssignment.is_active.is_(True), AccessAssignment.starts_at.is_not(None),
        (AccessAssignment.user_id == user.id) | AccessAssignment.user_group_id.in_(all_groups))):
        deadlines.extend([edges.utc(starts), edges.utc(ends)])
    limits = list(await db.scalars(select(DelegationLimit).where(
        DelegationLimit.delegate_id == user.id, DelegationLimit.installation_id == context.installation_id,
        DelegationLimit.closed_at.is_(None), DelegationLimit.ends_at > at)))
    result.may_delegate = bool(await edges.available_paths(db, limits, at))
    for limit in limits:
        deadlines.extend([edges.utc(limit.starts_at), edges.utc(limit.ends_at)])
    for starts, ends in await db.execute(select(DelegatedGrant.starts_at, DelegatedGrant.ends_at).where(
        (DelegatedGrant.recipient_id == user.id) | (DelegatedGrant.delegate_id == user.id),
        DelegatedGrant.closed_at.is_(None), DelegatedGrant.ends_at > at)):
        deadlines.extend([edges.utc(starts), edges.utc(ends)])
    result.server_time = edges.now()
    result.next_change = min((v for v in deadlines if v > at), default=None)
    if result.next_change and result.next_change <= result.server_time:
        raise ConflictException("access_period_changed")
    return result


async def inventory(db: AsyncSession) -> GlobalAccess:
    accounts = [
        Choice(id=i, label=f"{email} · {role_name(role)}" + (" · recovery" if local and role == "admin" else ""))
        for i, email, role, local in await db.execute(
            select(User.id, User.email, User.role, User.local_recovery_ready)
            .where(User.access_mode == "legacy", User.is_active.is_(True)).order_by(User.id))
    ]
    automation = [Choice(id=i, label=f"{name} · {role}") for i, name, role in await db.execute(
        select(ServiceApiToken.id, ServiceApiToken.name, ServiceApiToken.role)
        .where(ServiceApiToken.revoked_at.is_(None)).order_by(ServiceApiToken.id))]
    connectors = [Choice(id=i, label=name) for i, name in await db.execute(
        select(Connector.id, Connector.name).order_by(Connector.id))]
    channels = []
    for email, telegram, webhook, recipients, chats, address in await db.execute(select(
        SystemSettings.email_alerts_enabled, SystemSettings.telegram_alerts_enabled,
        SystemSettings.webhook_alerts_enabled, SystemSettings.alert_email_user_ids,
        SystemSettings.telegram_chat_ids, SystemSettings.alert_recipient_email.is_not(None),
    )):
        if email:
            channels.append(f"Email · {len(recipients) if isinstance(recipients, list) else 0} accounts · external address {bool(address)}")
        if telegram:
            channels.append(f"Telegram · {len(chats) if isinstance(chats, list) else 0} destinations")
        if webhook:
            channels.append("Webhook")
    count = await db.scalar(select(func.count(Report.id)).where(
        Report.id.not_in(select(AccessReportProof.report_id)), Report.status != "restricted"))
    return GlobalAccess(accounts=accounts, automation=automation, connectors=connectors, channels=channels,
                        oidc=bool(settings.OIDC_ISSUER_URL), common_reports=count or 0)


async def choices(db: AsyncSession, actor: User, binding: SessionBinding) -> Choices:
    policy = await current_policy(db)
    users: list[Choice] = []
    convertible: list[Choice] = []
    for uid, email, mode in await db.execute(select(User.id, User.email, User.access_mode).where(
        User.is_active.is_(True), User.role != UserRole.admin,
    ).order_by(User.email)):
        (users if mode == "managed" else convertible).append(Choice(id=uid, label=email))
    assets = [Choice(id=i, label=f"{getattr(kind, 'value', kind)} · {value or i}") for i, kind, value in await db.execute(
        select(Asset.id, Asset.asset_type, Asset.normalized_value).order_by(Asset.id))]
    return Choices(revision=policy.revision, users=users, convertible=convertible, assets=assets,
                   remaining=await inventory(db), protected=policy.protected_enrollment,
                   may_enroll=actor.local_recovery_ready and binding.method == "password")


async def enrollment(db: AsyncSession, actor: User, binding: SessionBinding, request: Enrollment) -> dict:
    policy = await current_policy(db)
    if request.revision != policy.revision or policy.protected_enrollment:
        raise ConflictException("access_policy_revision_conflict")
    if not actor.local_recovery_ready or binding.method != "password":
        raise ForbiddenException("access_local_admin_required")
    await require_policy_admin(db, actor.id)
    try:
        await ensure_admins_after_removal(db, set(), require_recovery=True)
    except LastActiveAdminError:
        raise ConflictException("access_recovery_admin_required") from None
    service = LicenseService(db)
    if not await _entitled(service, lock=True):
        raise ForbiddenException("access_entitlement_required")
    remaining = await inventory(db)
    digest = _digest({"actor": str(actor.id), "family": str(binding.family_id),
                      "protected": True, "revision": request.revision,
                      "remaining": remaining.model_dump(mode="json")})
    if request.preview_digest is None:
        return {"preview_digest": digest, "remaining": remaining, "revision": request.revision}
    if not hmac.compare_digest(digest, request.preview_digest):
        raise ConflictException("access_preview_mismatch")
    async with policy_change(db, actor_id=actor.id, expected_revision=request.revision, operation="enroll",
                             audit_details={"protected_enrollment": True, "preview_digest": digest}) as revision:
        policy.protected_enrollment = True
        if not await _entitled(service):
            raise ForbiddenException("access_entitlement_required")
    return {"revision": revision}
