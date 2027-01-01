"""Internal, transaction-scoped authorization. No production data router uses it yet."""
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import DateTime, Select, literal, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import (
    AccessContext, AccessMode, Action, DataFilter, Grant, Subject, SubjectKind, decide_scoped,
)
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.core.mfa_policy import mfa_required_by_policy
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.access import AccessAssignment, AccessPolicy, AccessRole, AccessRoleAction, AccessAssetGroup, AccessAssetGroupMember
from app.models.identity import IdentityMapping, IdentityMembership
from app.services.identity import active_memberships, configured_provider
from app.services import delegation_sources as sources
from app.models.user import User
from app.services.access_management import _entitled
from app.services.access_policy import event_context, record_denial, refusal_reason
from app.services.access_sessions import SessionBinding, lock_effect_family
from app.services.admin_invariants import ACTIVE_ADMIN_LOCK_KEY


@dataclass(frozen=True)
class AuthorizedUse:
    revision: int
    scope: DataFilter
    triage_ids: frozenset[UUID] = frozenset()
    confirmation_hash: str | None = None


def grant_rows(subject_id: UUID, installation_id: UUID) -> Select[str, UUID]:
    """Report scopes include live external memberships without changing delegation proofs."""
    at = sources.now()
    if configured_provider() is None:
        return sources.base_rows(subject_id, at)
    external = active_memberships(at, installation_id, subject_id).with_only_columns(IdentityMapping.group_id)
    return sources.base_rows(subject_id, at, extra_groups=external)


async def _grants(db: AsyncSession, subject_id: UUID, context: AccessContext, *, deadlines=None, at=None) -> list[Grant]:
    if deadlines is None:
        deadlines = db.info.get("access_deadlines")
    at = at or sources.now()
    external = active_memberships(at, context.installation_id, subject_id).with_only_columns(
        IdentityMapping.group_id, IdentityMembership.valid_until
    ).subquery()
    direct = sources.base_rows(subject_id, at).add_columns(AccessAssignment.ends_at, literal(None, type_=DateTime(timezone=True)))
    inherited = (select(AccessRoleAction.action, AccessAssetGroupMember.asset_id,
                        AccessAssignment.ends_at, external.c.valid_until)
        .select_from(AccessAssignment)
        .join(external, external.c.group_id == AccessAssignment.user_group_id)
        .join(AccessRole, AccessRole.id == AccessAssignment.role_id)
        .join(AccessRoleAction, AccessRoleAction.role_id == AccessRole.id)
        .join(AccessAssetGroup, AccessAssetGroup.id == AccessAssignment.asset_group_id)
        .join(AccessAssetGroupMember, AccessAssetGroupMember.group_id == AccessAssetGroup.id)
        .where(sources.active(at), AccessRole.is_active.is_(True), AccessAssetGroup.is_active.is_(True)))
    rows = await db.execute(direct.union_all(inherited) if configured_provider() is not None else direct)
    actions: dict[Action, set[UUID]] = defaultdict(set)
    for action, asset_id, end, external_end in rows:
        if not isinstance(asset_id, UUID):
            raise HTTPException(503, "access_policy_unavailable")
        actions[Action(action)].add(asset_id)
        if deadlines is not None:
            for boundary in (end, external_end):
                if boundary:
                    deadlines.add(sources.utc(boundary))
    result = [Grant(subject_id, context.installation_id, context.revision, action, frozenset(assets))
              for action, assets in actions.items()]
    for issue, limit, _, paths in await sources.resolved(db, context.installation_id, at, subject_id):
        if deadlines is not None:
            deadlines.add(sources.utc(issue.ends_at))
        assets = frozenset(UUID(v) for v in limit.snapshot["assets"])
        result.extend(Grant(subject_id, context.installation_id, context.revision, Action(action), assets,
                            delegated=True) for action in limit.snapshot["actions"])
    return result


@asynccontextmanager
async def authorized_use(
    db: AsyncSession, binding: SessionBinding, action: Action, *, target_id: UUID,
    linked_assets: frozenset[UUID], sensitive: bool = False,
    expected_revision: int | None = None, additional: frozenset[Action] = frozenset(),
    license_service: LicenseService | None = None,
    receipt_token: str | None = None, receipt_target: str | None = None,
    work_confirmation_hash: str | None = None,
) -> AsyncIterator[AuthorizedUse]:
    """Authorize a known, nonempty set. Never interpret missing links as a collection."""
    if not isinstance(linked_assets, frozenset):
        raise NotFoundException("access_object_not_found")
    async with _transaction(
        db, binding, action, target_id=target_id, linked_assets=linked_assets, sensitive=sensitive,
        expected_revision=expected_revision, additional=additional, license_service=license_service,
        receipt_token=receipt_token, receipt_target=receipt_target,
        work_confirmation_hash=work_confirmation_hash,
    ) as use:
        yield use


@asynccontextmanager
async def authorized_collection(
    db: AsyncSession, binding: SessionBinding, action: Action, *, target_id: UUID,
    sensitive: bool = False,
    expected_revision: int | None = None, additional: frozenset[Action] = frozenset(),
    license_service: LicenseService | None = None,
    receipt_token: str | None = None, receipt_target: str | None = None,
    work_confirmation_hash: str | None = None,
) -> AsyncIterator[AuthorizedUse]:
    """Only for internal SQL adapters applying the returned plan before projection."""
    async with _transaction(
        db, binding, action, target_id=target_id, linked_assets=None, sensitive=sensitive,
        expected_revision=expected_revision, additional=additional, license_service=license_service,
        receipt_token=receipt_token, receipt_target=receipt_target,
        work_confirmation_hash=work_confirmation_hash,
    ) as use:
        yield use


@asynccontextmanager
async def _transaction(
    db: AsyncSession, binding: SessionBinding, action: Action, *, target_id: UUID,
    linked_assets: frozenset[UUID] | None, sensitive: bool = False,
    expected_revision: int | None = None, additional: frozenset[Action] = frozenset(),
    license_service: LicenseService | None = None,
    receipt_token: str | None = None, receipt_target: str | None = None,
    work_confirmation_hash: str | None = None,
) -> AsyncIterator[AuthorizedUse]:
    """Own one short transaction. The caller supplies trusted links, never client scope.

    Do not stream, commit, send a response or perform external work in the body.
    Long work must enter again at publication with its original revision and bounds.
    A session is bound to a verified JWT, never constructed from a service token.
    """
    if db.dirty or db.new or db.deleted or db.in_nested_transaction():
        raise RuntimeError("access use requires a clean session")
    license_service = license_service or LicenseService(db)
    if license_service.db is not db:
        raise ValueError("License and policy must share the transaction")
    if not isinstance(binding, SessionBinding) or not isinstance(action, Action):
        raise ForbiddenException("access_invalid_context")
    revision = None
    try:
        # Readers can run concurrently. Policy writers hold the matching exclusive
        # transaction lock. Lock the account and family against session revocation.
        if db.get_bind().dialect.name == "postgresql":
            await db.execute(text("SELECT pg_advisory_xact_lock_shared(:key)"),
                             {"key": ACTIVE_ADMIN_LOCK_KEY})
        policy = await db.get(AccessPolicy, 1, populate_existing=True)
        if policy is None:
            raise HTTPException(503, "access_policy_unavailable")
        revision = policy.revision
        user = await db.get(User, binding.user_id, populate_existing=True, with_for_update={"read": True})
        if (
            settings.DEMO_MODE or user is None or user.cx_only or user.must_change_password or user.must_enrol_mfa
            or mfa_required_by_policy(user.role, user.totp_enabled_at)
        ):
            raise ForbiddenException("access_session_inactive")
        family, required = await lock_effect_family(db, user, binding, managed_only=True)
        row = await license_service.row(lock=True)
        from app.services.family_assurance import require_runtime
        from app.services.session_receipts import (
            consume_receipt, consumed_receipt_for_work, receipt_still_current, selected_operations,
        )
        from datetime import datetime, timezone

        purpose = (
            "export" if action is Action.EXPORTS_CREATE
            else "restricted_report" if action is Action.REPORTS_GENERATE
            else "sensitive" if sensitive or action is Action.SENSITIVE_READ
            else None
        )
        classes = frozenset(
            item for item in (purpose, "sensitive" if sensitive else None) if item is not None
        )
        assurance = await require_runtime(db, user, binding.family_id, binding.method,
                                          datetime.now(timezone.utc), operation=classes, locked_family=family,
                                          license_service=license_service, locked_license=row) if required else None
        confirmation = None
        if expected_revision is not None and expected_revision != revision:
            raise ConflictException("access_revision_changed")

        context = AccessContext(UUID(row.deployment_id), revision, await _entitled(license_service, locked_row=row))
        subject = Subject(user.id, SubjectKind.HUMAN, AccessMode.MANAGED,
                          installation_id=context.installation_id)
        if not context.feature_available:
            raise ForbiddenException("access_entitlement_required")
        deadlines: set = set()
        db.info["access_deadlines"] = deadlines
        grants = await _grants(db, user.id, context, deadlines=deadlines)
        decision = decide_scoped(subject, context, action, grants, additional=additional)
        scope = decision.data_filter
        if not decision.allowed or scope is None:
            raise ForbiddenException("access_not_granted")
        if linked_assets is None:
            sensitive = sensitive and bool(scope.sensitive_asset_ids)
            bound = DataFilter(scope.asset_ids, scope.sensitive_asset_ids if sensitive else frozenset())
        else:
            if not scope.permits(linked_assets) or (sensitive and not linked_assets <= scope.sensitive_asset_ids):
                raise NotFoundException("access_object_not_found")
            bound = DataFilter(linked_assets, linked_assets if sensitive else frozenset())
        assurance_row = assurance[1] if assurance is not None else None
        if selected_operations(assurance_row, classes) or work_confirmation_hash is not None:
            if assurance_row is None or purpose is None or receipt_target is None:
                raise ForbiddenException("reauthentication_required")
            if work_confirmation_hash is not None:
                confirmation = await consumed_receipt_for_work(
                    db, row=assurance_row, user_id=user.id, purpose=purpose, target_hash=receipt_target,
                    revision=revision, receipt_hash=work_confirmation_hash, at=datetime.now(timezone.utc),
                )
            else:
                confirmation = await consume_receipt(
                    db, row=assurance_row, user_id=user.id, purpose=purpose, target_hash=receipt_target,
                    revision=revision, token=receipt_token, at=datetime.now(timezone.utc),
                )
        triage = decide_scoped(subject, context, Action.FINDINGS_TRIAGE, grants).data_filter
        yield AuthorizedUse(revision, bound, bound.asset_ids & triage.asset_ids if triage else frozenset(),
                            confirmation.receipt_hash if confirmation else None)
        await db.flush()
        await AuditLogger.emit(
            db, user_id=binding.user_id, action="access.use", ip_address=None,
            verified={"family_id": str(binding.family_id), "access_version": user.access_version},
            details={**await event_context(db, binding.user_id), "method": binding.method,
                     "target_id": str(target_id), "operation": action.value, "sensitive": sensitive,
                     "revision": revision, "reason": "granted", "result": "allowed"},
            require_persistence=True, commit=False,
        )
        family, required = await lock_effect_family(db, user, binding, managed_only=True)
        if not await _entitled(license_service, locked_row=row):
            raise ForbiddenException("access_no_longer_available")
        if deadlines and sources.now() >= min(deadlines):
            raise ForbiddenException("access_period_elapsed")
        checked_at = datetime.now(timezone.utc)
        result = await require_runtime(db, user, binding.family_id, binding.method,
                                       checked_at, operation=classes, locked_family=family,
                                       license_service=license_service, locked_license=row) if required else None
        if confirmation is None and result is not None and selected_operations(result[1], classes):
            raise ForbiddenException("reauthentication_required")
        if confirmation is not None and (
            result is None or result[1] is None
            or not receipt_still_current(confirmation, result[1], datetime.now(timezone.utc))
        ):
            raise ForbiddenException("reauthentication_required")
        # A completed, explicitly authorized interactive triage is activity.
        # Reads, exports and report work do not extend the family.
        if result is not None and result[1] is not None and action is Action.FINDINGS_TRIAGE:
            result[1].last_activity = checked_at
        await db.commit()
    except HTTPException as exc:
        await db.rollback()
        if exc.status_code in (403, 404, 409, 503):
            await record_denial(db, binding.user_id, action.value, target_id,
                                refusal_reason(exc), method=binding.method, revision=revision)
        raise
    except (SQLAlchemyError, LicenseError):
        await db.rollback()
        raise HTTPException(503, "access_policy_unavailable") from None
    except BaseException:
        await db.rollback()
        raise
    finally:
        db.info.pop("access_deadlines", None)
