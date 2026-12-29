"""Server-side access previews and application of validated internal commands.

HTTP composition is explicit. The regular application does not register these routes.
"""
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import json
from uuid import UUID

from sqlalchemy import func, select
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.services import delegation_sources as edges
from app.models.installation_license import InstallationLicense
from app.services.identity import active_memberships, configured_provider
from app.core.access import DELEGABLE, AccessMode, Action, Subject, SubjectKind, action_requirements, decide_legacy
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.core.mfa_policy import mfa_required_by_policy
from app.core.permissions import Capability
from app.licensing.policy import ACCESS_FEATURES, allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.access import (
    AccessAssetGroup, AccessAssetGroupMember, AccessAssignment, AccessPolicy,
    AccessReportRecipient, AccessRole, AccessRoleAction, AccessUserGroup, AccessUserGroupMember,
)
from app.models.job import Job, JobStatus
from app.models.report import Report
from app.models.token import RefreshTokenFamily
from app.models.user import User, UserRole
from app.schemas.access import ApplyRequest, PreviewRequest, RemoveChange
from app.services.access_mutations import mutate, removal_dependencies
from app.services.access_policy import policy_change, record_denial, refusal_reason, require_policy_admin
from app.services.refresh_sessions import revoke_refresh_families
from app.services.session_receipts import AdministrativeEffect
from app.services.admin_invariants import lock_active_admin_set


async def _entitled(
    license_service: LicenseService, *, lock=False, locked_row: InstallationLicense | None = None,
) -> bool:
    try:
        row = locked_row if locked_row is not None else await license_service.row(lock=lock)
        claims = license_service.current(row)
    except LicenseError:
        return False
    state = state_at(claims, license_service.clock()) if claims else "community"
    return all(allows_feature(claims, state, name) for name in ACCESS_FEATURES)


def _digest(value) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hmac.new(settings.JWT_SECRET_KEY.encode(), b"opendrp-access-preview-v1\0" + payload, sha256).hexdigest()


def _ids(values):
    return sorted(str(value) for value in values)


async def _membership(db, left, right):
    result = defaultdict(set)
    for group, member in await db.execute(select(left, right)):
        result[group].add(member)
    return result


def _granted_actions(sources):
    independent = defaultdict(set)
    combined = defaultdict(set)
    for source in sources.values():
        if source.get("state", "active") != "active":
            continue
        for action, assets in source["actions"].items():
            if not source.get("delegated"):
                independent[Action(action)].update(assets)
            combined[Action(action)].update(assets)
    resolved = {}
    for action in Action:
        pool = combined if action in DELEGABLE else independent
        assets = pool[action].intersection(*(pool[item] for item in action_requirements(action)))
        if assets:
            resolved[action.value] = sorted(assets)
    return resolved


async def _snapshot(db):
    """Configured rights, independent of the paid-license state.

    Resolve each assignment's action and scope together; the final action set
    intersects every prerequisite on the very same asset. Retain all sources,
    including overlapping grants and grants with presently empty scopes.
    """
    at = edges.now()
    users = {}
    for user_id, mode, role, active, password_pending, mfa_pending, totp in await db.execute(
        select(User.id, User.access_mode, User.role, User.is_active, User.must_change_password,
               User.must_enrol_mfa, User.totp_enabled_at)
    ):
        subject = Subject(user_id, SubjectKind.HUMAN, AccessMode(mode), role.value)
        configured_global = [cap.value for cap in Capability if decide_legacy(subject, cap).allowed]
        if subject.mode is AccessMode.MANAGED:
            configured_global = [Capability.SELF_SERVICE.value]
        users[user_id] = {
            "mode": mode, "role": role.value, "active": active,
            "credential_ready": active and not password_pending and not mfa_pending and not mfa_required_by_policy(role, totp),
            "global_capabilities": sorted(configured_global), "sources": {}, "actions": {},
        }
    roles = set(await db.scalars(select(AccessRole.id).where(AccessRole.is_active.is_(True))))
    groups = set(await db.scalars(select(AccessUserGroup.id).where(AccessUserGroup.is_active.is_(True))))
    scopes = set(await db.scalars(select(AccessAssetGroup.id).where(AccessAssetGroup.is_active.is_(True))))
    role_actions = await _membership(db, AccessRoleAction.role_id, AccessRoleAction.action)
    group_users = await _membership(db, AccessUserGroupMember.group_id, AccessUserGroupMember.user_id)
    scope_assets = await _membership(db, AccessAssetGroupMember.group_id, AccessAssetGroupMember.asset_id)
    installation = await db.scalar(select(InstallationLicense.deployment_id).where(InstallationLicense.id == 1))
    external = defaultdict(list)
    if installation and configured_provider() is not None:
        for source, mapping, link in await db.execute(active_memberships(at, UUID(installation))):
            external[mapping.group_id].append((source, mapping, link))
    for grant in await db.scalars(select(AccessAssignment).where(AccessAssignment.is_active.is_(True))):
        if grant.role_id not in roles or grant.asset_group_id not in scopes:
            continue
        if grant.user_id is not None:
            subjects = {grant.user_id}
        elif grant.user_group_id in groups:
            subjects = group_users[grant.user_group_id]
        else:
            continue
        assets = _ids(scope_assets[grant.asset_group_id])
        for source, mapping, link in external.get(grant.user_group_id, ()):
            account = users.get(link.user_id)
            if (account is None or not account["active"] or account["mode"] != AccessMode.MANAGED.value
                    or account["role"] == UserRole.admin.value):
                continue
            end = edges.utc(source.valid_until)
            if grant.ends_at:
                end = min(end, edges.utc(grant.ends_at))
            account["sources"][f"{grant.id}:{source.id}"] = {
                "version": grant.version, "origin": "external",
                "source_id": str(source.id), "source_version": source.version,
                "link_id": str(link.id), "link_version": link.version,
                "mapping_id": str(mapping.id), "mapping_version": mapping.version,
                "verified_at": edges.utc(source.verified_at).isoformat(),
                "starts_at": edges.utc(grant.starts_at).isoformat() if grant.starts_at else None,
                "ends_at": end.isoformat(),
                "state": ("pending" if grant.starts_at and edges.utc(grant.starts_at) > at else
                          "expired" if end <= at else "active"),
                "group": str(mapping.group_id), "role": str(grant.role_id), "scope": str(grant.asset_group_id),
                "actions": {action: assets for action in sorted(role_actions[grant.role_id])},
            }
        for subject in subjects:
            account = users.get(subject)
            if (account is None or not account["active"] or account["mode"] != AccessMode.MANAGED.value
                    or account["role"] == UserRole.admin.value):
                continue
            account["sources"][str(grant.id)] = {
                "version": grant.version,
                "starts_at": edges.utc(grant.starts_at).isoformat() if grant.starts_at else None,
                "ends_at": edges.utc(grant.ends_at).isoformat() if grant.ends_at else None,
                "state": ("pending" if grant.starts_at and edges.utc(grant.starts_at) > at else
                          "expired" if grant.ends_at and edges.utc(grant.ends_at) <= at else "active"),
                "group": str(grant.user_group_id) if grant.user_group_id else None,
                "role": str(grant.role_id), "scope": str(grant.asset_group_id),
                "actions": {action: assets for action in sorted(role_actions[grant.role_id])},
            }
    if installation:
        for issue, limit, _, paths in await edges.resolved(db, UUID(installation), at, scheduled=True):
            target = users[issue.recipient_id]
            target["sources"][str(issue.id)] = {
                "group": str(limit.people_id), "role": str(limit.role_id), "scope": str(limit.scope_id),
                "delegated": True, "limit": str(limit.id), "delegate": str(issue.delegate_id),
                "paths": sorted(str(path.id) for path in paths), "version": issue.version,
                "state": "pending" if edges.utc(issue.starts_at) > at else "active",
                "starts_at": edges.utc(issue.starts_at).isoformat(), "ends_at": edges.utc(issue.ends_at).isoformat(),
                "actions": {a: limit.snapshot["assets"] for a in limit.snapshot["actions"]},
            }
    for account in users.values():
        account["actions"] = _granted_actions(account["sources"])
    return {str(identifier): account for identifier, account in users.items()}


def _changes(before, after):
    affected = {}
    for subject in sorted(before.keys() | after.keys()):
        old, new = before[subject], after[subject]
        if old == new:
            continue
        added, lost = {}, {}
        for action in Action:
            older = set(old["actions"].get(action.value, []))
            newer = set(new["actions"].get(action.value, []))
            if newer - older:
                added[action.value] = sorted(newer - older)
            if older - newer:
                lost[action.value] = sorted(older - newer)
        affected[subject] = {
            "before": old, "after": new, "added": added, "lost": lost,
            "global_added": sorted(set(new["global_capabilities"]) - set(old["global_capabilities"])),
            "global_lost": sorted(set(old["global_capabilities"]) - set(new["global_capabilities"])),
        }
    return affected


async def _impact(db, affected):
    subjects = [UUID(value) for value in affected]
    if not subjects:
        return {}
    result = {str(identifier): {"session_families": 0, "pending_or_running_jobs": 0,
                               "created_reports": 0, "report_recipients": 0}
              for identifier in subjects}
    queries = [
        ("session_families", RefreshTokenFamily.user_id, RefreshTokenFamily.revoked.is_(False)),
        ("pending_or_running_jobs", Job.created_by, Job.status.in_([JobStatus.pending.value, JobStatus.running.value])),
        ("created_reports", Report.created_by, True),
        ("report_recipients", AccessReportRecipient.user_id, True),
    ]
    for name, column, condition in queries:
        for subject, count in await db.execute(select(column, func.count()).where(
            column.in_(subjects), condition).group_by(column)):
            result[str(subject)][name] = count
    return result


class AccessManagement:
    def __init__(self, db: AsyncSession, license_service: LicenseService | None = None):
        self.db = db
        if license_service is not None and license_service.db is not db:
            raise ValueError("License and policy must share the transaction")
        self.license = license_service or LicenseService(db)

    async def _actor(self, actor: User) -> UUID:
        if getattr(actor, "is_service_token", False) or settings.DEMO_MODE:
            raise ForbiddenException("access_policy_actor_forbidden")
        actor_id = actor.id
        await require_policy_admin(self.db, actor_id)
        return actor_id

    def _require_clean_session(self):
        if self.db.new or self.db.dirty or self.db.deleted:
            raise RuntimeError("access management requires a session without pending writes")

    async def _read_lock(self, actor, revision=None):
        await lock_active_admin_set(self.db)
        actor_id = await self._actor(actor)
        policy = await self.db.get(AccessPolicy, 1, populate_existing=True)
        if policy is None:
            raise HTTPException(503, "access_policy_unavailable")
        if revision is not None and revision != policy.revision:
            raise ConflictException("access_policy_revision_conflict")
        return actor_id, policy.revision

    async def _plan(self, actor_id, revision, command):
        before = await _snapshot(self.db)
        dependencies = await removal_dependencies(self.db, command) if isinstance(command, RemoveChange) else []
        expansion = False
        cascade = {}
        removing = isinstance(command, RemoveChange)
        if not dependencies:
            if removing:
                cascade = await edges.reconcile(
                    self.db, actor_id, removed=command.id if command.target == "assignment" else None,
                    retired=command.id if command.target != "assignment" else None,
                )
            expansion = await mutate(self.db, command, actor_id)
            await self.db.flush()
            if not removing:
                cascade = await edges.reconcile(self.db, actor_id)
            after = await _snapshot(self.db)
        else:
            after = before
        affected = _changes(before, after)
        # The counts are advisory observations of current workloads. They are
        # not authorization inputs or a promise of job cancellation in this stage.
        impact = await _impact(self.db, affected)
        plan = {
            "revision": revision, "actor_id": str(actor_id),
            "command": command.model_dump(mode="json"), "requires_entitlement": expansion,
            "cascade": cascade, "dependencies": dependencies, "affected": affected,
            "impact": impact, "impact_policy": "revalidate_sessions_jobs_and_artifacts_before_use",
        }
        # Workload counts can change independently of policy. Bind all policy
        # inputs and the computed effect, but do not make ordinary queue activity
        # invalidate a confirmation.
        plan["preview_digest"] = _digest({key: value for key, value in plan.items() if key != "impact"})
        return plan

    async def preview(self, actor: User, request: PreviewRequest):
        self._require_clean_session()
        actor_id = actor.id
        try:
            actor_id, revision = await self._read_lock(actor, request.revision)
            nested = await self.db.begin_nested()
            try:
                plan = await self._plan(actor_id, revision, request.change)
            finally:
                await nested.rollback()
            plan["entitlement_available"] = await _entitled(self.license)
            return plan
        except HTTPException as exc:
            await self.db.rollback()
            await record_denial(self.db, actor_id, "preview." + request.change.kind,
                                request.change.id, refusal_reason(exc))
            raise
        except IntegrityError as exc:
            raise ConflictException("access_constraint_conflict") from exc
        finally:
            await self.db.rollback()

    async def apply(self, actor: User, request: ApplyRequest, *, ip_address=None,
                    confirmation: AdministrativeEffect | None = None):
        self._require_clean_session()
        details: dict[str, str | int | bool] = {}
        actor_id = actor.id
        try:
            if getattr(actor, "is_service_token", False) or settings.DEMO_MODE:
                raise ForbiddenException("access_policy_actor_forbidden")
            async with policy_change(
                self.db, expected_revision=request.revision, actor_id=actor_id,
                operation=request.change.kind, ip_address=ip_address, audit_details=details, confirmation=confirmation,
            ) as revision:
                plan = await self._plan(actor_id, revision - 1, request.change)
                if plan["dependencies"]:
                    raise ConflictException("access_object_in_use")
                if not hmac.compare_digest(plan["preview_digest"], request.preview_digest):
                    raise ConflictException("access_preview_mismatch")
                # Lock the installation's license record and verify its signed
                # claims and current clock immediately before the atomic commit.
                if plan["requires_entitlement"] and not await _entitled(self.license, lock=True):
                    raise ForbiddenException("access_entitlement_required")
                from app.services.session_policies import enforce_transition_expansion

                expanded = set()
                for identifier, change in plan["affected"].items():
                    old, new = change["before"]["sources"], change["after"]["sources"]
                    if change["added"] or change["global_added"]:
                        expanded.add(UUID(identifier))
                        continue
                    for source_id, source in new.items():
                        previous = old.get(source_id)
                        if source.get("state") == "expired":
                            continue
                        if previous is None or previous.get("state") == "expired":
                            expanded.add(UUID(identifier))
                            break
                        if any(set(assets) - set(previous["actions"].get(action, ()))
                               for action, assets in source["actions"].items()):
                            expanded.add(UUID(identifier))
                            break
                        start, old_start = source.get("starts_at"), previous.get("starts_at")
                        end, old_end = source.get("ends_at"), previous.get("ends_at")
                        if ((old_start is not None and (start is None or start < old_start))
                                or (old_end is not None and (end is None or end > old_end))):
                            expanded.add(UUID(identifier))
                            break
                if expanded:
                    details["transition_families_revoked"] = await enforce_transition_expansion(
                        self.db, expanded, actor_id=actor_id, at=datetime.now(timezone.utc),
                    )
                if request.change.kind == "convert":
                    details["families_revoked"] = await revoke_refresh_families(
                        self.db, request.change.id, reason="access_mode_changed",
                    )
                if request.change.kind == "assignment":
                    details.update(recipient_id=plan["command"].get("user_id"),
                                   recipient_group=plan["command"].get("user_group_id"),
                                   starts_at=plan["command"].get("starts_at"), ends_at=plan["command"].get("ends_at"))
                details.update(target_id=str(request.change.id), preview_digest=plan["preview_digest"],
                               requires_entitlement=plan["requires_entitlement"],
                               affected_subjects=len(plan["affected"]), cascade=plan["cascade"])
            return {"revision": revision, "preview_digest": plan["preview_digest"]}
        except HTTPException as exc:
            await self.db.rollback()
            await record_denial(self.db, actor_id, request.change.kind, request.change.id,
                                refusal_reason(exc))
            raise
        except IntegrityError as exc:
            raise ConflictException("access_constraint_conflict") from exc

    async def effective(self, actor: User, subject_id: UUID):
        self._require_clean_session()
        try:
            _, revision = await self._read_lock(actor)
            account = (await _snapshot(self.db)).get(str(subject_id))
            if account is None:
                raise NotFoundException("access_object_not_found")
            available = await _entitled(self.license)
            return {"revision": revision, "configured": account,
                    "entitlement_available": available,
                    "effective_actions": account["actions"] if available and account["credential_ready"] else {}}
        finally:
            await self.db.rollback()

    async def list_objects(self, actor: User, kind: str, *, offset=0, limit=50):
        models: dict[str, type[AccessRole] | type[AccessUserGroup] | type[AccessAssetGroup] | type[AccessAssignment]] = {
            "role": AccessRole, "user_group": AccessUserGroup,
            "asset_group": AccessAssetGroup, "assignment": AccessAssignment,
        }
        if kind not in models or type(offset) is not int or type(limit) is not int or not 0 <= offset or not 1 <= limit <= 100:
            raise ValueError("Invalid access list request")
        self._require_clean_session()
        try:
            _, revision = await self._read_lock(actor)
            model = models[kind]
            rows = (await self.db.scalars(select(model).order_by(model.id).offset(offset).limit(limit + 1))).all()
            items = []
            for row in rows[:limit]:
                assert isinstance(row, (AccessRole, AccessUserGroup, AccessAssetGroup, AccessAssignment))
                item: dict = {"id": str(row.id), "is_active": row.is_active}
                if isinstance(row, AccessAssignment):
                    item.update(starts_at=row.starts_at, ends_at=row.ends_at, version=row.version,
                                revoked_at=row.revoked_at, user_id=str(row.user_id) if row.user_id else None,
                                user_group_id=str(row.user_group_id) if row.user_group_id else None,
                                role_id=str(row.role_id), asset_group_id=str(row.asset_group_id))
                else:
                    item.update(name=row.name, description=row.description, version=row.version)
                items.append(item)
            if kind != "assignment":
                key, parent, member = {
                    "role": ("actions", AccessRoleAction.role_id, AccessRoleAction.action),
                    "user_group": ("members", AccessUserGroupMember.group_id, AccessUserGroupMember.user_id),
                    "asset_group": ("members", AccessAssetGroupMember.group_id, AccessAssetGroupMember.asset_id),
                }[kind]
                contents = defaultdict(list)
                for owner, value in await self.db.execute(
                    select(parent, member).where(parent.in_([UUID(obj["id"]) for obj in items]))
                ):
                    contents[str(owner)].append(str(value))
                for current in items:
                    current[key] = sorted(contents[str(current["id"])])
            return {"revision": revision, "items": items, "has_more": len(rows) > limit}
        finally:
            await self.db.rollback()

    async def actions(self, actor: User):
        self._require_clean_session()
        try:
            await self._read_lock(actor)
            return [{"action": action.value, "requires": sorted(item.value for item in action_requirements(action))}
                    for action in Action]
        finally:
            await self.db.rollback()
