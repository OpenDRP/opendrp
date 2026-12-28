"""Internal command execution; no runtime router imports this module."""
from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessMode, legacy_subject
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.models.access import (
    AccessAssetGroup, AccessAssetGroupMember, AccessAssignment, AccessReportProof, AccessRole,
    AccessRoleAction, AccessUserGroup, AccessUserGroupMember,
)
from app.models.asset import Asset
from app.models.identity import IdentityMapping, IdentityMembership
from app.models.user import User, UserRole
from app.schemas.access import AssignmentChange, GroupChange, ModeChange, RemoveChange, RoleChange
from app.services import delegation_sources
from app.services.admin_invariants import LastActiveAdminError, ensure_active_admin_remains


_GROUPS: dict[str, tuple[
    type[AccessUserGroup] | type[AccessAssetGroup],
    type[AccessUserGroupMember] | type[AccessAssetGroupMember],
    str, type[User] | type[Asset],
]] = {
    "user_group": (AccessUserGroup, AccessUserGroupMember, "user_id", User),
    "asset_group": (AccessAssetGroup, AccessAssetGroupMember, "asset_id", Asset),
}
_TARGETS = {
    "role": (AccessRole, AccessAssignment.role_id),
    "user_group": (AccessUserGroup, AccessAssignment.user_group_id),
    "asset_group": (AccessAssetGroup, AccessAssignment.asset_group_id),
    "assignment": (AccessAssignment, None),
}


async def _get(db, model, object_id):
    row = await db.get(model, object_id, populate_existing=True)
    if row is None:
        raise NotFoundException("access_object_not_found")
    return row


async def _target(db, model, command):
    row = await db.get(model, command.id, populate_existing=True)
    if command.create and row is not None:
        raise ConflictException("access_object_already_exists")
    if not command.create and row is None:
        raise NotFoundException("access_object_not_found")
    if command.create and model is AccessAssetGroup:
        historical = await db.scalar(select(AccessReportProof.report_id).where(
            AccessReportProof.asset_group_id == command.id).limit(1))
        if historical is not None:
            raise ConflictException("access_historical_scope_id")
    return row


def _invalid(reason):
    return HTTPException(422, reason)


async def _validate_users(db, ids, actor_id):
    if actor_id in ids:
        raise ForbiddenException("access_self_assignment")
    if not ids:
        return
    users = (await db.scalars(select(User).where(User.id.in_(ids)).execution_options(populate_existing=True))).all()
    if len(users) != len(ids):
        raise NotFoundException("access_object_not_found")
    if any(
        not user.is_active or user.role == UserRole.admin
        or legacy_subject(user).mode is not AccessMode.MANAGED
        for user in users
    ):
        raise _invalid("access_subject_must_be_active_managed_non_admin")


async def _name(db, model, cmd, row):
    key = await db.scalar(select(func.lower(cmd.name)))
    duplicate = await db.scalar(select(model.id).where(model.name_key == key, model.id != cmd.id))
    if duplicate is not None:
        raise ConflictException("access_duplicate_name")
    if row is None:
        row = model(id=cmd.id, name=cmd.name, name_key=key, description=cmd.description,
                    is_active=cmd.is_active)
        db.add(row)
    else:
        row.name, row.name_key, row.description = cmd.name, key, cmd.description
        row.is_active = cmd.is_active
        row.version += 1
        row.updated_at = datetime.now(timezone.utc)
    await db.flush()
    return row


async def _role(db, cmd: RoleChange):
    row = await _target(db, AccessRole, cmd)
    old = set(await db.scalars(select(AccessRoleAction.action).where(AccessRoleAction.role_id == cmd.id)))
    desired = {action.value for action in cmd.actions}
    expansion = row is None or bool(desired - old) or (cmd.is_active and not row.is_active)
    await _name(db, AccessRole, cmd, row)
    if old - desired:
        await db.execute(delete(AccessRoleAction).where(
            AccessRoleAction.role_id == cmd.id, AccessRoleAction.action.in_(old - desired)))
    db.add_all(AccessRoleAction(role_id=cmd.id, action=action) for action in desired - old)
    return expansion


async def _group(db, cmd: GroupChange, actor_id):
    model, membership, member_key, member_model = _GROUPS[cmd.kind]
    row = await _target(db, model, cmd)
    column = getattr(membership, member_key)
    old = set(await db.scalars(select(column).where(membership.group_id == cmd.id)))
    desired = set(cmd.members)
    added = desired - old
    reenabled = row is not None and cmd.is_active and not row.is_active
    # A reactivation validates the complete group; removals of invalid or
    # disabled members must remain possible.
    validate = desired if reenabled else added
    if member_model is User:
        await _validate_users(db, validate, actor_id)
    elif validate:
        found = set(await db.scalars(select(Asset.id).where(Asset.id.in_(validate))))
        if found != validate:
            raise NotFoundException("access_object_not_found")
    expansion = row is None or bool(added) or reenabled
    await _name(db, model, cmd, row)
    if model is AccessUserGroup and not cmd.is_active:
        mappings = select(IdentityMapping.id).where(IdentityMapping.group_id == cmd.id, IdentityMapping.enabled.is_(True))
        await db.execute(update(IdentityMembership).where(IdentityMembership.mapping_id.in_(mappings),
            IdentityMembership.state != "retired").values(state="retired", version=IdentityMembership.version + 1))
        await db.execute(update(IdentityMapping).where(IdentityMapping.group_id == cmd.id, IdentityMapping.enabled.is_(True))
                         .values(enabled=False, version=IdentityMapping.version + 1))
    if old - desired:
        await db.execute(delete(membership).where(membership.group_id == cmd.id, column.in_(old - desired)))
    db.add_all(membership(group_id=cmd.id, **{member_key: identifier}) for identifier in added)
    return expansion


async def _assignment(db, cmd: AssignmentChange, actor_id):
    row = await _target(db, AccessAssignment, cmd)
    wanted = (cmd.user_id, cmd.user_group_id, cmd.role_id, cmd.asset_group_id)
    if cmd.starts_at and cmd.starts_at <= delegation_sources.now():
        raise ConflictException("access_start_elapsed")
    previous = (row.user_id, row.user_group_id, row.role_id, row.asset_group_id) if row else None
    # Moving a relation is structurally a new grant, even if its current scope
    # is empty or the relation is inactive.
    expansion = row is None or wanted != previous or (cmd.is_active and not row.is_active)
    if row and row.starts_at and (row.revoked_at or wanted != previous):
        raise ConflictException("access_new_assignment_required")
    if expansion:
        role = await _get(db, AccessRole, cmd.role_id)
        scope = await _get(db, AccessAssetGroup, cmd.asset_group_id)
        if not role.is_active or not scope.is_active:
            raise _invalid("access_inactive_role_or_scope")
        if cmd.user_id is not None:
            await _validate_users(db, {cmd.user_id}, actor_id)
        else:
            group = await _get(db, AccessUserGroup, cmd.user_group_id)
            if not group.is_active:
                raise _invalid("access_inactive_group")
            users = set(await db.scalars(select(AccessUserGroupMember.user_id).where(
                AccessUserGroupMember.group_id == cmd.user_group_id)))
            await _validate_users(db, users, actor_id)
    duplicate = await db.scalar(select(AccessAssignment.id).where(
        AccessAssignment.id != cmd.id, AccessAssignment.user_id == cmd.user_id,
        AccessAssignment.user_group_id == cmd.user_group_id,
        AccessAssignment.role_id == cmd.role_id, AccessAssignment.asset_group_id == cmd.asset_group_id))
    if duplicate is not None:
        raise ConflictException("access_duplicate_assignment")
    if row is None:
        db.add(AccessAssignment(id=cmd.id, created_by=actor_id, author_id=actor_id,
                                starts_at=cmd.starts_at, ends_at=cmd.ends_at, basis=cmd.basis, user_id=cmd.user_id,
                                user_group_id=cmd.user_group_id, role_id=cmd.role_id,
                                asset_group_id=cmd.asset_group_id, is_active=cmd.is_active))
    else:
        if row.is_active and not cmd.is_active:
            row.revoked_by, row.revoked_at = actor_id, delegation_sources.now()
        if wanted != previous or cmd.is_active != row.is_active:
            row.version += 1
            row.author_id = actor_id
            if cmd.is_active:
                # A fresh version of an indefinite Admin assignment. Lost paths stay detached.
                row.revoked_by = row.revoked_at = None
        row.user_id, row.user_group_id, row.role_id, row.asset_group_id = wanted
        row.is_active = cmd.is_active
        row.updated_at = datetime.now(timezone.utc)
    return expansion


async def removal_dependencies(db: AsyncSession, cmd: RemoveChange) -> list[str]:
    model, reference = _TARGETS[cmd.target]
    await _get(db, model, cmd.id)
    if reference is None:
        return []
    depends = list(await db.scalars(select(AccessAssignment.id).where(reference == cmd.id)))
    if model is AccessUserGroup:
        depends.extend(await db.scalars(select(IdentityMapping.id).where(IdentityMapping.group_id == cmd.id)))
    return sorted(str(identifier) for identifier in depends)


async def _remove(db, cmd):
    model, _ = _TARGETS[cmd.target]
    if await removal_dependencies(db, cmd):
        raise ConflictException("access_object_in_use")
    await db.delete(await _get(db, model, cmd.id))
    return False


async def _convert(db, cmd: ModeChange, actor_id: UUID):
    target = await _get(db, User, cmd.id)
    if target.id == actor_id or target.role == UserRole.admin:
        raise ForbiddenException("access_admin_conversion_forbidden")
    if not target.is_active or legacy_subject(target).mode is not AccessMode.LEGACY:
        raise _invalid("access_conversion_invalid_subject")
    # A staged or invalid association cannot silently become a grant.
    direct = await db.scalar(select(AccessAssignment.id).where(AccessAssignment.user_id == target.id).limit(1))
    grouped = await db.scalar(select(AccessUserGroupMember.group_id).where(
        AccessUserGroupMember.user_id == target.id).limit(1))
    if direct or grouped:
        raise ConflictException("access_conversion_has_associations")
    try:
        await ensure_active_admin_remains(db, target, final_mode=AccessMode.MANAGED.value)
    except LastActiveAdminError as exc:
        raise ConflictException("access_recovery_admin_required") from exc
    target.access_mode = AccessMode.MANAGED.value
    target.access_version += 1
    return True


async def mutate(db: AsyncSession, command, actor_id: UUID) -> bool:
    """Apply one validated command in the caller's transaction.

    Return whether the command requires the complete commercial entitlement.
    This includes structural additions even if they grant no assets today.
    """
    if isinstance(command, RoleChange):
        return await _role(db, command)
    if isinstance(command, GroupChange):
        return await _group(db, command, actor_id)
    if isinstance(command, AssignmentChange):
        return await _assignment(db, command, actor_id)
    if isinstance(command, RemoveChange):
        return await _remove(db, command)
    if isinstance(command, ModeChange):
        return await _convert(db, command, actor_id)
    raise TypeError("Unknown access change")
