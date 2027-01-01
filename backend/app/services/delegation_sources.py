"""Frozen paths remain useful only while the corresponding independent facts hold."""
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import delete, select, update

from app.core.access import DELEGABLE, Action, action_requirements
from app.core.audit import AuditLogger
from app.core.mfa_policy import mfa_required_by_policy
from app.models.access import (
    AccessAssignment as Assignment, AccessPolicy, AccessAssetGroup as Area,
    AccessAssetGroupMember as AssetLink, AccessRole as Role, AccessRoleAction as Permission,
    AccessUserGroup as Group, AccessUserGroupMember as Member, DelegationLimit as Limit,
    DelegationPath as Path, DelegatedGrant as Issue, DelegationCandidate as Candidate,
)
from app.models.user import User
from app.services.access_policy import event_context


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def now():
    return datetime.now(timezone.utc)


def active(at):
    return (Assignment.is_active.is_(True) & Assignment.revoked_at.is_(None)
            & (Assignment.starts_at.is_(None) | ((Assignment.starts_at <= at) & (Assignment.ends_at > at))))


def ready(user, *, projection=False):
    return (user and (projection or not (getattr(user, "mf_only", False) or getattr(user, "cx_only", False))) and user.access_mode == "managed" and user.role != "admin" and user.is_active
            and not user.must_change_password and not user.must_enrol_mfa
            and not mfa_required_by_policy(user.role, user.totp_enabled_at))


def valid_actions(actions):
    return bool(actions) and set(actions) <= DELEGABLE and all(
        action_requirements(Action(a)) <= set(actions) for a in actions
    )


def complete(limit, paths):
    pairs = {(p.action, str(p.asset_id)) for p in paths}
    return bool(limit.snapshot["assets"]) and valid_actions(limit.snapshot["actions"]) and all(
        (act, asset) in pairs for act in limit.snapshot["actions"] for asset in limit.snapshot["assets"]
    )


def base_rows(subject, at, *, extra_groups=None):
    members = select(Member.group_id).join(Group, Group.id == Member.group_id).where(
        Member.user_id == subject, Group.is_active.is_(True))
    if extra_groups is not None:
        members = members.union(extra_groups)
    return (select(Permission.action, AssetLink.asset_id).select_from(Assignment)
            .join(Role, Role.id == Assignment.role_id)
            .join(Permission, Permission.role_id == Role.id)
            .join(Area, Area.id == Assignment.asset_group_id)
            .join(AssetLink, AssetLink.group_id == Area.id)
            .where(active(at), Role.is_active.is_(True), Area.is_active.is_(True),
                   (Assignment.user_id == subject) | Assignment.user_group_id.in_(members)))


def live_paths():
    """Use a single set join, never treat a child as an independent assignment."""
    membership = (select(Member.user_id).join(Group, Group.id == Member.group_id)
                  .where(Member.group_id == Assignment.user_group_id, Group.is_active.is_(True))
                  .correlate(Assignment))
    return (select(Path, Assignment.ends_at).select_from(Path)
            .join(Limit, Limit.id == Path.limit_id)
            .join(Assignment, Assignment.id == Path.live_id)
            .join(Role, Role.id == Assignment.role_id)
            .join(Permission, (Permission.role_id == Role.id) & (Permission.action == Path.action))
            .join(Area, Area.id == Assignment.asset_group_id)
            .join(AssetLink, (AssetLink.group_id == Area.id) & (AssetLink.asset_id == Path.asset_id))
            .where(Path.lost_at.is_(None), Assignment.version == Path.source_version,
                   Assignment.is_active.is_(True), Assignment.revoked_at.is_(None),
                   Role.is_active.is_(True), Area.is_active.is_(True),
                   (Assignment.user_id == Limit.delegate_id) | Limit.delegate_id.in_(membership)))


async def available_paths(db, limits, at):
    """Batched active tuples. Expanded groups require fresh approval for new issues."""
    ids = [item.id for item in limits if not item.closed_at and utc(item.starts_at) <= at < utc(item.ends_at)]
    if not ids:
        return {}
    areas = defaultdict(set)
    for lid, aid in await db.execute(select(Limit.id, AssetLink.asset_id)
                                    .join(AssetLink, AssetLink.group_id == Limit.scope_id)
                                    .where(Limit.id.in_(ids))):
        areas[lid].add(str(aid))
    current = defaultdict(list)
    for path, end in await db.execute(live_paths().where(Path.limit_id.in_(ids), active(at))):
        current[path.limit_id].append((path, end))
    return {item.id: current[item.id] for item in limits
            if areas[item.id] == set(item.snapshot["assets"])
            and complete(item, [p for p, _ in current[item.id]])}


async def resolved(db, installation, at, recipient=None, *, scheduled=False):
    """Group by immutable decision before testing full coverage. No partial result."""
    query = (select(Issue, Limit, User, Area.name).select_from(Issue)
             .join(Limit, Issue.limit_id == Limit.id)
             .join(Candidate, (Candidate.limit_id == Limit.id) & (Candidate.user_id == Issue.recipient_id)
                   & (Candidate.role_id == Limit.role_id) & (Candidate.delegate_id == Limit.delegate_id)
                   & (Candidate.scope_id == Limit.scope_id) & (Candidate.people_id == Limit.people_id))
             .join(User, User.id == Limit.delegate_id)
             .join(Group, Group.id == Limit.people_id)
             .join(Member, (Member.group_id == Group.id) & (Member.user_id == Issue.recipient_id))
             .join(Role, Role.id == Limit.role_id)
             .join(Area, Area.id == Limit.scope_id)
             .where(Issue.closed_at.is_(None), Limit.closed_at.is_(None), Limit.installation_id == installation,
                    Limit.version == Issue.limit_version, Issue.delegate_id == Limit.delegate_id,
                    Issue.starts_at >= Limit.starts_at, Issue.ends_at <= Limit.ends_at,
                    Issue.ends_at > at, Role.is_active.is_(True), Group.is_active.is_(True), Area.is_active.is_(True)))
    if not scheduled:
        query = query.where(Issue.starts_at <= at)
    if recipient is not None:
        query = query.where(Issue.recipient_id == recipient)
    items = list(await db.execute(query.execution_options(populate_existing=True)))
    if not items:
        return []
    current = defaultdict(dict)
    stmt = live_paths().where(Path.limit_id.in_({limit.id for _, limit, _, _ in items}),
                              active(at), Path.asset_id.in_(
                                  select(AssetLink.asset_id).where(AssetLink.group_id == Limit.scope_id)
                                  .correlate(Limit)))
    for path, end in await db.execute(stmt):
        current[path.limit_id][str(path.id)] = (path, end)
    result = []
    for issue, limit, delegate, name in items:
        if (not ready(delegate) or str(issue.recipient_id) in limit.excluded
                or str(issue.recipient_id) not in limit.snapshot["people"]):
            continue
        ids = set(issue.path_ids)
        paths = [p for key, (p, end) in current[limit.id].items()
                 if key in ids and (end is None or utc(end) >= utc(issue.ends_at))]
        if complete(limit, paths):
            result.append((issue, limit, name, paths))
    return result


def close(row, actor_id, at, reason):
    row.closed_at, row.closed_by, row.reason = at, actor_id, reason


async def reconcile(db, actor_id, *, removed=None, retired=None, disabled=frozenset()):
    """Run inside the writer transaction, including the preview savepoint.

    Never rebind a retired path, even if an identical membership is re-created.
    """
    limits = list(await db.scalars(select(Limit).where(Limit.closed_at.is_(None))))
    if not limits:
        return {}
    at = now()
    roles = defaultdict(set)
    for role, action in await db.execute(select(Permission.role_id, Permission.action)
                                         .join(Role).where(Role.is_active.is_(True))):
        roles[role].add(action)
    members = defaultdict(set)
    for group, uid in await db.execute(select(Member.group_id, Member.user_id).join(Group)
                                       .where(Group.is_active.is_(True))):
        if uid not in disabled:
            members[group].add(str(uid))
    areas = defaultdict(set)
    for group, asset in await db.execute(select(AssetLink.group_id, AssetLink.asset_id)
                                         .join(Area).where(Area.is_active.is_(True))):
        areas[group].add(str(asset))
    paths = defaultdict(list)
    for p in await db.scalars(select(Path).where(Path.lost_at.is_(None))):
        paths[p.limit_id].append(p)
    live = {p.id for p, end in await db.execute(live_paths()) if p.source_id != removed}
    issued = defaultdict(list)
    for issue in await db.scalars(select(Issue).where(Issue.closed_at.is_(None))):
        issued[issue.limit_id].append(issue)
    changes = {}
    for limit in limits:
        frozen = limit.snapshot
        lost = set(frozen["people"]) - members[limit.people_id] - set(limit.excluded)
        if lost:
            limit.excluded = sorted(set(limit.excluded) | lost)
        keep = [p for p in paths[limit.id] if p.id in live]
        if (retired in (limit.role_id, limit.scope_id, limit.people_id) or limit.delegate_id in disabled
                or roles[limit.role_id] != set(frozen["actions"])
                or not set(frozen["assets"]) <= areas[limit.scope_id]
                or not set(frozen["people"]) - set(limit.excluded) or not complete(limit, keep)):
            close(limit, actor_id, at, "basis_lost")
            keep = []
        if limit.closed_at or lost:
            detach = delete(Candidate).where(Candidate.limit_id == limit.id)
            if keep:
                from uuid import UUID
                detach = detach.where(Candidate.user_id.in_([UUID(i) for i in lost]))
            await db.execute(detach)
        retained = {p.id for p in keep}
        lost_paths, ended = [], []
        for path in paths[limit.id]:
            if path.id not in retained:
                path.lost_at, path.live_id, path.live_asset = at, None, None
                lost_paths.append(str(path.id))
        for issue in issued[limit.id]:
            ids = set(issue.path_ids)
            if (str(issue.recipient_id) in limit.excluded
                    or not complete(limit, [p for p in keep if str(p.id) in ids])):
                close(issue, actor_id, at, "basis_lost")
                ended.append(str(issue.id))
        if lost or lost_paths or ended or limit.closed_at:
            changes[str(limit.id)] = dict(excluded=sorted(lost), paths=sorted(lost_paths),
                                          terminated=sorted(ended), closed=bool(limit.closed_at))
    await db.flush()
    return changes


async def disable_dependencies(db, actor_id, users):
    from app.services.identity import suspend_links_for_users

    await suspend_links_for_users(db, actor_id, {u.id for u in users})
    ids = {u.id for u in users if u.access_mode == "managed"}
    if not ids:
        return
    changes = await reconcile(db, actor_id, disabled=ids)
    if changes:
        revision = (await db.execute(update(AccessPolicy).where(AccessPolicy.id == 1)
                                     .values(revision=AccessPolicy.revision + 1, updated_at=now())
                                     .returning(AccessPolicy.revision))).scalar_one()
        await AuditLogger.emit(db, action="access.policy.change", user_id=actor_id, ip_address=None,
                               details={**await event_context(db, actor_id), "operation": "disable",
                                        "revision": revision, "previous_revision": revision - 1,
                                        "dependencies": changes}, commit=False, require_persistence=True)
