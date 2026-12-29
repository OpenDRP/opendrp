"""Narrow writer for temporary, single-hop decisions in the closed composition."""
from datetime import timedelta
import hmac
from uuid import UUID, uuid4, uuid5

from fastapi import HTTPException
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.licensing.service import LicenseService
from app.models.access import (
    AccessAssignment, AccessPolicy, AccessAssetGroup, AccessAssetGroupMember, AccessRole,
    AccessRoleAction, AccessUserGroup, AccessUserGroupMember, DelegatedGrant,
    DelegationCandidate, DelegationLimit, DelegationPath, DelegationReceipt,
)
from app.models.user import User
from app.schemas.delegation import Apply, Approve, Issue, Withdraw
from app.services import delegation_sources as src
from app.services.access_management import _digest, _entitled, _snapshot, _changes
from app.services.access_policy import event_context, record_denial, refusal_reason, require_policy_admin
from app.services.access_portal import current_policy, inventory, validate_family
from app.services.admin_invariants import LastActiveAdminError, ensure_admins_after_removal, lock_active_admin_set


def require(value):
    if not value:
        raise ForbiddenException("access_delegation_forbidden")


def visible(value):
    if not value:
        raise NotFoundException("access_object_not_found")


def consistent(value):
    if not value:
        raise ConflictException("access_preview_changed")


def within(limit, at):
    return not limit.closed_at and src.utc(limit.starts_at) <= at < src.utc(limit.ends_at)


async def _approved(db, change, target, actor, installation, revision, at):
    require(change.delegate_id != actor.id)
    consistent(change.starts_at > at)
    require((change.ends_at - change.starts_at).total_seconds() >= change.max_seconds)
    delegate = await db.get(User, change.delegate_id, populate_existing=True)
    require(src.ready(delegate))
    role = await db.get(AccessRole, change.role_id)
    group = await db.get(AccessUserGroup, change.people_id)
    area = await db.get(AccessAssetGroup, change.scope_id)
    visible(role and role.is_active and group and group.is_active and area and area.is_active)
    actions = sorted(await db.scalars(select(AccessRoleAction.action).where(AccessRoleAction.role_id == role.id)))
    require(src.valid_actions(actions))
    candidates = await db.scalars(select(User).join(AccessUserGroupMember).where(
        AccessUserGroupMember.group_id == group.id, User.id != delegate.id).limit(1001))
    candidates = candidates.all()
    require(len(candidates) <= 1000)
    people = sorted(str(u.id) for u in candidates if src.ready(u))
    assets = sorted(await db.scalars(select(AccessAssetGroupMember.asset_id).where(
        AccessAssetGroupMember.group_id == area.id).limit(1001)))
    require(0 < len(people) <= 1000 and 0 < len(assets) <= 1000)
    overlap = select(DelegationLimit.id).where(
        DelegationLimit.installation_id == installation, DelegationLimit.delegate_id == delegate.id,
        DelegationLimit.role_id == role.id, DelegationLimit.people_id == group.id,
        DelegationLimit.scope_id == area.id, DelegationLimit.closed_at.is_(None),
        DelegationLimit.starts_at < change.ends_at, DelegationLimit.ends_at > change.starts_at)
    consistent(not await db.scalar(overlap.limit(1)))
    limit = DelegationLimit(id=target, installation_id=installation, author_id=actor.id, version=revision,
                            **change.model_dump(exclude={"kind"}), snapshot={
                                "people": people, "assets": list(map(str, assets)), "actions": actions,
                                "role_version": role.version, "people_version": group.version,
                                "scope_version": area.version})
    query = src.base_rows(delegate.id, at).add_columns(
        AccessAssignment.id, AccessAssignment.version, AccessAssignment.user_group_id
    ).where(AccessRoleAction.action.in_(actions), AccessAssetGroupMember.asset_id.in_(assets),
            (AccessAssignment.ends_at.is_(None) | (AccessAssignment.ends_at > change.starts_at))).limit(10001)
    paths = [DelegationPath(id=uuid5(target, f"{source}:{version}:{asset}:{action}"),
                            limit_id=target, action=action, asset_id=asset, live_asset=asset,
                            source_id=source, live_id=source, source_version=version, member_group=member)
             for action, asset, source, version, member in await db.execute(query)]
    require(len(paths) <= 10000 and src.complete(limit, paths))
    db.add(limit)
    await db.flush()
    db.add_all(DelegationCandidate(limit_id=target, user_id=UUID(uid), delegate_id=delegate.id,
                                   role_id=role.id, people_id=group.id, scope_id=area.id) for uid in people)
    db.add_all(paths)
    return {"limit": str(target), "version": revision, "snapshot": limit.snapshot, "sources": sorted({str(p.source_id) for p in paths}),
            "paths": sorted(str(p.id) for p in paths),
            "remaining": (await inventory(db)).model_dump(mode="json")}


async def _candidates(db, limit, recipient=None, offset=0):
    ids = [UUID(value) for value in limit.snapshot["people"] if value not in limit.excluded]
    stmt = (select(User).join(AccessUserGroupMember)
            .join(DelegationCandidate, DelegationCandidate.user_id == User.id).where(
        DelegationCandidate.limit_id == limit.id, DelegationCandidate.delegate_id == limit.delegate_id,
        DelegationCandidate.role_id == limit.role_id, DelegationCandidate.scope_id == limit.scope_id,
        DelegationCandidate.people_id == limit.people_id,
        AccessUserGroupMember.group_id == limit.people_id, User.id.in_(ids),
        User.id != limit.delegate_id, User.is_active.is_(True), User.access_mode == "managed",
        User.role != "admin").order_by(User.id))
    if recipient is not None:
        stmt = stmt.where(User.id == recipient)
    people = await db.scalars(stmt.offset(offset).limit(51).execution_options(populate_existing=True))
    return [{"id": str(u.id), "label": f"{u.full_name or 'Employee'} · {str(u.id)[:8]}"}
            for u in people if src.ready(u)]


async def _available(db, limit, actor_id, installation, at, end=None):
    visible(limit and limit.installation_id == installation and limit.delegate_id == actor_id)
    visible(within(limit, at))
    active = await src.available_paths(db, [limit], at)
    paths = [p for p, until in active.get(limit.id, ())
             if until is None or end is None or src.utc(until) >= end]
    visible(src.complete(limit, paths))
    return paths


async def _issued(db, change, target, actor, installation, revision, at):
    limit = await db.get(DelegationLimit, change.limit_id, populate_existing=True)
    paths = await _available(db, limit, actor.id, installation, at, change.ends_at)
    start = change.starts_at or at
    consistent((change.starts_at is None or start > at) and start < change.ends_at)
    require(change.ends_at <= src.utc(limit.ends_at)
            and (change.ends_at - start).total_seconds() <= limit.max_seconds)
    visible(change.recipient_id != actor.id and await _candidates(db, limit, change.recipient_id))
    overlap = select(DelegatedGrant.id).where(
        DelegatedGrant.limit_id == limit.id, DelegatedGrant.recipient_id == change.recipient_id,
        DelegatedGrant.closed_at.is_(None), DelegatedGrant.starts_at < change.ends_at,
        DelegatedGrant.ends_at > start)
    consistent(not await db.scalar(overlap.limit(1)))
    path_ids = sorted(str(p.id) for p in paths)
    db.add(DelegatedGrant(id=target, version=revision, limit_version=limit.version, delegate_id=actor.id,
                          path_ids=path_ids, issued_at=at, starts_at=start,
                          **change.model_dump(exclude={"kind", "starts_at"})))
    return {"limit": str(limit.id), "version": limit.version, "paths": path_ids}


async def _withdraw(db, change, actor, installation, at, local):
    grant = None
    if change.kind == "revoke":
        grant = await db.get(DelegatedGrant, change.target_id, populate_existing=True)
        visible(grant and not grant.closed_at and (local or grant.delegate_id == actor.id))
    limit = await db.get(DelegationLimit, grant.limit_id if grant else change.target_id, populate_existing=True)
    visible(limit and not limit.closed_at and limit.installation_id == installation)
    if not local:
        visible(grant and within(limit, at) and limit.delegate_id == actor.id)
    consistent(change.version == (grant or limit).version)
    if grant:
        rows = [grant]
    else:
        src.close(limit, actor.id, at, change.reason)
        await db.execute(delete(DelegationCandidate).where(DelegationCandidate.limit_id == limit.id))
        await db.execute(update(DelegationPath).where(
            DelegationPath.limit_id == limit.id, DelegationPath.lost_at.is_(None)
        ).values(lost_at=at, live_id=None, live_asset=None))
        rows = list(await db.scalars(select(DelegatedGrant).where(
            DelegatedGrant.limit_id == limit.id, DelegatedGrant.closed_at.is_(None))))
    for row in rows:
        src.close(row, actor.id, at, change.reason)
    return {"limit": str(limit.id), "version": limit.version, "terminated": sorted(str(g.id) for g in rows)}


class Delegation:
    """No generic mutation callback. Actor and installation come from trusted state."""

    def __init__(self, db, binding, license_service=None):
        self.db = db
        self.binding = binding
        self.license = license_service or LicenseService(db)
        if self.license.db is not db:
            raise ValueError("Transaction mismatch")

    async def _guard(self, local, reduction=False):
        db = self.db
        require(not settings.DEMO_MODE and self.binding.method in ("password", "oidc"))
        await lock_active_admin_set(db)
        policy = await current_policy(db)
        if local:
            actor = await require_policy_admin(db, self.binding.user_id)
            require(self.binding.method == "password" and actor.local_recovery_ready)
            try:
                await ensure_admins_after_removal(db, set(), require_recovery=True)
            except LastActiveAdminError:
                raise ConflictException("access_recovery_admin_required") from None
        else:
            actor = await db.get(User, self.binding.user_id, populate_existing=True)
            require(src.ready(actor))
        await validate_family(db, actor, self.binding)
        row = await self.license.row(lock=True)
        status = await self.license.status()
        if not (local and reduction):
            require(await _entitled(self.license))
        return actor, UUID(row.deployment_id), policy.revision, [row.version, status["state"]]

    async def listing(self, kind, *, offset=0, limit_id=None):
        db = self.db
        local = kind in ("limits", "history")
        actor, installation, revision, _ = await self._guard(local, True)
        at = src.now()
        more = False
        if kind == "candidates":
            limit = await db.get(DelegationLimit, limit_id, populate_existing=True)
            await _available(db, limit, actor.id, installation, at)
            items = await _candidates(db, limit, offset=offset)
        elif kind in ("issued", "history"):
            query = (select(DelegatedGrant).join(DelegationLimit)
                     .where(DelegationLimit.installation_id == installation)
                     .order_by(DelegatedGrant.id).offset(offset).limit(51))
            if not local:
                query = query.where(DelegatedGrant.delegate_id == actor.id, DelegationLimit.delegate_id == actor.id,
                                    DelegationLimit.closed_at.is_(None), DelegationLimit.starts_at <= at,
                                    DelegationLimit.ends_at > at)
            items = [self._row(g, at) for g in await db.scalars(query)]
        else:
            query = (select(DelegationLimit, AccessRole.name, AccessAssetGroup.name)
                     .outerjoin(AccessRole, AccessRole.id == DelegationLimit.role_id)
                     .outerjoin(AccessAssetGroup, AccessAssetGroup.id == DelegationLimit.scope_id)
                     .where(DelegationLimit.installation_id == installation))
            if not local:
                query = query.where(DelegationLimit.delegate_id == actor.id, DelegationLimit.closed_at.is_(None),
                                    DelegationLimit.starts_at <= at, DelegationLimit.ends_at > at)
            rows = (await db.execute(query.order_by(DelegationLimit.id).offset(offset).limit(51))).all()
            more = len(rows) > 50
            allowed = await src.available_paths(db, [row[0] for row in rows[:50]], at)
            items = []
            for limit, role, area in rows[:50]:
                if not local and limit.id not in allowed:
                    continue
                entry = dict(id=limit.id, version=limit.version, starts_at=limit.starts_at,
                             ends_at=limit.ends_at, max_seconds=limit.max_seconds,
                             actions=limit.snapshot["actions"], role=role or "Retired",
                             area=area or "Retired", usable=limit.id in allowed, closed=bool(limit.closed_at))
                if local:
                    entry.update(delegate_id=limit.delegate_id, people_id=limit.people_id, basis=limit.basis)
                items.append(entry)
        if not local:
            require(await _entitled(self.license))
            if kind == "candidates":
                visible(within(limit, src.now()))
            elif kind == "me":
                consistent(all(src.utc(item["ends_at"]) > src.now() for item in items))
        return {"revision": revision, "items": items[:50], "has_more": more or len(items) > 50}

    @staticmethod
    def _row(g, at):
        return dict(id=g.id, limit_id=g.limit_id, recipient_id=g.recipient_id, version=g.version,
                    starts_at=g.starts_at, ends_at=g.ends_at, state=(
                        "closed" if g.closed_at else "expired" if src.utc(g.ends_at) <= at
                        else "pending" if src.utc(g.starts_at) > at else "active"))

    async def decide(self, request, *, local, receipt_token=None):
        db = self.db
        if db.new or db.deleted or db.dirty or db.in_nested_transaction():
            raise RuntimeError("Delegation needs a clean transaction")
        try:
            return await self._execute(request, local, receipt_token)
        except HTTPException as exc:
            await db.rollback()
            await record_denial(db, self.binding.user_id, "delegation." + request.change.kind,
                                getattr(request.change, "target_id", self.binding.user_id),
                                refusal_reason(exc), method=self.binding.method)
            raise
        except IntegrityError:
            raise ConflictException("access_constraint_conflict") from None
        finally:
            await db.rollback()

    async def _execute(self, request, local, receipt_token):
        db, change = self.db, request.change
        applying = isinstance(request, Apply)
        reduction = isinstance(change, Withdraw)
        require(change.kind in ({"approve", "withdraw", "revoke"} if local else {"issue", "revoke"}))
        actor, installation, revision, status = await self._guard(local, reduction)
        at = src.now()
        op = "delegation." + change.kind
        if applying:
            key = dict(installation_id=installation, actor_id=actor.id, operation=op, request_id=request.request_id)
            fingerprint = _digest(request.model_dump(mode="json"))
            prior = await db.get(DelegationReceipt, key)
            if prior:
                consistent(hmac.compare_digest(prior.fingerprint, fingerprint))
                if not local:
                    old = await db.get(DelegatedGrant, prior.target_id)
                    visible(old and old.delegate_id == actor.id)
                    parent = await db.get(DelegationLimit, old.limit_id)
                    visible(parent and within(parent, at))
                return {"target_id": prior.target_id, "revision": prior.revision}
        consistent(request.revision == revision)
        confirmed = None
        if applying:
            from app.services.session_receipts import AdministrativeEffect

            operation = "delegation-limit" if local else "delegation-grant"
            confirmed = await AdministrativeEffect(self.binding, operation, request, receipt_token).authorize(db, actor, revision)
        target = change.target_id if reduction else request.target_id if applying else uuid4()
        deadline = src.utc(request.valid_until) if applying else at + timedelta(minutes=3)
        if not reduction:
            deadline = min(deadline, change.starts_at or change.ends_at)
        elif not local:
            existing = await db.get(DelegatedGrant, target, populate_existing=True)
            visible(existing and existing.delegate_id == actor.id)
            deadline = min(deadline, src.utc(existing.ends_at))
        consistent(at < deadline and (not applying or request.target_id == target))
        before = await _snapshot(db) if local else {}
        trial = await db.begin_nested()
        if isinstance(change, Approve):
            effect = await _approved(db, change, target, actor, installation, revision + 1, at)
        elif isinstance(change, Issue):
            effect = await _issued(db, change, target, actor, installation, revision + 1, at)
        else:
            effect = await _withdraw(db, change, actor, installation, at, local)
        await db.flush()
        if local:
            effect["affected"] = _changes(before, await _snapshot(db))
        command = request.change.model_dump(mode="json")
        digest = _digest({"format": 1, "operation": op, "actor": str(actor.id), "local": local,
                          "family": str(self.binding.family_id), "installation": str(installation),
                          "revision": revision, "target": str(target), "license": status,
                          "deadline": deadline.isoformat(), "command": command, "effect": effect})
        if not applying:
            await trial.rollback()
            return {"revision": revision, "change": command, "target_id": target,
                    "preview_digest": digest, "valid_until": deadline,
                    "effect": effect if local else {"own_only": True}}
        consistent(hmac.compare_digest(digest, request.preview_digest))
        await trial.commit()
        if isinstance(change, Issue):
            from app.services.session_policies import enforce_transition_expansion

            await enforce_transition_expansion(db, {change.recipient_id}, actor_id=actor.id, at=src.now())
        new = await db.scalar(update(AccessPolicy).where(
            AccessPolicy.id == 1, AccessPolicy.revision == revision
        ).values(revision=revision + 1, updated_at=at).returning(AccessPolicy.revision))
        consistent(new == revision + 1)
        db.add(DelegationReceipt(**key, fingerprint=fingerprint, target_id=target, revision=new,
                                 decided_at=at, evidence={"command": command, "limit": effect.get("limit"),
                                                         "paths": effect.get("paths", [])}))
        await db.flush()
        await AuditLogger.emit(
            db, action="access.policy.change", user_id=actor.id, ip_address=None,
            details={**await event_context(db, actor.id), "method": self.binding.method,
                     "operation": op, "target_id": str(target), "previous_revision": revision,
                     "revision": new, "reason": command.get("reason", "approved"), "result": "applied",
                     "recipient_id": command.get("recipient_id"), "limit": effect.get("limit"),
                     "starts_at": command.get("starts_at") or (at.isoformat() if not reduction else None),
                     "ends_at": command.get("ends_at"), "limit_version": effect.get("version"),
                     "decision": str(request.request_id), "terminated": effect.get("terminated", [])},
            require_persistence=True, commit=False)
        await validate_family(db, actor, self.binding)
        if not (local and reduction):
            require(await _entitled(self.license))
        consistent((await self.license.status())["state"] == status[1] and src.now() < deadline)
        from app.services.session_receipts import require_confirmation_current

        require_confirmation_current(confirmed)
        await db.commit()
        return {"revision": new, "target_id": target}
