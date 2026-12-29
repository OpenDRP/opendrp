"""Independent, named reviews in the isolated single-installation composition."""
from datetime import datetime, timedelta
from hashlib import sha256
import hmac
import json
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.core.access import Action, action_requirements
from app.core.audit import AuditLogger
from app.core.exceptions import ConflictException
from app.models.access import (
    AccessAssignment, AccessAssetGroup, AccessAssetGroupMember, AccessDecision,
    AccessPolicy, AccessReview, AccessRole, AccessRoleAction, AccessUserGroup,
    AccessUserGroupMember, DelegatedGrant, DelegationLimit, DelegationPath, DelegationReceipt,
)
from app.models.user import User
from app.models.identity import IdentityMapping
from app.services.identity import active_memberships, configured_provider
from app.schemas.access_reviews import OpenReview, ReviewApply
from app.schemas.delegation import Withdraw
from app.services import delegation_sources as src
from app.services.access_management import _changes, _digest, _entitled, _snapshot
from app.services.access_policy import event_context, record_denial, refusal_reason, require_policy_admin
from app.services.access_portal import validate_family
from app.services.admin_invariants import active_administrators
from app.services.delegation import Delegation, _withdraw, consistent, require, visible


def stamp(value):
    return src.utc(value).isoformat() if value else None


def checksum(row):
    # Independent of session signing keys, which rotate on recovery.
    record = [str(row.id), str(row.installation_id), str(row.reviewer_id), str(row.requested_by),
              stamp(row.created_at), stamp(row.due_at), row.kind, str(row.target_id), row.version,
              row.revision, row.snapshot]
    return sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def project(accounts, enabled):
    return {uid: {"sources": user["sources"], "active": user["active"],
                  "ready": user["credential_ready"], "mode": user["mode"], "role": user["role"],
                  "actions": user["actions"] if enabled and user["credential_ready"] else {}}
            for uid, user in accounts.items()}


async def facts(db, installation, kind, identifier, accounts, at):
    """Bind sources before flattening. Never serialize a User, a secret or a finding."""
    obj = await db.get({"grant": DelegatedGrant, "limit": DelegationLimit,
                        "assignment": AccessAssignment}[kind], identifier, populate_existing=True)
    if not obj:
        return None
    conflicts = set()
    subjects = set()
    chain = {}
    if kind == "assignment":
        owner = obj.author_id or obj.created_by
        if not obj.is_active or obj.revoked_at or not owner:
            return None
        conflicts.update([owner, obj.created_by])
        role, group, scope = obj.role_id, obj.user_group_id, obj.asset_group_id
        if obj.user_id:
            subjects.add(obj.user_id)
        chain["issuer"] = str(owner)
    else:
        parent = obj if kind == "limit" else await db.get(DelegationLimit, obj.limit_id, populate_existing=True)
        if (not parent or parent.installation_id != installation or parent.closed_at or obj.closed_at
                or kind == "grant" and (obj.limit_version != parent.version or obj.delegate_id != parent.delegate_id)):
            return None
        role, group, scope = parent.role_id, parent.people_id, parent.scope_id
        conflicts.update([parent.author_id, parent.delegate_id])
        subjects.add(parent.delegate_id)
        chain = dict(limit=str(parent.id), limit_version=parent.version, issuer=str(parent.author_id),
                     delegate=str(parent.delegate_id), starts_at=stamp(parent.starts_at), ends_at=stamp(parent.ends_at),
                     ceiling=parent.max_seconds, approved=parent.snapshot, excluded=parent.excluded)
        paths = select(DelegationPath, AccessAssignment).outerjoin(
            AccessAssignment, AccessAssignment.id == DelegationPath.live_id
        ).where(DelegationPath.limit_id == parent.id).order_by(DelegationPath.id)
        if kind == "grant":
            subjects.add(obj.recipient_id)
            chain["recipient"] = str(obj.recipient_id)
            paths = paths.where(DelegationPath.id.in_([UUID(p) for p in obj.path_ids]))
        else:
            children = (await db.scalars(select(DelegatedGrant).where(
                DelegatedGrant.limit_id == identifier, DelegatedGrant.closed_at.is_(None))
                .order_by(DelegatedGrant.id))).all()
            subjects.update(child.recipient_id for child in children)
            chain["children"] = [str(child.id) for child in children]
        chain["paths"] = []
        for path, source in await db.execute(paths):
            if source:
                conflicts.update([source.created_by, source.author_id])
            chain["paths"].append(dict(id=str(path.id), source=str(path.source_id), version=path.source_version,
                                       action=path.action, asset=str(path.asset_id), lost=stamp(path.lost_at)))
    if obj.ends_at and src.utc(obj.ends_at) <= at:
        return None
    members = set()
    if group:
        members = set(await db.scalars(select(AccessUserGroupMember.user_id).where(
            AccessUserGroupMember.group_id == group)))
        if kind == "assignment":
            subjects.update(members)
            if configured_provider() is not None:
                external = active_memberships(at, installation).where(IdentityMapping.group_id == group)
                external_rows = (await db.execute(external)).all()
                if external_rows:
                    chain["external_sources"] = sorted(
                        [{"source": str(source.id), "version": source.version, "link": str(link.id),
                          "link_version": link.version, "mapping": str(mapping.id),
                          "mapping_version": mapping.version, "deadline": stamp(source.valid_until)}
                         for source, mapping, link in external_rows],
                        key=lambda source: source["source"],
                    )
                    # Pin the directory facts of the exact OIDC proof under review.
                    # A new observation cannot stand in for a reviewed membership.
                    from app.models.scim import Evidence

                    versions = {source.id: source.version for source, _, _ in external_rows}
                    evidence = await db.scalars(select(Evidence).where(
                        Evidence.membership_id.in_(versions), Evidence.valid_until > at,
                        Evidence.installation_id == installation,
                    ))
                    facts = [
                        {"id": str(e.id), "source": str(e.source_id), "generation": str(e.generation),
                         "trust_version": e.trust_version, "binding": str(e.binding_id),
                         "binding_version": e.binding_version, "period_version": e.period_version,
                         "mapping": str(e.mapping_id), "mapping_version": e.mapping_version,
                         "member": str(e.member_id), "member_version": e.member_version,
                         "membership": str(e.membership_id), "membership_version": e.membership_version,
                         "deadline": stamp(e.valid_until)}
                        for e in evidence if versions.get(e.membership_id) == e.membership_version
                    ]
                    if facts:
                        chain["directory_sources"] = sorted(facts, key=lambda item: item["id"])
                for _, _, link in external_rows:
                    if link.user_id is not None:
                        subjects.add(link.user_id)
    conflicts.update(subjects | members)
    actions = sorted(await db.scalars(select(AccessRoleAction.action).where(AccessRoleAction.role_id == role)))
    assets = sorted(str(i) for i in await db.scalars(select(AccessAssetGroupMember.asset_id).where(
        AccessAssetGroupMember.group_id == scope)))
    catalogs = {}
    for name, model, key in (("role", AccessRole, role), ("group", AccessUserGroup, group),
                             ("scope", AccessAssetGroup, scope)):
        if key:
            item = await db.get(model, key, populate_existing=True)
            if not item:
                return None
            catalogs[name] = dict(id=str(key), version=item.version, name=item.name, active=item.is_active)
    versions = {str(uid): n for uid, n in await db.execute(select(User.id, User.access_version)
                                                          .where(User.id.in_(subjects)))}
    return dict(kind=kind, target_id=str(identifier), version=obj.version, starts_at=stamp(obj.starts_at),
                ends_at=stamp(obj.ends_at), pending=bool(obj.starts_at and src.utc(obj.starts_at) > at),
                catalogs=catalogs, members=sorted(map(str, members)), assets=assets, actions=actions,
                dependencies={a: sorted(x.value for x in action_requirements(Action(a))) for a in actions},
                chain=chain, versions=versions, conflicts=sorted(str(i) for i in conflicts if i),
                subjects={uid: accounts[uid] for uid in sorted(versions)} if accounts is not None else {})


async def revoke(db, rows, actor, installation, at):
    # Close explicitly selected children first, then parents, then reconcile once.
    ended = set()
    for row in sorted(rows, key=lambda item: {"grant": 0, "limit": 1, "assignment": 2}[item.kind]):
        if row.kind == "assignment":
            obj = await db.get(AccessAssignment, row.target_id, populate_existing=True)
            consistent(obj and obj.version == row.version and obj.is_active)
            obj.is_active = False
            obj.version += 1
            obj.revoked_at = obj.updated_at = at
            obj.revoked_by = actor.id
        else:
            change = Withdraw(kind="revoke" if row.kind == "grant" else "withdraw",
                              target_id=row.target_id, version=row.version, reason="access_removed")
            info = await _withdraw(db, change, actor, installation, at, True)
            ended.update(info["terminated"])
        await db.flush()
    cascade = await src.reconcile(db, actor.id)
    for effect in cascade.values():
        ended.update(effect["terminated"])
    return {"cascade": cascade, "terminated": sorted(ended)}


class Reviews:
    def __init__(self, db, binding, license_service=None):
        self.guard = Delegation(db, binding, license_service)
        self.db, self.binding = db, binding

    async def _context(self, reduction):
        actor, installation, revision, status = await self.guard._guard(True, reduction)
        enabled = await _entitled(self.guard.license)
        return actor, installation, revision, [*status, enabled]

    async def _rows(self, actor, installation, keys=None, offset=0):
        query = (select(AccessReview, AccessDecision).outerjoin(AccessDecision)
                 .where(AccessReview.installation_id == installation, AccessReview.reviewer_id == actor.id)
                 .order_by(AccessReview.due_at, AccessReview.id).execution_options(populate_existing=True))
        if keys is None:
            query = query.offset(offset).limit(21)
        else:
            query = query.where(AccessReview.id.in_(keys))
        rows = (await self.db.execute(query)).all()
        visible(keys is None or len(rows) == len(keys))
        for row, decision in rows:
            consistent(checksum(row) == row.checksum and (not decision or decision.actor_id == actor.id))
            require(str(actor.id) not in row.snapshot["facts"]["conflicts"])
        return rows

    async def _item(self, actor, installation, revision, status, accounts, at, row, decision):
        overdue = at >= src.utc(row.due_at)
        live = await facts(self.db, installation, row.kind, row.target_id, accounts, at)
        if live:
            require(str(actor.id) not in live["conflicts"])
        current = dict(facts=live, license=status, reviewer_version=actor.access_version, revision=revision)
        changed = [key for key in current if current[key] != row.snapshot[key]]
        state = "completed" if decision else "stale" if changed else "overdue" if overdue else "pending"
        return dict(id=str(row.id), target_id=str(row.target_id), kind=row.kind, version=row.version,
                    due_at=stamp(row.due_at), created_at=stamp(row.created_at), revision=row.revision,
                    state=state, overdue=overdue and not decision, snapshot=row.snapshot,
                    changes=changed, current=current if changed else None,
                    can_keep=not decision and not changed and status[-1],
                    can_revoke=not decision and not changed,
                    result=decision.evidence if decision else None)

    async def listing(self, offset=0):
        actor, installation, revision, status = await self._context(True)
        rows = await self._rows(actor, installation, offset=offset)
        accounts = project(await _snapshot(self.db), status[-1]) if rows else {}
        at = src.now()
        items = [await self._item(actor, installation, revision, status, accounts, at, row, decision)
                 for row, decision in rows[:20]]
        return dict(revision=revision, items=items, has_more=len(rows) > 20)

    async def options(self, kind, offset=0):
        _, installation, revision, status = await self._context(True)
        admins = await self.db.scalars(active_administrators().where(
            User.local_recovery_ready.is_(True), User.must_change_password.is_(False),
            User.must_enrol_mfa.is_(False)).order_by(User.id).limit(100))
        people = [dict(id=str(u.id), label=u.full_name or str(u.id)) for u in admins
                  if not src.mfa_required_by_policy(u.role, u.totp_enabled_at)]
        at = src.now()
        model = {"assignment": AccessAssignment, "grant": DelegatedGrant, "limit": DelegationLimit}[kind]
        query = select(model.id).where(model.ends_at.is_(None) | (model.ends_at > at))
        if model is AccessAssignment:
            query = query.where(model.is_active.is_(True))
        elif model is DelegatedGrant:
            query = query.join(DelegationLimit).where(model.closed_at.is_(None),
                                                       DelegationLimit.installation_id == installation)
        else:
            query = query.where(model.installation_id == installation, model.closed_at.is_(None))
        ids = (await self.db.scalars(query.order_by(model.id).offset(offset).limit(21))).all()
        items = []
        for identifier in ids[:20]:
            info = await facts(self.db, installation, kind, identifier, None, at)
            if info:
                items.append(dict(id=str(identifier), version=info["version"],
                                  label=" · ".join(v["name"] for v in info["catalogs"].values()),
                                  reviewers=[p for p in people if p["id"] not in info["conflicts"]]))
        return dict(revision=revision, items=items, has_more=len(ids) > 20, enabled=status[-1])

    async def decide(self, request, *, receipt_token=None):
        db = self.db
        if db.new or db.deleted or db.dirty or db.in_nested_transaction():
            raise RuntimeError("Reviews require a clean transaction")
        try:
            return await self._execute(request, receipt_token)
        except HTTPException as exc:
            await db.rollback()
            await record_denial(db, self.binding.user_id, "review." + request.change.kind,
                                self.binding.user_id, refusal_reason(exc), method=self.binding.method)
            raise
        except IntegrityError:
            raise ConflictException("access_constraint_conflict") from None
        finally:
            await db.rollback()

    async def _execute(self, request, receipt_token):
        db, change = self.db, request.change
        applying = isinstance(request, ReviewApply)
        opening = isinstance(change, OpenReview)
        actor, installation, revision, status = await self._context(change.kind == "revoke")
        op = "review." + change.kind
        at = src.now()
        if applying:
            key = dict(installation_id=installation, actor_id=actor.id, operation=op, request_id=request.request_id)
            fingerprint = _digest(request.model_dump(mode="json"))
            receipt = await db.get(DelegationReceipt, key)
            if receipt:
                consistent(hmac.compare_digest(fingerprint, receipt.fingerprint))
                if not opening:
                    await self._rows(actor, installation, change.reviews)
                return {"target_id": receipt.target_id, "revision": receipt.revision}

        consistent(revision == request.revision)
        confirmed = None
        if applying:
            from app.services.session_receipts import AdministrativeEffect

            confirmed = await AdministrativeEffect(self.binding, "review", request, receipt_token).authorize(db, actor, revision)
        deadline = request.valid_until if applying else at + timedelta(minutes=3)
        consistent(at < deadline <= at + timedelta(minutes=3))
        raw = await _snapshot(db)
        accounts = project(raw, status[-1])
        rows = []
        trial = await db.begin_nested()
        if opening:
            reviewer = await require_policy_admin(db, change.reviewer_id)
            require(reviewer.local_recovery_ready)
            consistent(change.due_at > at)
            subject = await facts(db, installation, change.target, change.target_id, accounts, at)
            visible(subject)
            require(str(reviewer.id) not in subject["conflicts"])
            snapshot = dict(facts=subject, license=status, reviewer_version=reviewer.access_version, revision=revision)
            effect = {"target_id": str(change.target_id), "version": subject["version"],
                      "reviewer_id": str(reviewer.id), "snapshot_hash": _digest(snapshot)}
            targets = [str(change.target_id)]
            boundaries = [change.due_at]
        else:
            records = await self._rows(actor, installation, change.reviews)
            for row, decision in records:
                consistent(not decision)
                entry = await self._item(actor, installation, revision, status, accounts, at, row, decision)
                consistent(entry["can_" + change.kind])
                rows.append(row)
            targets = [str(row.target_id) for row in rows]
            consistent(len(set(targets)) == len(targets))
            boundaries = [src.utc(row.due_at) for row in rows]
            effect = {"targets": targets, "versions": [row.version for row in rows],
                      "snapshots": [row.checksum for row in rows],
                      "overdue": [str(row.id) for row in rows if src.utc(row.due_at) <= at]}
            if change.kind == "revoke":
                effect.update(await revoke(db, rows, actor, installation, at))
                changes = _changes(raw, await _snapshot(db))
                consistent(not any(item["added"] or item["global_added"] for item in changes.values()))
                effect["affected"] = changes
            else:
                effect["unchanged"] = rows[0].snapshot["facts"]["subjects"]

        # The clock can cross a source boundary without a revision increment.
        for account in accounts.values():
            for source in account["sources"].values():
                for field in ("starts_at", "ends_at"):
                    if source.get(field):
                        boundaries.append(datetime.fromisoformat(source[field]))
        for checked in ([subject] if opening else [item.snapshot["facts"] for item in rows]):
            for info in (checked, checked["chain"]):
                for field in ("starts_at", "ends_at"):
                    if info.get(field):
                        boundaries.append(datetime.fromisoformat(info[field]))
        deadline = min([deadline] + [date for date in boundaries if date > at])
        command = change.model_dump(mode="json")
        digest = _digest(dict(format=1, operation=op, actor=str(actor.id), family=str(self.binding.family_id),
                              installation=str(installation), revision=revision, license=status, command=command,
                              deadline=stamp(deadline), effect=effect))
        consistent(src.now() < deadline)
        if not applying:
            await trial.rollback()
            return dict(revision=revision, change=command, preview_digest=digest, valid_until=deadline, effect=effect)
        consistent(hmac.compare_digest(digest, request.preview_digest))
        await trial.commit()
        new = revision
        if change.kind == "revoke":
            new = await db.scalar(update(AccessPolicy).where(
                AccessPolicy.id == 1, AccessPolicy.revision == revision
            ).values(revision=revision + 1, updated_at=at).returning(AccessPolicy.revision))
            consistent(new == revision + 1)
        if opening:
            row = AccessReview(id=uuid4(), installation_id=installation, reviewer_id=reviewer.id,
                               requested_by=actor.id, created_at=at, due_at=change.due_at, kind=change.target,
                               target_id=change.target_id, revision=revision, version=subject["version"],
                               snapshot=snapshot)
            row.checksum = checksum(row)
            db.add(row)
            rows.append(row)
        else:
            for item in rows:
                evidence = dict(target_id=str(item.target_id), review_id=str(item.id), version=item.version,
                                checksum=item.checksum, actor=str(actor.id), request=str(request.request_id),
                                decision=change.kind, reason=change.reason, at=stamp(at), previous_revision=revision,
                                revision=new, effect=effect)
                db.add(AccessDecision(review_id=item.id, actor_id=actor.id, request_id=request.request_id,
                                      decision=change.kind, decided_at=at, reason=change.reason,
                                      revision=new, evidence=evidence))
        target = rows[0].id
        audit = dict(reviews=[str(item.id) for item in rows], targets=targets,
                     versions=[item.version for item in rows], terminated=effect.get("terminated", []),
                     reviewer=str(rows[0].reviewer_id), reason=getattr(change, "reason", "requested"))
        db.add(DelegationReceipt(**key, fingerprint=fingerprint, target_id=target, revision=new,
                                 decided_at=at, evidence=audit))
        await db.flush()
        await AuditLogger.emit(
            db, action="access.policy.change" if new != revision else "access.review",
            user_id=actor.id, ip_address=None, require_persistence=True, commit=False,
            details={**await event_context(db, actor.id), **audit, "method": self.binding.method,
                     "operation": op, "target_id": str(target), "previous_revision": revision,
                     "revision": new, "decision": str(request.request_id), "result": "applied"})
        await validate_family(db, actor, self.binding)
        consistent((await self.guard.license.status())["state"] == status[1] and src.now() < deadline)
        from app.services.session_receipts import require_confirmation_current

        require_confirmation_current(confirmed)
        await db.commit()
        return {"target_id": target, "revision": new}
