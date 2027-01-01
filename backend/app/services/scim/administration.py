"""Recovery administrator operations, evaluated inside the policy transaction."""

from datetime import timedelta
import hmac
import secrets
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException
from app.models.access import AccessPolicy
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership
from app.models.scim import (
    Binding,
    Change,
    Credential,
    Group,
    Incident,
    Mapping,
    Member,
    Period,
    Person,
    Source,
)
from app.models.session_policy import FamilyAssurance
from app.models.user import User
from app.services.access_sessions import SessionBinding
from app.services.identity import configured_provider, installation, utc
from app.services.identity_admin import IdentityAdministration
from app.services.scim.common import (
    audit,
    digest,
    endpoint,
    fields,
    licensed,
    locked,
    mac,
    now,
    record,
    touch,
    verifier,
)
from app.services.scim.lifecycle import bindings, quarantine, stop_many, withdraw
from app.services.scim.reconciliation import Fragment, compare
from app.services.scim.protocol import Doc, Error
from app.services.session_receipts import administrative_target, consume_receipt, receipt_still_current


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[
        "configure",
        "enable",
        "issue",
        "rotate",
        "revoke",
        "map",
        "unmap",
        "admit",
        "preapprove",
        "disable",
        "resume",
        "approve_edge",
        "isolate",
        "reconcile",
        "resolve",
        "retire",
    ]
    revision: int = Field(ge=1)
    source: UUID | None = None
    targets: list[UUID] = Field(default_factory=list, max_length=100)
    linked: UUID | None = None
    name: str = Field(default="", max_length=128)
    profile: Literal["entra", "entra-array", "okta", "standard"] = "standard"
    organization: str = Field(default="", max_length=128)
    automatic: bool = False
    owner: bool = False
    scopes: str = Field(default="DUWGHX", pattern="^[DUWGHX]{1,6}$")
    days: int = Field(default=90, ge=1, le=180)
    reference: str = Field(default="", max_length=100, pattern="^[a-zA-Z0-9_-]*$")
    fragment: Fragment | None = None
    expected: str = Field(default="", max_length=64)


class Apply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: Command
    deadline: int
    preview_digest: str = Field(pattern="^[a-f0-9]{64}$")
    request_id: UUID


def check(condition: object) -> None:
    if not condition:
        raise ConflictException("scim_state_conflict")


def registry(s: Source) -> Doc:
    return dict(
        id=str(s.id),
        name=s.name,
        state=s.state,
        version=s.version,
        profile=s.profile,
        organization=s.org,
        last_success=s.last_success,
        generation=str(s.generation),
        sequence=s.sequence,
        reconciled=s.reconciled_at,
    )


class Administration:
    def __init__(self, db: AsyncSession, binding: SessionBinding):
        self.db, self.session = db, binding
        self.identity = IdentityAdministration(db, binding)

    async def listing(self, source_id: UUID | None, offset: int = 0) -> Doc:
        actor = await self.identity._actor(recovery=True)
        iid = UUID((await installation(self.db)).deployment_id)
        available = await licensed(self.db, iid)
        sources = list(
            await self.db.scalars(
                select(Source).where(Source.installation_id == iid).order_by(Source.id).limit(101)
            )
        )
        result: Doc = dict(
            revision=await self.db.scalar(select(AccessPolicy.revision)),
            available=available,
            sources=[registry(s) for s in sources],
        )
        source = next((s for s in sources if s.id == source_id), None)
        if source:
            result["credentials"] = [
                dict(
                    id=c.id,
                    key=c.key_id,
                    scopes=c.scopes,
                    expires=c.ends_at,
                    revoked=c.revoked_at,
                    last_used=c.last_used,
                )
                for c in await self.db.scalars(
                    select(Credential)
                    .where(Credential.source_id == source.id)
                    .order_by(Credential.created_at.desc())
                    .limit(100)
                )
            ]
            result["incidents"] = [
                dict(id=i.id, reason=i.reason, affected=len(i.targets), state=i.state, threshold=i.threshold)
                for i in await self.db.scalars(
                    select(Incident)
                    .where(Incident.source_id == source.id, Incident.state == "open")
                    .limit(100)
                )
            ]
            result["history"] = [
                dict(
                    id=c.id,
                    operation=c.operation,
                    outcome=c.outcome,
                    revision=c.revision,
                    reference=c.correlation,
                    at=c.created_at,
                )
                for c in await self.db.scalars(
                    select(Change)
                    .where(Change.source_id == source.id)
                    .order_by(Change.sequence.desc())
                    .offset(offset)
                    .limit(100)
                )
            ]
            if available:
                result["people"] = [
                    dict(
                        id=p.id,
                        name=p.user_name,
                        active=p.active,
                        state=period.state,
                        mode=b.mode,
                        admission=b.admission,
                        link=b.link_id,
                    )
                    for p, period, b in await self.db.execute(
                        select(Person, Period, Binding)
                        .join(Period, Period.person_id == Person.id)
                        .join(Binding, Binding.period_id == Period.id)
                        .where(Person.source_id == source.id)
                        .order_by(Person.id)
                        .offset(offset)
                        .limit(100)
                    )
                ]
                result["edges"] = [
                    dict(id=e.id, person=e.person_id, group=e.group_id, state=e.state)
                    for e in await self.db.scalars(
                        select(Member)
                        .where(Member.source_id == source.id, Member.state == "requested")
                        .order_by(Member.id)
                        .offset(offset)
                        .limit(100)
                    )
                ]
                result["groups"] = [
                    dict(id=g.id, name=g.display_name, version=g.version)
                    for g in await self.db.scalars(
                        select(Group)
                        .where(Group.source_id == source.id, Group.deleted_at.is_(None))
                        .order_by(Group.id)
                        .offset(offset)
                        .limit(100)
                    )
                ]
                result["mappings"] = [
                    dict(id=m.id, group=m.group_id, target=m.identity_mapping_id, state=m.state)
                    for m in await self.db.scalars(
                        select(Mapping)
                        .where(Mapping.source_id == source.id)
                        .order_by(Mapping.id)
                        .offset(offset)
                        .limit(100)
                    )
                ]
        await audit(self.db, "admin.view", uuid4().hex, "ok", actor.id)
        await self.db.commit()
        return result

    async def start(self, c: Command) -> tuple[User, AccessPolicy, UUID, Source | None]:
        actor = await self.identity._actor(recovery=True)
        policy = await locked(self.db)
        iid = UUID((await installation(self.db)).deployment_id)
        s = (
            await self.db.get(Source, c.source, with_for_update=True, populate_existing=True)
            if c.source
            else None
        )
        if c.action not in ("disable", "isolate", "revoke", "retire", "unmap"):
            endpoint()
            if (
                not await licensed(self.db, iid)
                or not policy.protected_enrollment
                or not configured_provider()
            ):
                raise ForbiddenException("scim_unavailable")
        check(
            c.action == "configure"
            and not c.source
            or c.action != "configure"
            and s
            and s.installation_id == iid
        )
        if s and c.action not in ("disable", "isolate", "revoke", "retire", "unmap"):
            check(s.provider_key == configured_provider())
        check(len(c.targets) == len(set(c.targets)))
        return actor, policy, iid, s

    def preview_data(self, c: Command, s: Source | None, iid: UUID, deadline: int) -> Doc:
        raw = c.model_dump(mode="json")
        context = [
            str(iid),
            str(self.session.user_id),
            str(self.session.family_id),
            self.session.version,
            s.version if s else None,
            configured_provider(),
            deadline,
            raw,
        ]
        return dict(
            deadline=deadline,
            preview_digest=mac(context),
            revision=c.revision,
            targets=raw["targets"],
            action=c.action,
            scope=s.name if s else c.name,
            lifecycle_owner=c.owner,
            will_revoke=c.action in {"retire", "isolate", "disable", "unmap"},
        )

    async def preview(self, c: Command) -> Doc:
        actor, policy, iid, s = await self.start(c)
        check(policy.revision == c.revision)
        result = self.preview_data(c, s, iid, int(now().timestamp()) + 300)
        savepoint = await self.db.begin_nested()
        try:
            _, _, affected = await self.execute(c, actor, iid, s, preview=True)
            await self.db.flush()
            result["affected"] = affected
        finally:
            await savepoint.rollback()
        await audit(self.db, "admin.preview", uuid4().hex, "ok", self.session.user_id, revision=c.revision)
        await self.db.commit()
        return result

    async def apply(self, request: Apply, token: str | None) -> Doc:
        c = request.command
        actor, policy, iid, s = await self.start(c)
        op = "admin-" + request.request_id.hex
        fingerprint = digest(request.model_dump(mode="json"))
        previous = await self.db.scalar(
            select(Change).where(Change.operation_id == op, Change.installation_id == iid)
        )
        if previous:
            check(previous.actor_id == actor.id and previous.digest == fingerprint)
            await audit(self.db, "admin.replay", op, "unchanged", actor.id)
            await self.db.commit()
            return dict(source=str(previous.source_id), revision=previous.revision, replay=True)
        check(
            c.revision == policy.revision
            and now().timestamp() < request.deadline
            and hmac.compare_digest(
                self.preview_data(c, s, iid, request.deadline)["preview_digest"], request.preview_digest
            )
        )
        family = await self.db.get(
            FamilyAssurance, self.session.family_id, with_for_update=True, populate_existing=True
        )
        if not family or family.installation_id != iid or family.access_version != actor.access_version:
            raise ForbiddenException("reauthentication_required")
        receipt = await consume_receipt(
            self.db,
            row=family,
            user_id=actor.id,
            purpose="identity",
            target_hash=administrative_target("scim", request),
            revision=c.revision,
            token=token,
            at=now(),
        )
        source, secret, affected = await self.execute(c, actor, iid, s)
        await record(
            self.db,
            policy,
            source,
            "admin." + c.action,
            c.targets[0] if c.targets else None,
            fingerprint,
            op,
            "changed",
            {"affected": affected},
            actor=actor.id,
            op_id=op,
        )
        await self.db.flush()
        await self.identity._actor(recovery=True)
        if not receipt_still_current(receipt, family, now()) or now().timestamp() >= request.deadline:
            raise ForbiddenException("reauthentication_required")
        if c.action not in ("disable", "isolate", "revoke", "retire", "unmap") and not await licensed(
            self.db, iid
        ):
            raise ForbiddenException("scim_unavailable")
        await self.db.commit()
        return dict(source=str(source.id), revision=policy.revision, secret=secret)

    async def execute(
        self, c: Command, actor: User, iid: UUID, s: Source | None, *, preview: bool = False
    ) -> tuple[Source, str | None, int]:
        at = now()
        action, db = c.action, self.db
        secret = None
        affected = len(c.targets)
        if s is None:
            check(c.name.strip() and c.organization.strip() and not c.targets)
            if c.automatic:
                check(c.profile == "entra" and len(c.organization) == 36)
                try:
                    check(str(UUID(c.organization)) == c.organization and UUID(c.organization).int)
                except ValueError:
                    check(False)
            s = Source(
                id=uuid4(),
                installation_id=iid,
                name=c.name,
                org=c.organization,
                state="draft",
                profile=c.profile,
                provider_key=configured_provider(),
                issuer=settings.OIDC_ISSUER_URL.strip(),
                client_id=settings.OIDC_CLIENT_ID.strip(),
                trust_version=1,
                generation=uuid4(),
                sequence=0,
                version=1,
                baseline=0,
                created_at=at,
                updated_at=at,
                configuration={"auto_bind": c.automatic, "new_owner": c.owner},
            )
            db.add(s)
            await db.flush()
            return s, None, 0
        if action == "enable":
            check(s.state == "draft" and s.provider_key == configured_provider())
            s.state = "active"
        elif action in ("issue", "rotate"):
            check(s.state == "active" and len(set(c.scopes)) == len(c.scopes))
            keys = list(
                await db.scalars(
                    select(Credential).where(
                        Credential.source_id == s.id, Credential.revoked_at.is_(None), Credential.ends_at > at
                    )
                )
            )
            check(not keys if action == "issue" else len(keys) == 1 and c.targets == [keys[0].id])
            if keys:
                keys[0].ends_at = min(utc(keys[0].ends_at), at + timedelta(hours=24))
                touch(keys[0], at)
            key = uuid4().hex
            if not preview:
                secret = "scim." + key + "." + secrets.token_urlsafe(32)
                db.add(
                    Credential(
                        **fields(s, at),
                        key_id=key,
                        digest=verifier(s, secret, 1),
                        scopes=c.scopes,
                        epoch=1,
                        generation=s.generation,
                        trust_version=s.trust_version,
                        starts_at=at,
                        ends_at=at + timedelta(days=c.days),
                    )
                )
        elif action == "revoke":
            check(len(c.targets) == 1)
            cred = await db.get(Credential, c.targets[0])
            if not cred or cred.source_id != s.id or cred.revoked_at:
                raise Error(409)
            cred.revoked_at = at
            cred.epoch += 1
            touch(cred, at)
        elif action in ("retire", "isolate"):
            check(s.state != "retired")
            affected = (
                await db.scalar(
                    select(func.count())
                    .select_from(Binding)
                    .where(Binding.source_id == s.id, Binding.user_id.is_not(None))
                )
                or 0
            )
            await quarantine(db, s, at)
            if action == "retire":
                s.state = "retired"
        elif action in ("map", "unmap"):
            check(len(c.targets) == 1)
            if action == "map":
                group = await db.get(Group, c.targets[0])
                target = await db.get(IdentityMapping, c.linked) if c.linked else None
                if (
                    not group
                    or group.source_id != s.id
                    or group.deleted_at
                    or not target
                    or not target.enabled
                    or target.installation_id != iid
                    or target.provider_key != s.provider_key
                ):
                    raise Error(409)
                check(s.state == "active")
                db.add(
                    Mapping(
                        **fields(s, at),
                        group_id=group.id,
                        identity_mapping_id=target.id,
                        mapping_version=target.version,
                        target_id=target.group_id,
                        provider_key=s.provider_key,
                        state="active",
                        barrier=at,
                        actor_id=actor.id,
                        generation=s.generation,
                    )
                )
                mid = target.id
            else:
                mapping = await db.get(Mapping, c.targets[0])
                if not mapping or mapping.source_id != s.id or mapping.state != "active":
                    raise Error(409)
                mapping.state = "retired"
                touch(mapping, at)
                mid = mapping.identity_mapping_id
            links = set(
                await db.scalars(
                    select(IdentityMembership.link_id).where(
                        IdentityMembership.mapping_id == mid, IdentityMembership.state == "active"
                    )
                )
            )
            affected = len(links)
            check(affected <= 100)
            await withdraw(db, links, at, {mid}, revoke=False)
        elif action == "approve_edge":
            check(s.state == "active" and c.targets and c.reference)
            edges = list(
                await db.scalars(
                    select(Member)
                    .where(Member.id.in_(c.targets), Member.source_id == s.id)
                    .order_by(Member.id)
                    .with_for_update()
                )
            )
            check(len(edges) == len(c.targets))
            for edge in edges:
                if not edge or edge.source_id != s.id or edge.state != "requested" or not edge.requested:
                    raise Error(409)
                edge.generation = s.generation
                edge.state = "eligible"
                edge.positive_after = at
                touch(edge, at)
        elif action in ("reconcile", "resolve"):
            if not c.fragment or s.state not in ("incident", "active", "quarantined"):
                raise ConflictException("scim_snapshot_required")
            complete, affected = await compare(db, s, c.fragment, c.expected, c.reference, actor.id, at)
            if not complete:
                check(action == "reconcile" and not c.targets)
                return s, None, affected
            if s.state == "incident":
                check(action == "resolve" and len(c.targets) == 1)
                incident = await db.get(Incident, c.targets[0])
                if not incident or incident.source_id != s.id or incident.state != "open":
                    raise Error(409)
                incident.resolved_at, incident.resolved_by, incident.state = at, actor.id, "reviewed"
                touch(incident, at)
            else:
                check(action == "reconcile")
            s.baseline = (
                await db.scalar(
                    select(func.count(func.distinct(Binding.user_id))).where(
                        Binding.source_id == s.id, Binding.admission == "approved"
                    )
                )
                or 0
            )
            deployment = (
                await db.scalar(
                    select(func.count(func.distinct(Binding.user_id))).where(
                        Binding.installation_id == iid, Binding.admission == "approved"
                    )
                )
                or 0
            )
            s.reconciled_at = s.cutoff = at
            s.state = "active"
            sources = list(await db.scalars(select(Source).where(Source.installation_id == iid)))
            current = [x for x in sources if x.state not in ("draft", "retired")]
            if all(x.cutoff for x in current):
                earliest = min(utc(x.cutoff) for x in current if x.cutoff)
                for item in sources:
                    item.configuration = {
                        **item.configuration,
                        "deployment_baseline": deployment,
                        "deployment_cutoff": earliest.isoformat(),
                    }
        else:
            await self.people(c, s, actor)
        return s, secret, affected

    async def people(self, c: Command, s: Source, actor: User) -> None:
        at, db = now(), self.db
        pairs = await bindings(db, s, set(c.targets))
        check(c.reference and pairs and len(pairs) == len(c.targets))
        if c.action == "disable":
            await stop_many(db, s, pairs, at)
            for period, _ in pairs:
                period.local_deny = True
            return
        check(c.action == "preapprove" or len(pairs) == 1)
        people = {
            p.id: p
            for p in await db.scalars(
                select(Person)
                .where(Person.id.in_(c.targets), Person.source_id == s.id)
                .order_by(Person.id)
                .with_for_update()
            )
        }
        for period, b in pairs:
            person = people.get(period.person_id)
            check(s.state == "active" and person and person.active and not person.deleted_at)
            if c.action == "preapprove":
                check(b.anchor_id and not b.user_id and b.admission == "pending" and not period.local_deny)
                b.approved_by, b.approval_version = actor.id, s.trust_version
                touch(b, at)
                continue
            link_id = c.linked or b.link_id
            link = await db.get(IdentityLink, link_id) if link_id else None
            if (
                not link
                or not link.user_id
                or link.installation_id != s.installation_id
                or link.provider_key != s.provider_key
            ):
                raise Error(409)
            check(len(c.targets) == 1 and (not b.link_id or link.id == b.link_id) and link.state != "revoked")
            user = await db.get(User, link.user_id, with_for_update=True)
            if not user or user.mf_only or user.access_mode != "managed" or user.role == "admin" or user.local_recovery_ready:
                raise Error(409)
            if c.action == "resume":
                check(
                    period.state in ("suspended", "return_pending", "quarantined")
                    and b.user_id == user.id
                    and period.reason != "anchor_changed"
                )
                if b.mode == "owner":
                    check(not user.is_active and user.access_version == b.user_version)
                    user.is_active = True
                    user.access_version += 1
            else:
                check(
                    c.action == "admit" and not period.local_deny and period.state in ("prepared", "verified")
                )
                existing = await db.scalar(
                    select(Binding.id).where(
                        Binding.user_id == user.id,
                        Binding.id != b.id,
                        Binding.mode == "owner",
                        Binding.admission != "ended",
                    )
                )
                if c.owner:
                    check(not existing)
                prior = await db.scalar(
                    select(Binding.id).where(
                        Binding.user_id == user.id,
                        Binding.id != b.id,
                        Binding.mode == "owner",
                        Binding.admission == "ended",
                    )
                )
                check(not prior)
                b.mode = (
                    "owner"
                    if c.owner or (b.anchor_id and b.mode == "owner" and b.user_id)
                    else ("membership" if link.state == "approved" else "link")
                )
                if b.mode == "owner":
                    check(not existing)
            check(user.is_active)
            if b.mode != "membership":
                link.state = "approved"
                link.approved_by = actor.id
                link.version += 1
            if b.mode != "membership":
                await withdraw(db, {link.id}, at)
            b.user_id, b.link_id, b.link_version, b.user_version = (
                user.id,
                link.id,
                link.version,
                user.access_version,
            )
            b.admission, b.approved_by, b.approval_version = "approved", actor.id, s.trust_version
            b.barrier, b.rule_version = at, s.trust_version
            period.state, period.generation, period.local_deny = "enabled", s.generation, False
            touch(b, at)
            touch(period, at)
