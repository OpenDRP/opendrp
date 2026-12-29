"""Administrative external identity commands for the closed EAM composition."""
from datetime import datetime, timezone
import hmac
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException, NotFoundException
from app.licensing.service import LicenseService
from app.models.access import AccessPolicy, AccessUserGroup
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership, IdentityProviderControl, IdentitySession
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.access_management import _changes, _digest, _entitled, _snapshot
from app.services.access_policy import policy_change, require_policy_admin
from app.services.access_portal import validate_family
from app.services.access_sessions import SessionBinding
from app.services.admin_invariants import lock_active_admin_set
from app.services.identity import configured_provider, installation, provider_available, suspend_links


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID


class Bind(Command):
    kind: Literal["bind"]
    user_id: UUID
    issuer: str = Field(min_length=1, max_length=512)
    subject: str = Field(min_length=1, max_length=255)
    independently_verified: Literal[True]


class Map(Command):
    kind: Literal["map"]
    group_id: UUID
    external_group: str = Field(min_length=1, max_length=255)


class Lifecycle(Command):
    kind: Literal["admit", "revoke_link", "disable_mapping", "enable_mapping", "retire_source", "approve_source",
                  "suspend_provider", "resume_provider", "quarantine"]


Change = Annotated[Bind | Map | Lifecycle, Field(discriminator="kind")]


class IdentityPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(strict=True, ge=1)
    change: Change


class IdentityApply(IdentityPreview):
    preview_digest: str = Field(pattern="^[0-9a-f]{64}$")


class IdentityAdministration:
    def __init__(self, db: AsyncSession, binding: SessionBinding | None, license_service: LicenseService | None = None):
        self.db = db
        self.binding = binding
        self.license = license_service or LicenseService(db)
        if self.license.db is not db:
            raise ValueError("Identity and license must share the transaction")

    async def _actor(self, *, recovery: bool = False) -> User:
        if self.binding is None:
            raise ForbiddenException("access_identity_local_admin_required")
        await lock_active_admin_set(self.db)
        actor = await require_policy_admin(self.db, self.binding.user_id)
        await validate_family(self.db, actor, self.binding)
        if self.binding.method != "password":
            raise ForbiddenException("access_identity_local_admin_required")
        if recovery and not actor.local_recovery_ready:
            raise ForbiddenException("access_identity_recovery_admin_required")
        return actor

    async def listing(self) -> dict:
        await self._actor()
        row = await installation(self.db)
        iid = UUID(row.deployment_id)
        revision = await self.db.scalar(select(AccessPolicy.revision).where(AccessPolicy.id == 1))
        links = await self.db.scalars(select(IdentityLink).where(IdentityLink.installation_id == iid)
                                      .order_by(IdentityLink.id).limit(500))
        mappings = await self.db.scalars(select(IdentityMapping).where(IdentityMapping.installation_id == iid)
                                         .order_by(IdentityMapping.id).limit(500))
        sources = await self.db.execute(select(IdentityMembership, IdentityLink.user_id)
            .join(IdentityLink, IdentityLink.id == IdentityMembership.link_id)
            .where(IdentityLink.installation_id == iid).order_by(IdentityMembership.id).limit(500))
        key = configured_provider()
        suspended = bool(key and not await self.db.scalar(select(provider_available(iid, key))))
        return {"revision": revision, "installation": iid, "provider_configured": key is not None,
                "provider_suspended": suspended,
                "links": [{"id": link.id, "user_id": link.user_id, "issuer": link.issuer, "state": link.state,
                           "version": link.version} for link in links],
                "mappings": [{"id": m.id, "group_id": m.group_id, "external_group": m.external_group, "enabled": m.enabled,
                              "version": m.version} for m in mappings],
                "sources": [{"id": s.id, "user_id": uid, "mapping_id": s.mapping_id, "state": s.state,
                             "valid_until": s.valid_until, "version": s.version} for s, uid in sources]}

    async def apply_verified_change(self, actor: User, change: Change) -> None:
        """The trusted caller owns policy locking, actor verification and mandatory audit."""
        db = self.db
        row = await installation(db)
        iid = UUID(row.deployment_id)
        key = configured_provider()
        now = datetime.now(timezone.utc)
        if isinstance(change, Bind):
            if key is None or not await db.scalar(select(provider_available(iid, key))) or change.issuer != (settings.OIDC_ISSUER_URL or "").strip() or "\x00" in change.subject:
                raise ForbiddenException("access_identity_provider_unavailable")
            user = await db.get(User, change.user_id, populate_existing=True)
            if user is None or not user.is_active or user.id == actor.id or (user.local_recovery_ready and user.role == "admin"):
                raise ForbiddenException("access_identity_target_forbidden")
            if user.access_mode == "managed" and not await _entitled(self.license, lock=True):
                raise ForbiddenException("access_entitlement_required")
            if await db.scalar(select(IdentityLink.id).where(IdentityLink.installation_id == iid,
                    IdentityLink.issuer == change.issuer, IdentityLink.subject == change.subject)):
                raise ConflictException("access_identity_already_linked")
            db.add(IdentityLink(id=change.id, installation_id=iid, provider_key=key,
                                issuer=change.issuer, subject=change.subject, user_id=user.id,
                                state="approved", version=1, approved_by=actor.id, created_at=now))
        elif isinstance(change, Map):
            if key is None or not await db.scalar(select(provider_available(iid, key))) or "\x00" in change.external_group:
                raise ForbiddenException("access_identity_provider_unavailable")
            if not await _entitled(self.license, lock=True):
                raise ForbiddenException("access_entitlement_required")
            group = await db.get(AccessUserGroup, change.group_id, populate_existing=True)
            if group is None or not group.is_active:
                raise NotFoundException("access_identity_group_unavailable")
            if await db.scalar(select(IdentityMapping.id).where(
                IdentityMapping.installation_id == iid, IdentityMapping.provider_key == key,
                IdentityMapping.external_group == change.external_group, IdentityMapping.group_id == group.id)):
                raise ConflictException("access_identity_mapping_exists")
            db.add(IdentityMapping(id=change.id, installation_id=iid, provider_key=key,
                external_group=change.external_group, group_id=group.id, enabled=True,
                version=1, created_by=actor.id, created_at=now))
        elif change.kind in ("suspend_provider", "resume_provider", "quarantine"):
            if change.id != iid or (key is None and change.kind != "quarantine"):
                raise NotFoundException("access_identity_provider_unavailable")
            if key is not None:
                control = await db.get(IdentityProviderControl, (iid, key), populate_existing=True)
                suspended = change.kind != "resume_provider"
                if change.kind == "resume_provider" and (control is None or not control.suspended):
                    raise ConflictException("access_identity_provider_unavailable")
                if control is None:
                    db.add(IdentityProviderControl(installation_id=iid, provider_key=key,
                        suspended=suspended, changed_at=now, actor_id=actor.id))
                else:
                    control.suspended = suspended
                    control.version += 1
                    control.changed_at, control.actor_id = now, actor.id
            if change.kind != "resume_provider":
                query = select(IdentityLink).where(IdentityLink.installation_id == iid,
                    IdentityLink.state.in_(("pending", "approved"))).with_for_update()
                if change.kind == "suspend_provider":
                    query = query.where(IdentityLink.provider_key == key)
                await suspend_links(db, list(await db.scalars(query)), now)
                if change.kind == "quarantine":
                    mapping_ids = select(IdentityMapping.id).where(IdentityMapping.installation_id == iid)
                    await db.execute(update(IdentityMembership).where(IdentityMembership.mapping_id.in_(mapping_ids),
                        IdentityMembership.state != "retired").values(state="retired", version=IdentityMembership.version + 1))
                    await db.execute(update(IdentityMapping).where(IdentityMapping.installation_id == iid,
                        IdentityMapping.enabled.is_(True)).values(enabled=False, version=IdentityMapping.version + 1))
        elif change.kind in ("admit", "revoke_link"):
            link = await db.get(IdentityLink, change.id, populate_existing=True)
            if link is None or link.installation_id != iid or link.state == "revoked":
                raise NotFoundException("access_identity_unavailable")
            if change.kind == "admit":
                user = await db.get(User, link.user_id, populate_existing=True) if link.user_id else None
                if (link.state not in ("pending", "suspended") or user is None or not user.is_active
                        or link.provider_key != key or not await db.scalar(select(provider_available(iid, key)))):
                    raise ConflictException("access_identity_unavailable")
                if user.access_mode == "managed" and not await _entitled(self.license, lock=True):
                    raise ForbiddenException("access_entitlement_required")
                from app.models.scim import Binding

                if await db.scalar(select(Binding.id).where(Binding.link_id == link.id, Binding.mode != "membership")):
                    raise ConflictException("scim_review_required")
                link.state, link.approved_by = "approved", actor.id
            else:
                link.state = "revoked"
                await db.execute(update(IdentityMembership).where(IdentityMembership.link_id == link.id,
                    IdentityMembership.state != "retired").values(state="retired", version=IdentityMembership.version + 1))
            link.version += 1
            families = select(IdentitySession.family_id).where(IdentitySession.link_id == link.id)
            await db.execute(update(RefreshTokenFamily).where(RefreshTokenFamily.family_id.in_(families),
                RefreshTokenFamily.revoked.is_(False)).values(revoked=True, revoked_at=now,
                                                               revoked_reason="identity_changed"))
        elif change.kind in ("disable_mapping", "enable_mapping"):
            mapping = await db.get(IdentityMapping, change.id, populate_existing=True)
            if mapping is None or mapping.installation_id != iid:
                raise NotFoundException("access_identity_unavailable")
            if change.kind == "enable_mapping":
                group = await db.get(AccessUserGroup, mapping.group_id, populate_existing=True)
                if (mapping.enabled or key != mapping.provider_key or group is None or not group.is_active
                        or not await db.scalar(select(provider_available(iid, key)))):
                    raise ConflictException("access_identity_unavailable")
                if not await _entitled(self.license, lock=True):
                    raise ForbiddenException("access_entitlement_required")
                mapping.enabled = True
            else:
                if not mapping.enabled:
                    raise NotFoundException("access_identity_unavailable")
                mapping.enabled = False
                await db.execute(update(IdentityMembership).where(IdentityMembership.mapping_id == mapping.id,
                    IdentityMembership.state != "retired").values(state="retired", version=IdentityMembership.version + 1))
            mapping.version += 1
        else:
            source = await db.get(IdentityMembership, change.id, populate_existing=True)
            link = await db.get(IdentityLink, source.link_id) if source else None
            if source is None or link is None or link.installation_id != iid:
                raise NotFoundException("access_identity_unavailable")
            if change.kind == "approve_source":
                mapping = await db.get(IdentityMapping, source.mapping_id, populate_existing=True)
                if (source.state != "retired" or link.state != "approved" or mapping is None or not mapping.enabled
                        or link.provider_key != key or not await db.scalar(select(provider_available(iid, key)))):
                    raise ConflictException("access_identity_unavailable")
                if not await _entitled(self.license, lock=True):
                    raise ForbiddenException("access_entitlement_required")
                source.state = "withdrawn"
            else:
                if source.state == "retired":
                    raise NotFoundException("access_identity_unavailable")
                source.state = "retired"
            source.version += 1
        await db.flush()

    async def _plan(self, actor: User, request: IdentityPreview) -> dict:
        before = await _snapshot(self.db)
        await self.apply_verified_change(actor, request.change)
        after = await _snapshot(self.db)
        result = {"revision": request.revision, "affected": _changes(before, after),
                  "operation": request.change.kind, "target_id": str(request.change.id)}
        result["preview_digest"] = _digest({**result, "actor": str(actor.id),
                                             "command": request.change.model_dump(mode="json")})
        return result

    async def preview(self, request: IdentityPreview) -> dict:
        actor = await self._actor(recovery=request.change.kind in ("bind", "quarantine"))
        if await self.db.scalar(select(AccessPolicy.revision).where(AccessPolicy.id == 1)) != request.revision:
            raise ConflictException("access_policy_revision_conflict")
        nested = await self.db.begin_nested()
        try:
            return await self._plan(actor, request)
        finally:
            await nested.rollback()
            await self.db.rollback()

    async def apply(self, request: IdentityApply, *, receipt_token: str | None = None) -> dict:
        actor = await self._actor(recovery=request.change.kind in ("bind", "quarantine"))
        from app.services.session_receipts import AdministrativeEffect

        assert self.binding is not None
        async with policy_change(self.db, expected_revision=request.revision, actor_id=actor.id,
                                 operation=f"identity_{request.change.kind}",
                                 audit_details={"target_id": str(request.change.id)},
                                 confirmation=AdministrativeEffect(self.binding, "identity", request, receipt_token)) as revision:
            result = await self._plan(actor, request)
            if not hmac.compare_digest(result["preview_digest"], request.preview_digest):
                raise ConflictException("access_preview_changed")
            from app.services.session_policies import enforce_transition_expansion

            expanded = {UUID(identifier) for identifier, change in result["affected"].items()
                        if change["added"] or change["global_added"]}
            await enforce_transition_expansion(self.db, expanded, actor_id=actor.id, at=datetime.now(timezone.utc))
        return {**result, "revision": revision}
