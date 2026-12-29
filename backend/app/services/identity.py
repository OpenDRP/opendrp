"""Identity proof normalization and independent, time-limited external sources.

The caller of verified_proof must have already validated the IdP signature,
nonce, issuer, audience and authorization transaction. Raw claims are never
persisted by this service.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from typing import Any
from uuid import UUID

from sqlalchemy import String, cast, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import ConflictException, ForbiddenException, UnauthorizedException
from app.models.access import AccessPolicy, AccessUserGroup
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership, IdentityProviderControl, IdentitySession
from app.models.installation_license import InstallationLicense
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.access_policy import event_context

FRESHNESS = timedelta(minutes=15)


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def provider_key(issuer: str, client_id: str) -> str:
    return sha256(json.dumps([issuer, client_id], separators=(",", ":")).encode()).hexdigest()


def configured_provider() -> str | None:
    issuer = (settings.OIDC_ISSUER_URL or "").strip()
    client = (settings.OIDC_CLIENT_ID or "").strip()
    return provider_key(issuer, client) if issuer and client and settings.OIDC_CLIENT_SECRET else None


def group_claim(value: object) -> frozenset[str] | None:
    if not isinstance(value, list) or len(value) > 2048:
        return None
    if any(not isinstance(item, str) or not 1 <= len(item) <= 255 or "\x00" in item for item in value):
        return None
    return frozenset(value)


@dataclass(frozen=True)
class VerifiedProof:
    issuer: str
    subject: str
    provider: str
    issued_at: datetime
    verified_at: datetime
    valid_until: datetime
    groups: frozenset[str] | None
    challenge_at: datetime | None = None


def verified_proof(claims: dict[str, Any], at: datetime) -> VerifiedProof:
    issuer = (settings.OIDC_ISSUER_URL or "").strip()
    client = (settings.OIDC_CLIENT_ID or "").strip()
    subject = claims.get("sub")
    issued, exp = claims.get("iat"), claims.get("exp")
    if (
        not issuer or not client or claims.get("iss") != issuer
        or not isinstance(subject, str) or not 1 <= len(subject) <= 255 or "\x00" in subject
        or type(issued) is not int or type(exp) is not int
    ):
        raise UnauthorizedException("OIDC identity is incomplete")
    try:
        issued_at = datetime.fromtimestamp(issued, timezone.utc)
        expires_at = datetime.fromtimestamp(exp, timezone.utc)
    except (OverflowError, ValueError, OSError):
        raise UnauthorizedException("OIDC identity is incomplete") from None
    if issued_at > at or at - issued_at >= FRESHNESS or expires_at <= at or expires_at <= issued_at:
        raise UnauthorizedException("OIDC identity is expired")
    return VerifiedProof(issuer, subject, provider_key(issuer, client), issued_at,
                         at, min(at + FRESHNESS, expires_at), group_claim(claims.get("groups")))


async def installation(db: AsyncSession) -> InstallationLicense:
    row = await db.get(InstallationLicense, 1, populate_existing=True)
    if row is None:
        raise ForbiddenException("access_policy_unavailable")
    return row


def provider_available(installation_id: UUID, key: str | None):
    return ~select(IdentityProviderControl.installation_id).where(
        IdentityProviderControl.installation_id == installation_id,
        IdentityProviderControl.provider_key == key,
        IdentityProviderControl.suspended.is_(True),
    ).exists()


async def find_link(db: AsyncSession, proof: VerifiedProof) -> IdentityLink | None:
    row = await installation(db)
    if not await db.scalar(select(provider_available(UUID(row.deployment_id), proof.provider))):
        raise UnauthorizedException("OIDC provider is unavailable")
    link = await db.scalar(select(IdentityLink).where(
        IdentityLink.installation_id == UUID(row.deployment_id),
        IdentityLink.issuer == proof.issuer, IdentityLink.subject == proof.subject,
    ).with_for_update().execution_options(populate_existing=True))
    if link is not None and (link.state not in ("pending", "approved") or link.provider_key != proof.provider):
        raise UnauthorizedException("OIDC identity is unavailable")
    return link


async def new_link(db: AsyncSession, user: User, proof: VerifiedProof) -> IdentityLink:
    row = await installation(db)
    link = IdentityLink(installation_id=UUID(row.deployment_id), issuer=proof.issuer,
                        subject=proof.subject, provider_key=proof.provider, user_id=user.id,
                        state="pending" if user.access_mode == "managed" else "approved",
                        created_at=proof.verified_at)
    db.add(link)
    await db.flush()
    return link


async def attach_session(db: AsyncSession, link: IdentityLink, family_id: UUID) -> None:
    await db.flush()
    db.add(IdentitySession(family_id=family_id, link_id=link.id, link_version=link.version))


async def oidc_session_active(db: AsyncSession, user_id: UUID, family_id: UUID, *, lock: bool = False) -> bool:
    return await oidc_session_family(db, user_id, family_id, lock=lock) is not None


async def oidc_session_family(
    db: AsyncSession, user_id: UUID, family_id: UUID, *, lock: bool = False,
) -> RefreshTokenFamily | None:
    """Read the live family through the same verified identity predicates."""
    key = configured_provider()
    if key is None:
        return None
    # PostgreSQL renders the UUID in canonical form. SQLite's Uuid column
    # stores the same 128 bits without separators.
    installation_id = InstallationLicense.deployment_id
    stored_id = cast(IdentityLink.installation_id, String)
    if db.get_bind().dialect.name == "sqlite":
        same_installation = func.replace(installation_id, "-", "") == stored_id
    else:
        same_installation = installation_id == stored_id
    suspended = select(IdentityProviderControl.installation_id).where(
        IdentityProviderControl.installation_id == IdentityLink.installation_id,
        IdentityProviderControl.provider_key == key,
        IdentityProviderControl.suspended.is_(True),
    ).correlate(IdentityLink).exists()
    query = (select(RefreshTokenFamily)
        .select_from(IdentitySession)
        .join(IdentityLink, IdentityLink.id == IdentitySession.link_id)
        .join(InstallationLicense, InstallationLicense.id == 1)
        .join(RefreshTokenFamily, RefreshTokenFamily.family_id == IdentitySession.family_id)
        .where(IdentitySession.family_id == family_id, IdentityLink.user_id == user_id,
               same_installation, ~suspended,
               IdentityLink.provider_key == key, IdentityLink.state.in_(("pending", "approved")),
               IdentityLink.version == IdentitySession.link_version,
               RefreshTokenFamily.user_id == user_id, RefreshTokenFamily.revoked.is_(False)))
    query = query.execution_options(populate_existing=True)
    return await db.scalar(query.with_for_update(of=RefreshTokenFamily) if lock else query)


def active_memberships(at: datetime, installation_id: UUID, subject: UUID | None = None):
    """Source rows are distinct from manual membership and delegation proofs."""
    from app.services.scim.evidence import eligible

    query = (select(IdentityMembership, IdentityMapping, IdentityLink)
        .join(IdentityMapping, IdentityMapping.id == IdentityMembership.mapping_id)
        .join(IdentityLink, IdentityLink.id == IdentityMembership.link_id)
        .join(InstallationLicense, InstallationLicense.id == 1)
        .join(AccessUserGroup, AccessUserGroup.id == IdentityMapping.group_id)
        .where(IdentityLink.installation_id == installation_id,
               IdentityMapping.installation_id == installation_id,
               provider_available(installation_id, configured_provider()),
               IdentityLink.provider_key == configured_provider(),
               IdentityMapping.provider_key == IdentityLink.provider_key,
               IdentityLink.state == "approved", IdentityMapping.enabled.is_(True),
               AccessUserGroup.is_active.is_(True), IdentityMembership.state == "active",
               IdentityMembership.mapping_version == IdentityMapping.version,
               IdentityMembership.license_version == InstallationLicense.version,
               eligible(at), IdentityMembership.verified_at <= at, IdentityMembership.valid_until > at))
    return query.where(IdentityLink.user_id == subject) if subject is not None else query


async def sync_memberships(db: AsyncSession, link: IdentityLink, proof: VerifiedProof, *, license_service=None) -> None:
    """Called under the administrator writer lock by the verified login transaction."""
    from app.licensing.service import LicenseService
    from app.services.access_management import _entitled
    from app.services.admin_invariants import lock_active_admin_set

    await lock_active_admin_set(db)
    if (link.issuer, link.subject, link.provider_key) != (proof.issuer, proof.subject, proof.provider):
        raise ForbiddenException("access_identity_mismatch")
    if link.state != "approved":
        return
    if link.proof_issued_at and proof.issued_at <= utc(link.proof_issued_at):
        raise ConflictException("access_identity_proof_stale")
    account = await db.get(User, link.user_id, populate_existing=True) if link.user_id else None
    if account is None or not account.is_active or account.access_mode != "managed":
        return
    row = await installation(db)
    if (link.installation_id != UUID(row.deployment_id)
            or not await db.scalar(select(provider_available(link.installation_id, link.provider_key)))):
        raise ForbiddenException("access_identity_mismatch")
    service = license_service or LicenseService(db)
    if service.db is not db:
        raise ValueError("License and identity must share the transaction")
    entitled = await _entitled(service, lock=True)
    existing = {m.mapping_id: m for m in await db.scalars(select(IdentityMembership)
                .where(IdentityMembership.link_id == link.id).with_for_update())}
    mappings = {m.id: m for m in await db.scalars(select(IdentityMapping)
        .join(AccessUserGroup, AccessUserGroup.id == IdentityMapping.group_id)
        .where(IdentityMapping.installation_id == link.installation_id,
               IdentityMapping.provider_key == proof.provider, IdentityMapping.enabled.is_(True),
               AccessUserGroup.is_active.is_(True)))}
    target = {i for i, m in mappings.items()
              if entitled and proof.groups is not None and m.external_group in proof.groups}
    from app.services.scim.evidence import constrain

    proofs = await constrain(db, link, proof, target, mappings, row.version)
    digest = sha256(json.dumps(sorted(proof.groups) if proof.groups is not None else None,
                              separators=(",", ":")).encode()).hexdigest()
    changed = False
    expanded = False
    for identifier, old_source in existing.items():
        if old_source.state == "retired":
            target.discard(identifier)
        elif identifier not in target and old_source.state == "active":
            old_source.state = "withdrawn"
            old_source.version += 1
            changed = True
    for identifier in target:
        mapping = mappings[identifier]
        source = existing.get(identifier)
        if source is None or (source.state != "active" or utc(source.valid_until) <= proof.verified_at
                              or source.mapping_version != mapping.version or source.license_version != row.version):
            expanded = True
        if source is None:
            source = IdentityMembership(link_id=link.id, mapping_id=identifier,
                mapping_version=mapping.version, license_version=row.version, state="active",
                verified_at=proof.verified_at, valid_until=proof.valid_until, evidence_digest=digest)
            db.add(source)
        else:
            source.version += 1
            source.state = "active"
            source.mapping_version = mapping.version
            source.license_version = row.version
            source.verified_at, source.valid_until = proof.verified_at, proof.valid_until
            source.evidence_digest = digest
        changed = True
        if identifier in proofs:
            await db.flush()
            evidence = proofs[identifier]
            evidence.membership_id = source.id
            evidence.membership_version = source.version
            db.add(evidence)
    link.proof_issued_at = proof.issued_at
    if changed:
        if expanded:
            from app.services.session_policies import enforce_transition_expansion

            await enforce_transition_expansion(db, {account.id}, actor_id=account.id, at=datetime.now(timezone.utc))
        revision = (await db.execute(update(AccessPolicy).where(AccessPolicy.id == 1)
                    .values(revision=AccessPolicy.revision + 1, updated_at=proof.verified_at)
                    .returning(AccessPolicy.revision))).scalar_one()
        await AuditLogger.emit(db, action="access.policy.change", user_id=account.id, ip_address=None,
            details={**await event_context(db, account.id), "method": "oidc",
                     "operation": "external_membership", "link_id": str(link.id), "revision": revision},
            require_persistence=True, commit=False)


async def suspend_links_for_users(db: AsyncSession, actor_id: UUID, user_ids: set[UUID]) -> None:
    """Called within an audited account-disable transaction under the writer lock."""
    if not user_ids:
        return
    links = list(await db.scalars(select(IdentityLink).where(IdentityLink.user_id.in_(user_ids),
                      IdentityLink.state.in_(("pending", "approved"))).with_for_update()))
    if not links:
        return
    at = datetime.now(timezone.utc)
    identifiers = await suspend_links(db, links, at)
    revision = (await db.execute(update(AccessPolicy).where(AccessPolicy.id == 1)
                 .values(revision=AccessPolicy.revision + 1, updated_at=at)
                 .returning(AccessPolicy.revision))).scalar_one()
    await AuditLogger.emit(db, action="access.policy.change", user_id=actor_id, ip_address=None,
        details={**await event_context(db, actor_id), "operation": "identity_suspended",
                 "links": sorted(str(i) for i in identifiers), "revision": revision},
        require_persistence=True, commit=False)


async def suspend_links(db: AsyncSession, links: list[IdentityLink], at: datetime) -> list[UUID]:
    identifiers = [link.id for link in links]
    for link in links:
        link.state = "suspended"
        link.version += 1
    await db.execute(update(IdentityMembership).where(IdentityMembership.link_id.in_(identifiers),
        IdentityMembership.state == "active").values(state="withdrawn", version=IdentityMembership.version + 1))
    families = select(IdentitySession.family_id).where(IdentitySession.link_id.in_(identifiers))
    await db.execute(update(RefreshTokenFamily).where(RefreshTokenFamily.family_id.in_(families),
        RefreshTokenFamily.revoked.is_(False)).values(revoked=True, revoked_at=at, revoked_reason="identity_suspended"))
    return identifiers
