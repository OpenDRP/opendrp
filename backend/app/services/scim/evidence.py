"""Join independently verified OIDC evidence to provisioned, versioned edges."""

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ForbiddenException
from app.models.access import AccessPolicy
from app.models.identity import IdentityLink, IdentityMapping, IdentityMembership
from app.models.scim import Anchor, Binding, Evidence, Mapping, Member, Period, Person, Source
from app.models.user import User
from app.services.identity import VerifiedProof, installation, utc
from app.services.scim.common import audit, digest, fields, licensed, touch
from app.services.scim.lifecycle import anchor_key


def reject() -> None:
    raise ForbiddenException("access_identity_verification_required")


async def candidate(
    db: AsyncSession, proof: VerifiedProof, claims: dict[str, Any], link: IdentityLink | None
) -> tuple[Anchor, Period, Binding] | None:
    sources = list(
        await db.scalars(select(Source).where(Source.provider_key == proof.provider, Source.state != "draft"))
    )
    if not sources:
        return None
    iid = UUID((await installation(db)).deployment_id)
    if link:
        pairs = await db.execute(
            select(Binding, Anchor, Period, Source)
            .join(Period, Period.id == Binding.period_id)
            .join(Source, Source.id == Period.source_id)
            .outerjoin(Anchor, Anchor.id == Binding.anchor_id)
            .where(Binding.link_id == link.id, Binding.mode != "membership")
        )
        for b, a, p, s in pairs:
            if (
                s.installation_id != iid
                or s.state not in ("active", "incident")
                or b.rule_version != s.trust_version
                or p.local_deny
                or p.state not in ("verified", "enabled")
                or b.admission in ("ended", "blocked")
                or b.link_version != link.version
                or not proof.challenge_at
                or proof.challenge_at <= utc(b.barrier)
            ):
                reject()
            if a and (
                a.state != "verified"
                or claims.get("tid") != s.org
                or not isinstance(claims.get("oid"), str)
                or anchor_key(s, claims["oid"]) != a.digest
            ):
                reject()
        return None

    # No ordinary JIT for a provider claimed by an installation rule, including during quarantine.
    matches = []
    for s in sources:
        if (
            s.installation_id != iid
            or s.org != claims.get("tid")
            or s.state != "active"
            or claims.get("acct", 0) not in (0, "0")
            or not isinstance(claims.get("oid"), str)
        ):
            continue
        key = anchor_key(s, claims["oid"])
        if not key:
            continue
        history = list(
            await db.scalars(select(Anchor).where(Anchor.installation_id == iid, Anchor.digest == key))
        )
        if len(history) != 1 or history[0].state != "candidate" or history[0].source_id != s.id:
            reject()
        a = history[0]
        pair = (
            await db.execute(
                select(Period, Binding)
                .join(Binding, Binding.period_id == Period.id)
                .join(Person, Person.id == Period.person_id)
                .where(
                    Period.person_id == a.person_id,
                    Period.state == "prepared",
                    Period.local_deny.is_(False),
                    Binding.anchor_id == a.id,
                    Binding.rule_version == s.trust_version,
                    Binding.user_id.is_(None),
                    Binding.admission == "pending",
                    Person.active.is_(True),
                    Person.external_id == claims["oid"],
                    Person.deleted_at.is_(None),
                )
                .with_for_update()
            )
        ).one_or_none()
        if pair and proof.challenge_at and proof.challenge_at > utc(pair[1].barrier):
            matches.append((a, pair[0], pair[1]))
    policy = await db.get(AccessPolicy, 1)
    if len(matches) != 1 or not policy or not policy.protected_enrollment or not await licensed(db, iid):
        reject()
    return matches[0]


async def enroll(
    db: AsyncSession,
    candidate_rows: tuple[Anchor, Period, Binding],
    link: IdentityLink,
    user: User,
    at: datetime,
) -> None:
    a, p, b = candidate_rows
    if user.access_mode != "managed" or user.role == "admin" or link.state != "pending":
        reject()
    a.state = "verified"
    p.state = "verified"
    b.link_id, b.user_id, b.user_version, b.link_version = link.id, user.id, user.access_version, link.version
    b.subject_digest = digest([link.issuer, link.subject])
    b.barrier = at
    for row in (a, p, b):
        touch(row, at)
    policy = await db.get(AccessPolicy, 1, with_for_update=True)
    if not policy:
        raise ForbiddenException("access_policy_unavailable")
    policy.revision += 1
    policy.updated_at = at
    await audit(
        db,
        "verified_binding",
        uuid4().hex,
        "pending",
        user.id,
        revision=policy.revision,
        source_id=str(b.source_id),
    )
    await db.flush()


def eligible(at: datetime):
    # A retired SCIM mapping is a negative guard. Removing it cannot turn a
    # controlled path back into a plain OIDC match.
    scoped = (
        select(Mapping.id)
        .where(Mapping.identity_mapping_id == IdentityMapping.id)
        .correlate(IdentityMapping)
        .exists()
    )
    proof = (
        select(Evidence.id)
        .join(Mapping, Mapping.id == Evidence.mapping_id)
        .join(Member, Member.id == Evidence.member_id)
        .join(Binding, Binding.id == Evidence.binding_id)
        .join(Period, Period.id == Binding.period_id)
        .join(Source, Source.id == Mapping.source_id)
        .where(
            Evidence.membership_id == IdentityMembership.id,
            Evidence.membership_version == IdentityMembership.version,
            Mapping.identity_mapping_id == IdentityMapping.id,
            Mapping.mapping_version == IdentityMapping.version,
            Mapping.state == "active",
            Mapping.version == Evidence.mapping_version,
            Binding.link_id == IdentityLink.id,
            Binding.link_version == IdentityLink.version,
            Binding.admission == "approved",
            Binding.version == Evidence.binding_version,
            Period.state == "enabled",
            Period.local_deny.is_(False),
            Period.version == Evidence.period_version,
            Member.state == "eligible",
            Member.requested.is_(True),
            Member.version == Evidence.member_version,
            Source.state.in_(("active", "incident")),
            Source.generation == Evidence.generation,
            Source.trust_version == Evidence.trust_version,
            Evidence.valid_until > at,
            Evidence.license_version == IdentityMembership.license_version,
        )
        .correlate(IdentityMembership, IdentityMapping, IdentityLink)
        .exists()
    )
    return ~scoped | proof


async def constrain(
    db: AsyncSession,
    link: IdentityLink,
    proof: VerifiedProof,
    target: set[UUID],
    mappings: dict[UUID, IdentityMapping],
    version: int,
) -> dict[UUID, Evidence]:
    records: dict[UUID, Evidence] = {}
    if not target:
        return records
    claimed = set(
        await db.scalars(select(Mapping.identity_mapping_id).where(Mapping.identity_mapping_id.in_(target)))
    )
    if not claimed:
        return records
    target.difference_update(claimed)
    if not proof.challenge_at or not await licensed(db, link.installation_id):
        return records
    matches = await db.execute(
        select(Mapping, Source, Member, Period, Binding)
        .join(Source, Source.id == Mapping.source_id)
        .join(Member, Member.group_id == Mapping.group_id)
        .join(Period, Period.person_id == Member.person_id)
        .join(Binding, Binding.period_id == Period.id)
        .join(Person, Person.id == Period.person_id)
        .where(
            Mapping.identity_mapping_id.in_(claimed),
            Mapping.state == "active",
            Member.requested.is_(True),
            Member.state == "eligible",
            Member.generation == Source.generation,
            Period.state == "enabled",
            Period.local_deny.is_(False),
            Period.generation == Source.generation,
            Source.state == "active",
            Source.installation_id == link.installation_id,
            Source.provider_key == proof.provider,
            Person.active.is_(True),
            Person.deleted_at.is_(None),
            Mapping.generation == Source.generation,
            Binding.link_id == link.id,
            Binding.user_id == link.user_id,
            Binding.link_version == link.version,
            Binding.admission == "approved",
            Binding.rule_version == Source.trust_version,
        )
    )
    for m, s, e, p, b in matches:
        barrier = max(utc(v) for v in (m.barrier, e.positive_after, b.barrier))
        if (
            m.mapping_version != mappings[m.identity_mapping_id].version
            or min(proof.challenge_at, proof.issued_at) <= barrier
        ):
            continue
        target.add(m.identity_mapping_id)
        records[m.identity_mapping_id] = Evidence(
            **fields(s, proof.verified_at),
            binding_id=b.id,
            mapping_id=m.id,
            member_id=e.id,
            binding_version=b.version,
            mapping_version=m.version,
            member_version=e.version,
            period_version=p.version,
            generation=s.generation,
            trust_version=s.trust_version,
            license_version=version,
            challenge_at=proof.challenge_at,
            issued_at=proof.issued_at,
            verified_at=proof.verified_at,
            valid_until=proof.valid_until,
        )
    return records

async def confirm_individual(
    db: AsyncSession, link: IdentityLink, user: User, proof: VerifiedProof, at: datetime
) -> None:
    """Consume one named preapproval on a later fresh, locally verified OIDC login."""
    if link.state != "pending" or not proof.challenge_at or user.totp_enabled_at is None:
        return
    rows = (
        await db.execute(
            select(Binding, Period, Source, Anchor, Person)
            .join(Period, Binding.period_id == Period.id)
            .join(Source, Period.source_id == Source.id)
            .join(Anchor, Anchor.id == Binding.anchor_id)
            .join(Person, Person.id == Period.person_id)
            .where(Binding.link_id == link.id, Binding.approved_by.is_not(None))
            .with_for_update()
        )
    ).all()
    if len(rows) != 1:
        return
    b, p, s, a, person = rows[0]
    policy = await db.get(AccessPolicy, 1, populate_existing=True, with_for_update=True)
    if (
        not policy or not policy.protected_enrollment
        or (proof.issuer, proof.subject, proof.provider) != (link.issuer, link.subject, link.provider_key)
        or min(proof.challenge_at, proof.issued_at) <= utc(b.barrier)
        or proof.valid_until <= at or b.subject_digest != digest([link.issuer, link.subject])
        or s.installation_id != link.installation_id or s.provider_key != proof.provider
        or s.state != "active" or b.mode not in ("link", "owner")
        or p.generation != s.generation or p.state != "verified" or p.local_deny
        or b.admission != "pending" or b.rule_version != s.trust_version
        or b.approval_version != s.trust_version or b.link_version != link.version
        or a.state != "verified" or a.person_id != person.id or a.org != s.org
        or a.digest != anchor_key(s, person.external_id) or not person.active or person.deleted_at
        or b.user_id != user.id or user.id != link.user_id or user.role == "admin"
        or user.access_mode != "managed" or not user.is_active or user.local_recovery_ready
        or user.must_change_password or user.must_enrol_mfa or not b.approved_by
        or not await licensed(db, s.installation_id)
    ):
        return
    from app.services.access_policy import require_policy_admin

    try:
        actor = await require_policy_admin(db, b.approved_by)
    except ForbiddenException:
        return
    if not actor.local_recovery_ready or actor.id == user.id:
        return
    if await db.scalar(
        select(Anchor.id).where(
            Anchor.installation_id == s.installation_id, Anchor.digest == a.digest, Anchor.id != a.id
        )
    ):
        return
    if b.mode == "owner" and await db.scalar(
        select(Binding.id).where(Binding.user_id == user.id, Binding.id != b.id, Binding.mode == "owner")
    ):
        return
    link.state, link.approved_by = "approved", actor.id
    link.version += 1
    b.admission, b.user_version, b.link_version = "approved", user.access_version, link.version
    p.state = "enabled"
    touch(b, at)
    touch(p, at)
    policy.revision += 1
    policy.updated_at = at
    await audit(
        db, "preapproval_consumed", uuid4().hex, "approved", user.id,
        revision=policy.revision, source_id=str(s.id),
    )
    await db.flush()
