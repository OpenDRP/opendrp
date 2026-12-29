"""Directory lifecycle effects. The caller owns the policy lock and transaction."""

from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.identity import IdentityLink, IdentityMembership, IdentitySession
from app.models.scim import (
    Anchor,
    Binding,
    Credential,
    Group,
    Impact,
    Mapping,
    Member,
    Period,
    Person,
    Source,
)
from app.models.session_policy import FamilyAssurance
from app.models.token import RefreshTokenFamily as Family
from app.models.user import User
from app.services.delegation_sources import reconcile
from app.services.identity import suspend_links, utc
from app.services.scim.common import digest, fields, touch
from app.services.scim.protocol import Error


def threshold(n: int) -> int:
    return min(10, max(2, (n + 4) // 5))


async def alarm(
    db: AsyncSession, source: Source, targets: frozenset[UUID], at: datetime
) -> tuple[int, int] | None:
    if not targets:
        return None
    sources = list(await db.scalars(select(Source).where(Source.installation_id == source.installation_id)))
    start = at - timedelta(minutes=15)
    for local in (True, False):
        baseline = (
            source.baseline
            if local
            else max((int(s.configuration.get("deployment_baseline", 0)) for s in sources), default=0)
        )
        cutoff = (
            source.cutoff
            if local
            else max(
                (
                    datetime.fromisoformat(s.configuration["deployment_cutoff"])
                    for s in sources
                    if s.configuration.get("deployment_cutoff")
                ),
                default=None,
            )
        )
        threshold_value = threshold(baseline)
        query = select(Impact.target_id, Impact.created_at).where(
            Impact.installation_id == source.installation_id
        )
        if local:
            query = query.where(Impact.source_id == source.id)
        if cutoff:
            query = query.where(Impact.created_at >= min(utc(cutoff), start))
        window, accumulated = set(targets), set(targets)
        for subject, ts in await db.execute(query):
            if utc(ts) >= start:
                window.add(subject)
            if not cutoff or utc(ts) >= utc(cutoff):
                accumulated.add(subject)
        if max(len(window), len(accumulated)) >= threshold_value:
            return baseline, threshold_value
    return None


async def bindings(db: AsyncSession, source: Source, people: set[UUID]) -> list[tuple[Period, Binding]]:
    if not people:
        return []
    return list(
        (
            await db.execute(
                select(Period, Binding)
                .join(Binding, Binding.period_id == Period.id)
                .where(Period.source_id == source.id, Period.person_id.in_(people), Period.ended_at.is_(None))
                .order_by(Period.id)
                .with_for_update()
            )
        ).tuples()
    )


async def withdraw(
    db: AsyncSession,
    links: set[UUID],
    at: datetime,
    mappings: set[UUID] | None = None,
    *,
    revoke: bool = True,
) -> None:
    if not links or mappings == set():
        return
    stmt = update(IdentityMembership).where(
        IdentityMembership.link_id.in_(links), IdentityMembership.state == "active"
    )
    if mappings is not None:
        stmt = stmt.where(IdentityMembership.mapping_id.in_(mappings))
    await db.execute(stmt.values(state="withdrawn", version=IdentityMembership.version + 1))
    if not revoke:
        return
    ids = select(IdentitySession.family_id).where(IdentitySession.link_id.in_(links))
    await db.execute(
        update(Family)
        .where(Family.family_id.in_(ids), Family.revoked.is_(False))
        .values(revoked=True, revoked_at=at, revoked_reason="scim_withdrawal")
    )


async def disable(db: AsyncSession, ids: set[UUID], at: datetime) -> dict[UUID, int]:
    if not ids:
        return {}
    users = list(await db.scalars(select(User).where(User.id.in_(ids)).order_by(User.id).with_for_update()))
    if len(users) != len(ids) or any(
        u.access_mode != "managed" or u.role == "admin" or u.local_recovery_ready for u in users
    ):
        raise Error(409)
    versions = {}
    for user in users:
        # Do not claim an existing independent local block as our own.
        if user.is_active:
            user.is_active = False
            user.access_version += 1
            versions[user.id] = user.access_version
        user.invitation_token_hash = user.invitation_expires_at = None
    await db.execute(
        update(Family)
        .where(Family.user_id.in_(ids), Family.revoked.is_(False))
        .values(revoked=True, revoked_at=at, revoked_reason="scim_disabled")
    )
    await db.execute(
        update(FamilyAssurance)
        .where(FamilyAssurance.family_id.in_(select(Family.family_id).where(Family.user_id.in_(ids))))
        .values(version=FamilyAssurance.version + 1)
    )
    links = list(
        await db.scalars(
            select(IdentityLink).where(
                IdentityLink.user_id.in_(ids), IdentityLink.state.in_(("pending", "approved"))
            )
        )
    )
    if links:
        await suspend_links(db, links, at)
    await db.flush()
    await reconcile(db, None, disabled=ids)
    return versions


def anchor_key(source: Source, raw: str | None) -> str | None:
    if source.profile != "entra" or not raw or not source.configuration.get("auto_bind"):
        return None
    try:
        if str(UUID(raw)) == raw and UUID(raw).int:
            return digest([source.provider_key, source.org, raw])
    except ValueError:
        pass
    return None


async def provision(db: AsyncSession, s: Source, person: Person, at: datetime) -> None:
    period = Period(
        **fields(s, at),
        person_id=person.id,
        sequence=1,
        state="prepared",
        generation=s.generation,
        reason="new",
        local_deny=False,
        started_at=at,
    )
    db.add(period)
    await db.flush()
    anchor = anchor_key(s, person.external_id)
    binding = Binding(
        **fields(s, at),
        period_id=period.id,
        rule_version=s.trust_version,
        barrier=at,
        admission="pending",
        mode="owner" if s.configuration.get("new_owner") else "link",
    )
    if anchor:
        known = await db.scalar(
            select(Anchor.id).where(Anchor.installation_id == s.installation_id, Anchor.digest == anchor)
        )
        item = Anchor(
            **fields(s, at),
            person_id=person.id,
            provider_key=s.provider_key,
            org=s.org,
            digest=anchor,
            state="conflict" if known else "candidate",
        )
        db.add(item)
        await db.flush()
        binding.anchor_id = item.id
    db.add(binding)


async def stop_many(
    db: AsyncSession,
    source: Source,
    pairs: list[tuple[Period, Binding]],
    at: datetime,
    *,
    quarantine: bool = False,
) -> None:
    """Apply a reviewed deny set without a separate query per bound employee."""
    if not pairs:
        return
    owners = {b.user_id for _, b in pairs if b.mode == "owner" and b.user_id}
    versions = await disable(db, owners, at)
    linked = {b.link_id for _, b in pairs if b.mode == "link" and b.link_id}
    if linked:
        links = list(
            await db.scalars(
                select(IdentityLink)
                .where(IdentityLink.id.in_(linked), IdentityLink.state.in_(("pending", "approved")))
                .order_by(IdentityLink.id)
                .with_for_update()
            )
        )
        if links:
            await suspend_links(db, links, at)
    members = {b.link_id for _, b in pairs if b.mode == "membership" and b.link_id}
    if members:
        mapped = set(
            await db.scalars(select(Mapping.identity_mapping_id).where(Mapping.source_id == source.id))
        )
        await withdraw(db, members, at, mapped, revoke=False)
    for period, binding in pairs:
        if binding.user_id and binding.mode == "owner" and binding.user_id in versions:
            binding.user_version = versions[binding.user_id]
        period.state = "quarantined" if quarantine else "suspended"
        if period.reason != "anchor_changed":
            period.reason = period.state
        period.paused_at = at
        binding.admission = "blocked"
        binding.barrier = at
        touch(period, at)
        touch(binding, at)


async def stop(
    db: AsyncSession,
    source: Source,
    period: Period,
    binding: Binding,
    at: datetime,
    *,
    terminal: bool = False,
    quarantine: bool = False,
) -> None:
    if binding.user_id and binding.mode == "owner":
        versions = await disable(db, {binding.user_id}, at)
        if binding.user_id in versions:
            binding.user_version = versions[binding.user_id]
    elif binding.link_id:
        if binding.mode == "link":
            link = await db.get(IdentityLink, binding.link_id)
            if link and link.state in ("pending", "approved"):
                await suspend_links(db, [link], at)
        else:
            managed = set(
                await db.scalars(select(Mapping.identity_mapping_id).where(Mapping.source_id == source.id))
            )
            await withdraw(db, {binding.link_id}, at, managed, revoke=False)
    period.state = "ended" if terminal else "quarantined" if quarantine else "suspended"
    if terminal or period.reason != "anchor_changed":
        period.reason = period.state
    period.paused_at = at
    binding.admission = "ended" if terminal else "blocked"
    binding.barrier = at
    touch(period, at)
    touch(binding, at)
    if terminal:
        period.ended_at = at
        await db.execute(
            update(Anchor)
            .where(Anchor.person_id == period.person_id)
            .values(state="retired", retired_at=at, version=Anchor.version + 1, updated_at=at)
        )


async def replace_members(
    db: AsyncSession,
    source: Source,
    group: Group,
    previous: set[UUID],
    current: set[UUID],
    at: datetime,
    *,
    deleting: bool = False,
) -> None:
    affected = previous ^ current
    added = current - previous
    if (
        added
        and set(
            await db.scalars(
                select(Person.id).where(
                    Person.source_id == source.id, Person.deleted_at.is_(None), Person.id.in_(added)
                )
            )
        )
        != added
    ):
        raise Error()
    if affected:
        await db.execute(
            update(Person)
            .where(Person.source_id == source.id, Person.id.in_(affected))
            .values(updated_at=at, version=Person.version + 1)
        )
        rows = {
            x.person_id: x
            for x in await db.scalars(
                select(Member)
                .where(Member.group_id == group.id, Member.person_id.in_(affected))
                .with_for_update()
            )
        }
        for pid in affected:
            row = rows.get(pid)
            if row:
                touch(row, at)
                row.requested = pid in added
                row.state = "requested" if row.requested else "withdrawn"
                if not row.requested:
                    row.last_removed_version = group.version
                row.positive_after = at
            else:
                db.add(
                    Member(
                        **fields(source, at),
                        group_id=group.id,
                        person_id=pid,
                        requested=True,
                        state="eligible",
                        generation=source.generation,
                        positive_after=at,
                    )
                )
    if previous - current:
        links = {b.link_id for _, b in await bindings(db, source, previous - current) if b.link_id}
        mapped = set(
            await db.scalars(select(Mapping.identity_mapping_id).where(Mapping.group_id == group.id))
        )
        await withdraw(db, links, at, mapped, revoke=False)
    if deleting:
        await db.execute(
            update(Mapping)
            .where(Mapping.group_id == group.id)
            .values(state="retired", version=Mapping.version + 1, updated_at=at)
        )


async def quarantine(db: AsyncSession, source: Source, at: datetime) -> None:
    source.generation = uuid4()
    source.state = "quarantined"
    source.trust_version += 1
    touch(source, at)
    await db.execute(
        update(Credential)
        .where(Credential.source_id == source.id, Credential.revoked_at.is_(None))
        .values(revoked_at=at, epoch=Credential.epoch + 1, updated_at=at, version=Credential.version + 1)
    )
    people = set(
        await db.scalars(select(Person.id).where(Person.source_id == source.id, Person.deleted_at.is_(None)))
    )
    ordered = sorted(people)
    for offset in range(0, len(ordered), 1000):
        batch = await bindings(db, source, set(ordered[offset : offset + 1000]))
        await stop_many(db, source, batch, at, quarantine=True)
    await db.execute(
        update(Member)
        .where(Member.source_id == source.id, Member.requested.is_(True))
        .values(state="requested", updated_at=at, version=Member.version + 1)
    )
    await db.execute(
        update(Mapping)
        .where(Mapping.source_id == source.id)
        .values(state="retired", version=Mapping.version + 1, updated_at=at)
    )
