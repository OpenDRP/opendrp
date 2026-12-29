"""Compare an independently attested directory export with one locked source."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictException
from app.models.scim import Checkpoint, Group, Member, Person, Source
from app.services.scim.common import digest, fields


class Row(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["user", "group", "member"]
    id: UUID
    active: StrictBool | None = None
    member: UUID | None = None

    def canonical(self) -> list[str | bool]:
        if (self.kind == "user") != (self.active is not None) or (self.kind == "member") != (
            self.member is not None
        ):
            raise ConflictException("scim_snapshot_invalid")
        return [self.kind, str(self.id), self.active if self.active is not None else str(self.member or "")]


class Fragment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    generation: UUID
    sequence: int = Field(ge=0)
    ordinal: int = Field(ge=0, le=99999)
    count: int = Field(ge=0, le=100000000)
    rows: list[Row] = Field(max_length=1000)


async def entries(db: AsyncSession, s: Source) -> list[list[str | bool]]:
    rows: list[list[str | bool]] = []
    rows.extend(
        ["group", str(i), ""]
        for i in await db.scalars(
            select(Group.id).where(Group.source_id == s.id, Group.deleted_at.is_(None)).order_by(Group.id)
        )
    )
    rows.extend(
        ["member", str(g), str(p)]
        for g, p in await db.execute(
            select(Member.group_id, Member.person_id)
            .where(Member.source_id == s.id, Member.requested.is_(True))
            .order_by(Member.group_id, Member.person_id)
        )
    )
    rows.extend(
        ["user", str(i), a]
        for i, a in await db.execute(
            select(Person.id, Person.active)
            .where(Person.source_id == s.id, Person.deleted_at.is_(None))
            .order_by(Person.id)
        )
    )
    return rows


async def compare(
    db: AsyncSession, s: Source, fragment: Fragment, expected: str, reference: str, actor: UUID, at: datetime
) -> tuple[bool, int]:
    pos = fragment.ordinal
    total = max(1, (fragment.count + 999) // 1000)
    if (
        not reference
        or pos >= total
        or s.generation != fragment.generation
        or fragment.sequence + pos != s.sequence
        or len(expected) != 64
    ):
        raise ConflictException("scim_snapshot_stale")
    earlier = list(
        await db.scalars(
            select(Checkpoint)
            .where(
                Checkpoint.source_id == s.id,
                Checkpoint.reference == reference,
                Checkpoint.generation == s.generation,
            )
            .order_by(Checkpoint.ordinal)
        )
    )
    if len(earlier) != pos or any(
        x.total != total
        or x.sequence != fragment.sequence
        or x.ordinal != idx
        or x.digest != expected
        or x.verified_by != actor
        for idx, x in enumerate(earlier)
    ):
        raise ConflictException("scim_snapshot_incomplete")
    current = await entries(db, s)
    part = [r.canonical() for r in fragment.rows]
    if (
        len(current) != fragment.count
        or part != current[pos * 1000 : (pos + 1) * 1000]
        or digest([str(s.id), str(s.generation), fragment.sequence, current]) != expected
    ):
        raise ConflictException("scim_inventory_diverged")
    complete = pos == total - 1
    db.add(
        Checkpoint(
            **fields(s, at),
            generation=s.generation,
            sequence=fragment.sequence,
            reference=reference,
            digest=expected,
            total=total,
            ordinal=pos,
            entries=len(part),
            phase="verified" if complete else "incomplete",
            verified_by=actor,
            approved_at=at,
            baseline=s.baseline,
        )
    )
    return complete, len(part)
