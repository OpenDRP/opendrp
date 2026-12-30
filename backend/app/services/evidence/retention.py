"""One cut per transaction. Match holds and pending work before deleting audit rows."""

from datetime import datetime, timedelta
from hashlib import sha256
from sqlalchemy import select, or_, delete, update, text
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.audit import AuditLog as Log
from app.models.evidence import (
    Hold,
    Scope,
    Member,
    Operation,
    Item,
    Delivery,
    Disposal,
    Bundle,
    now,
)
from app.core.config import settings


async def expire_copies(db: AsyncSession, s: Scope) -> int:
    if s.frozen:
        return 0
    covered = (
        select(Item.event)
        .join(Log, Log.id == Item.event)
        .join(Hold, (Log.timestamp >= Hold.start) & (Log.timestamp < Hold.end))
        .where(Item.operation == Bundle.id, Hold.released.is_(False))
        .exists()
    )
    expired = (
        select(Bundle.id)
        .where(
            Bundle.epoch == s.epoch,
            Bundle.number.is_(None),
            Bundle.expires <= now(),
            Bundle.content.is_not(None),
            ~covered,
        )
        .limit(100)
    )
    res = await db.scalars(
        update(Bundle)
        .where(Bundle.id.in_(expired))
        .values(state="expired", content=None)
        .returning(Bundle.id)
        .execution_options(synchronize_session=False)
    )
    return len(res.all())


async def prune(db: AsyncSession, cutoff: datetime, limit: int) -> int:
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(text("SET LOCAL lock_timeout='220ms'"))
    s = await db.get(Scope, 1, with_for_update=True, populate_existing=True)
    eligible = select(Log.id).where(Log.timestamp < cutoff)
    if s:
        if s.frozen or not settings.AUDIT_RETENTION_DAYS:
            return 0
        at = min(now(), cutoff + timedelta(days=settings.AUDIT_RETENTION_DAYS))
        for category, days in s.periods.items():
            outside = (Log.event_class != category) & Log.event_class.is_not(None)
            eligible = eligible.where(
                or_(outside, Log.timestamp < at - timedelta(days=days))
                if days
                else outside
            )
        protection = (
            select(Hold.id)
            .where(
                Hold.released.is_(False),
                Log.timestamp >= Hold.start,
                Log.timestamp < Hold.end,
                or_(
                    Hold.category.is_(None),
                    Log.event_class.is_(None),
                    Hold.category == Log.event_class,
                ),
            )
            .exists()
        )
        intent = (
            select(Item.event)
            .join(Operation, Operation.id == Item.operation)
            .where(
                Item.event == Log.id,
                Operation.epoch == s.epoch,
                Operation.expires > now(),
                Operation.state.in_(("queued", "ready", "preview")),
            )
            .exists()
        )
        queued = (
            select(Delivery.event)
            .where(Delivery.event == Log.id, Delivery.state != "transport_written")
            .exists()
        )
        eligible = eligible.where(~protection, ~intent, ~queued)
        if s.archive:
            sealed = (
                select(Member.event)
                .join(Bundle, Member.segment == Bundle.id)
                .where(
                    Member.epoch == s.epoch,
                    Member.event == Log.id,
                    Bundle.state == "verified_external",
                )
                .exists()
            )
            eligible = eligible.where(sealed)
        if s.since:
            delivered = (
                select(Delivery.event)
                .where(
                    Delivery.event == Log.id,
                    Delivery.epoch == s.epoch,
                    Delivery.generation == s.generation,
                    Delivery.state == "transport_written",
                )
                .exists()
            )
            eligible = eligible.where(
                or_(
                    Log.recorded_at.is_(None),
                    Log.recorded_at < s.since,
                    Log.event_class == "evidence",
                    delivered,
                )
            )
    ids = eligible.order_by(Log.timestamp, Log.id).limit(limit)
    removed = list(
        await db.scalars(
            delete(Log)
            .where(Log.id.in_(ids))
            .returning(Log.id)
            .execution_options(synchronize_session=False)
        )
    )
    if removed:
        db.add(
            Disposal(
                cutoff=cutoff,
                revision=s.revision if s else 0,
                count=len(removed),
                digest=sha256(
                    b"".join(row.bytes for row in sorted(removed))
                ).hexdigest(),
            )
        )
    return len(removed)
