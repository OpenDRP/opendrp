"""Independent custody and recovery. Never derive application grants from a bundle."""

from base64 import b64decode
from datetime import timedelta
from hashlib import sha256
from uuid import UUID, uuid4
from cryptography.exceptions import InvalidSignature
from sqlalchemy import select, insert, update
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.session_policy import utc
from app.models.audit import AuditLog
from app.models.evidence import Bundle, Item, Member, Operation, Scope, Hold, now
from app.models.session_policy import FamilyAssurance
from app.services.access_sessions import SessionBinding
from app.services.evidence.control import (
    Runtime,
    Command,
    authorize,
    check,
    confirm_previous,
    locked,
    event,
    feature,
    public_row,
    digest,
)
from app.services.evidence.packages import make, verify, strict


async def publish(db: AsyncSession, rt: Runtime, ref: UUID) -> None:
    """Re-read a previously authorized intent. Publisher takes no free-form selector."""
    op = await db.get(Operation, ref)
    if not op or op.state != "queued":
        return
    check(op.command["kind"] == "case")
    row = await db.get(FamilyAssurance, op.family)
    if not row:
        raise ValueError("expired")
    b = SessionBinding(
        op.actor,
        op.family,
        op.access_version,
        row.method,
        int(utc(op.expires).timestamp()),
    )
    s, rev, ver = await authorize(db, b, rt, "case")
    await db.refresh(op, with_for_update=True)
    check(
        op.state == "queued"
        and (op.epoch, op.revision, op.policy, op.license_version)
        == (s.epoch, s.revision, rev, ver)
    )
    await confirm_previous(db, op, rt)
    cursor = await db.stream_scalars(
        select(AuditLog)
        .join(Item, Item.event == AuditLog.id)
        .where(Item.operation == ref)
        .order_by(Item.ordinal)
        .execution_options(yield_per=500)
    )
    projection: list[dict] = []
    async for part in cursor.partitions(500):
        projection.extend(public_row(row, str) for row in part)
        check(len(projection) <= 10000)
    check(
        len(projection) == op.result["count"]
        and digest(projection) == op.result["content"]
    )
    query = op.command["selector"]
    payload = make(
        rt,
        op.id,
        projection,
        projected=True,
        scope={k: v for k, v in query.items() if k not in {"operation", "user_id"}},
        period=[query["start"], query["end"]],
        checkpoint=s.checkpoint,
    )
    verify(payload, rt.trusted)
    await authorize(db, b, rt, "case")
    await confirm_previous(db, op, rt)
    db.add(
        Bundle(
            id=op.id,
            owner=op.actor,
            epoch=s.epoch,
            digest=sha256(payload).hexdigest(),
            expires=now() + timedelta(hours=24),
            state="ready",
            content=payload,
        )
    )
    op.state = "ready"
    await event(db, "sealed", op.actor, ref, count=len(projection))
    await db.commit()


async def seal(db: AsyncSession, rt: Runtime) -> UUID | None:
    """Select by missing membership, including older timestamps committed late."""
    s = await locked(db, rt)
    check(s.archive and not s.frozen, 403)
    ver = await feature(db, s, "archive")
    pending = await db.scalar(
        select(Bundle.id).where(Bundle.epoch == s.epoch, Bundle.state == "sealed")
    )
    if pending:
        return pending
    exists = (
        select(Member.event)
        .where(Member.epoch == s.epoch, Member.event == AuditLog.id)
        .exists()
    )
    rows = list(
        await db.scalars(
            select(AuditLog)
            .where(~exists)
            .order_by(AuditLog.timestamp, AuditLog.id)
            .limit(1000)
        )
    )
    if not rows:
        return None
    ref = uuid4()
    payload = make(rt, ref, rows, number=s.number + 1, previous=s.checkpoint)
    verify(payload, rt.trusted)
    check(await feature(db, s, "archive") == ver)
    db.add(
        Bundle(
            id=ref,
            epoch=s.epoch,
            number=s.number + 1,
            digest=sha256(payload).hexdigest(),
            content=payload,
            state="sealed",
        )
    )
    await db.flush()
    await db.execute(
        insert(Member), [dict(epoch=s.epoch, event=i.id, segment=ref) for i in rows]
    )
    await event(db, "sealed", None, ref, count=len(rows))
    await db.commit()
    return ref


async def freeze(db: AsyncSession, rt: Runtime) -> None:
    """Offline only. rt.epoch is fresh and controlled outside the restored database."""
    s = await db.get(Scope, 1, with_for_update=True, populate_existing=True)
    if not s:
        raise ValueError("missing state")
    check(s.epoch != rt.epoch and s.installation == rt.installation)
    await quarantine_scope(db, s, rt.epoch)
    await db.commit()


async def quarantine_scope(db: AsyncSession, s: Scope, epoch: UUID) -> None:
    check(epoch != s.epoch)
    old = s.epoch
    s.frozen = s.paused = True
    s.epoch = epoch
    s.revision += 1
    s.generation += 1
    s.destination = None
    s.gap = now()
    s.number = 0
    s.checkpoint = None
    await db.execute(
        update(Operation).where(Operation.epoch == old).values(state="quarantined")
    )
    await db.execute(
        update(Bundle).where(Bundle.epoch == old).values(state="quarantined")
    )
    await event(db, "quarantine", None, s.epoch, revision=s.revision)


async def accept(db: AsyncSession, s: Scope, rt: Runtime, cmd: Command) -> None:
    try:
        outer = strict((cmd.statement or "").encode())
        check(set(outer) == {"payload", "signature"})
        raw = b64decode(outer["payload"], validate=True)
        rt.custodian.verify(b64decode(outer["signature"], validate=True), raw)
        msg = strict(raw)
        check(
            isinstance(msg, dict)
            and msg.get("kind") == cmd.kind
            and msg.get("installation") == str(rt.installation)
            and msg.get("epoch") == str(rt.epoch)
            and msg.get("previous") == s.checkpoint
        )
        if cmd.kind == "checkpoint":
            bundle = await db.get(
                Bundle,
                UUID(msg["bundle"]),
                with_for_update=True,
                populate_existing=True,
            )
            if not bundle or not bundle.content:
                raise ValueError("missing")
            check(
                bundle.epoch == s.epoch
                and bundle.state == "sealed"
                and msg["number"] == s.number + 1 == bundle.number
                and msg["sha256"] == bundle.digest == sha256(bundle.content).hexdigest()
            )
            manifest = verify(bundle.content, rt.trusted)
            check(
                manifest["bundle"] == str(bundle.id)
                and manifest["installation"] == str(rt.installation)
                and manifest["epoch"] == str(s.epoch)
            )
            check(
                manifest["previous"] == s.checkpoint
                and manifest["number"] == bundle.number
            )
            bundle.receipt = outer
            bundle.state = "verified_external"
            s.number += 1
            s.checkpoint = bundle.digest
        else:
            check(
                s.frozen
                and msg.get("revision") == s.revision
                and msg.get("complete") is True
                and msg.get("rights_reconciled") is True
                and msg.get("freeze_closed") is True
            )
            holds = sorted(
                str(k)
                for k in await db.scalars(
                    select(Hold.id).where(Hold.released.is_(False))
                )
            )
            check(msg["holds"] == holds and msg["periods"] == s.periods)
            inventory = await validate_inventory(db, rt)
            check(
                msg["inventory"] == inventory
                and msg["freeze_inventory"] == inventory
                and type(msg["total"]) is int
                and 0 < msg["total"] <= 1000
                and all(type(i) is int for i in msg["parts"])
                and msg["parts"] == list(range(1, msg["total"] + 1))
                and msg["protection_digest"] == await protection_digest(db, s)
            )
            # A recovery manifest can add restrictions, never remove them.
            for item in msg["late_holds"]:
                from app.services.evidence.control import Selector

                interval = Selector.model_validate(
                    {k: item[k] for k in ("start", "end", "category")}
                )
                ref = UUID(item["id"])
                existing = await db.get(Hold, ref)
                check(existing is None)
                db.add(
                    Hold(
                        id=ref,
                        start=interval.start,
                        end=interval.end,
                        category=interval.category,
                    )
                )
            for category, days in msg["late_periods"].items():
                from app.core.config import settings
                import re

                check(
                    type(days) is int
                    and 0 <= days <= 3650
                    and re.fullmatch("[a-z_]{1,48}", category)
                )
                old = s.periods.get(category, settings.AUDIT_RETENTION_DAYS)
                s.periods = {
                    **s.periods,
                    category: 0 if not old or not days else max(old, days),
                }
            s.frozen = False
            s.paused = True
        await event(db, "reconciled", None, s.epoch, revision=s.revision)
    except (
        InvalidSignature,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
    ):
        raise ValueError("invalid custody receipt") from None


async def protection_digest(db: AsyncSession, s: Scope) -> str:
    rows = await db.scalars(
        select(Hold).where(Hold.released.is_(False)).order_by(Hold.id)
    )
    return digest(
        [
            s.periods,
            [
                [
                    str(v.id),
                    v.version,
                    utc(v.start).isoformat(),
                    utc(v.end).isoformat(),
                    v.category,
                ]
                for v in rows
            ],
        ]
    )


async def validate_inventory(db: AsyncSession, rt: Runtime) -> str:
    """Verify the actual bytes and ordering, then compare against independent custody."""
    from io import BytesIO
    from zipfile import ZipFile

    cursor = await db.stream_scalars(
        select(Bundle)
        .where(Bundle.number.is_not(None))
        .order_by(Bundle.epoch, Bundle.number)
        .execution_options(yield_per=1)
    )
    segments = []
    epoch = None
    last = None
    number = 0
    async for bundle in cursor:
        if bundle.epoch != epoch:
            epoch = bundle.epoch
            number = 0
            last = None
        if not bundle.content or sha256(bundle.content).hexdigest() != bundle.digest:
            raise ValueError("damaged segment")
        m = verify(bundle.content, rt.trusted)
        number += 1
        check(
            m["type"] == "custody"
            and m["epoch"] == str(epoch)
            and m["bundle"] == str(bundle.id)
            and m["number"] == number == bundle.number
            and m["previous"] == last
            and m["installation"] == str(rt.installation)
        )
        with ZipFile(BytesIO(bundle.content)) as zipped:
            members = [
                UUID(strict(i)["event"])
                for i in zipped.read("events.jsonl").splitlines()
            ]
        local = await db.scalars(
            select(Member.event).where(
                Member.epoch == epoch, Member.segment == bundle.id
            )
        )
        check(sorted(members) == sorted(local))
        segments.append([str(epoch), number, str(bundle.id), bundle.digest])
        last = bundle.digest
    return digest(segments)
