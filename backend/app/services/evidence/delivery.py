"""Bounded local Syslog/TLS outbox. Socket drain is not a receiver receipt."""

from __future__ import annotations
import asyncio
import ipaddress
import random
import socket
import ssl
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.evidence import Delivery, Scope, Attempt, now
from app.core.session_policy import utc
from app.services.evidence.control import (
    Destination,
    Runtime,
    feature,
    locked,
    canonical,
    public_row,
    event,
)

LIMIT = 100000
BYTES = 256 * 1024 * 1024
BATCH = 200


def frame(rt: Runtime, row: AuditLog) -> bytes:
    item = public_row(row, str)
    fields = {k: item[k] for k in ("action", "event", "actor_kind", "outcome", "stage")}
    fields.update(
        schema=1,
        epoch=str(rt.epoch),
        installation=str(rt.installation),
        category=item["action"].partition(".")[0],
    )
    stamp = utc(row.timestamp).isoformat(timespec="microseconds").replace("+00:00", "Z")
    msg = f"<134>1 {stamp} - OpenDRP - audit - ".encode() + canonical(fields)
    data = str(len(msg)).encode() + b" " + msg
    if len(data) > 2048:
        raise ValueError("invalid_projection")
    return data


async def connect(dest: Destination):
    ip = ipaddress.ip_address(dest.address)
    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or getattr(ip, "ipv4_mapped", None)
        or "%" in dest.address
        or not dest.host
        or not 1 <= dest.port <= 65535
    ):
        raise ValueError("not_permitted")
    records = await asyncio.get_running_loop().getaddrinfo(
        dest.host, dest.port, type=socket.SOCK_STREAM
    )
    if {ipaddress.ip_address(r[4][0]) for r in records} != {ip}:
        raise ValueError("unexpected_dns")
    ctx = ssl.create_default_context(cadata=dest.ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    _, writer = await asyncio.open_connection(
        str(ip), dest.port, ssl=ctx, server_hostname=dest.host, ssl_handshake_timeout=5
    )
    return writer


async def usage(db: AsyncSession) -> tuple[int, int]:
    n, size = (
        await db.execute(
            select(func.count(), func.coalesce(func.sum(Delivery.size), 0)).where(
                Delivery.state != "transport_written"
            )
        )
    ).one()
    return n, size


async def enabled(db: AsyncSession, s: Scope, rt: Runtime) -> bool:
    if s.frozen or s.paused:
        return False
    try:
        version = await feature(db, s, "resume")
        if rt.channel(s.destination, version) and s.since:
            return True
    except HTTPException as exc:
        if exc.status_code != 403:
            raise
    s.paused = True
    s.revision += 1
    await event(db, "failed", None, s.epoch, reason="channel_unavailable")
    return False


@dataclass(frozen=True)
class Batch:
    lease: UUID
    destination: Destination
    generation: int
    frames: dict[UUID, bytes]


async def reserve(db: AsyncSession, rt: Runtime) -> Batch | None:
    s = await locked(db, rt)
    if not await enabled(db, s, rt):
        await db.commit()
        return None
    key = (Delivery.epoch == s.epoch, Delivery.generation == s.generation)
    exists = select(Delivery.event).where(*key, Delivery.event == AuditLog.id).exists()
    newer = (
        select(AuditLog)
        .where(
            ~exists, AuditLog.recorded_at >= s.since, AuditLog.event_class != "evidence"
        )
        .order_by(AuditLog.recorded_at, AuditLog.id)
        .limit(BATCH)
    )
    rows = list(await db.scalars(newer))
    n, total = await usage(db)
    # At capacity manual resume must drain existing work before discovering new IDs.
    if max(n / LIMIT, total / BYTES) >= 0.9 and s.gap is not None:
        rows = []
    for row in rows:
        size = len(frame(rt, row))
        if n >= LIMIT or total + size > BYTES:
            s.paused = True
            s.gap = s.gap or now()
            s.revision += 1
            await event(db, "failed", None, s.epoch, reason="delivery_capacity")
            await db.commit()
            return None
        n += 1
        total += size
        db.add(
            Delivery(epoch=s.epoch, generation=s.generation, event=row.id, size=size)
        )
    await db.flush()
    pairs = await db.execute(
        select(Delivery, AuditLog)
        .join(AuditLog, Delivery.event == AuditLog.id)
        .where(
            *key,
            Delivery.available <= now(),
            Delivery.state.in_(("pending", "retry_wait", "leased")),
        )
        .order_by(Delivery.available, Delivery.event)
        .limit(BATCH)
        .with_for_update(of=Delivery)
    )
    lease = uuid4()
    frames = {}
    for item, log in pairs:
        if item.tries >= 12:
            item.state = "dead"
            continue
        item.lease = lease
        item.tries += 1
        item.state = "leased"
        item.available = now() + timedelta(seconds=25)
        frames[item.event] = frame(rt, log)
        db.add(
            Attempt(
                event=item.event,
                generation=s.generation,
                epoch=s.epoch,
                result="leased",
            )
        )
    batch = Batch(
        lease,
        rt.destinations[
            rt.channel(s.destination, await feature(db, s, "resume")) or ""
        ],
        s.generation,
        frames,
    )
    await db.commit()
    return batch if frames else None


async def permitted(db: AsyncSession, rt: Runtime, b: Batch) -> bool:
    s = await locked(db, rt)
    ok = (
        s.generation == b.generation
        and await enabled(db, s, rt)
        and rt.destinations.get(
            rt.channel(s.destination, await feature(db, s, "resume")) or ""
        )
        == b.destination
    )
    if ok:
        count = await db.scalar(
            select(func.count())
            .select_from(Delivery)
            .where(
                Delivery.epoch == rt.epoch,
                Delivery.generation == b.generation,
                Delivery.state == "leased",
                Delivery.lease == b.lease,
                Delivery.available > now() + timedelta(seconds=5),
            )
        )
        ok = count == len(b.frames)
    await db.commit()
    return ok


async def finish(db: AsyncSession, rt: Runtime, b: Batch, result: str) -> int:
    s = await locked(db, rt)
    if s.generation != b.generation:
        await db.rollback()
        return 0
    rows = list(
        await db.scalars(
            select(Delivery)
            .where(
                Delivery.epoch == rt.epoch,
                Delivery.generation == b.generation,
                Delivery.state == "leased",
                Delivery.lease == b.lease,
                Delivery.available > now(),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    for row in rows:
        row.lease = None
        db.add(
            Attempt(
                event=row.event, epoch=rt.epoch, generation=b.generation, result=result
            )
        )
        if result == "transport_written":
            row.state = result
            row.reason = None
        else:
            row.reason = result
            row.state = "dead" if row.tries >= 12 else "retry_wait"
            delay = min(300, 2**row.tries)
            row.available = now() + timedelta(seconds=random.uniform(delay / 2, delay))
    if rows and (
        result == "trust"
        or (result == "unavailable" and any(i.tries >= 5 for i in rows))
    ):
        s.paused = True
        s.revision += 1
        await event(db, "failed", None, s.epoch, reason=result)
    await db.commit()
    return len(rows)


async def send(db: AsyncSession, rt: Runtime) -> int:
    b = await reserve(db, rt)
    if b is None:
        return 0
    writer = None
    result = "unavailable"
    try:
        writer = await asyncio.wait_for(connect(b.destination), 5)
        if await permitted(db, rt, b):
            writer.write(b"".join(b.frames.values()))
            await asyncio.wait_for(writer.drain(), 5)
            result = "transport_written"
        else:
            result = "paused"
    except (ssl.SSLError, ValueError, FileNotFoundError):
        result = "trust"
    except (TimeoutError, OSError):
        pass
    finally:
        if writer is not None:
            writer.close()
    return await finish(db, rt, b, result)
