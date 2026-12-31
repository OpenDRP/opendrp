"""No registration on a default Celery app. Only local, generation-bound wake-ups."""

import asyncio
from datetime import timedelta
from sqlalchemy import select
from app.models import mssp as m
from app.models.evidence import now
from app.core.session_policy import utc
from .delivery import sync
from .host import isolated, sweep
from .security import runtime, suspend_if_unlicensed, close_access, event


def identity(host):
    return (str(host.evidence.installation), str(host.incarnation), host.epoch)


async def maintain(factory, host, context):
    isolated()
    if tuple(context) != identity(host):
        return "stale"
    async with factory() as db:
        await sweep(db, host)
        if await suspend_if_unlicensed(db, host):
            return "suspended"
        r = await runtime(db, host)
        for link in await db.scalars(
            select(m.Link).where(m.Link.status == "connected").with_for_update()
        ):
            peer = await db.scalar(
                select(m.Peer).where(
                    m.Peer.link == link.id,
                    m.Peer.epoch == link.epoch,
                    m.Peer.status == "active",
                )
            )
            if (
                not peer
                or utc(peer.until) <= now()
                or not peer.seen
                or utc(peer.seen) + timedelta(minutes=2) <= now()
            ):
                await close_access(db, link, "unreachable")
                link.version += 1
                r.revision += 1
                link.status = "unreachable"
                await event(
                    db, "control", link.id, op="unreachable", revision=r.revision
                )
        await db.commit()
        if host.mode == "customer":
            # A lost acknowledgement must not require a new interactive
            # command. Yield to the next wake-up after a bounded batch.
            for _ in range(40):
                if not await sync(db, host):
                    break
        return "checked"


def register_mssp(worker, host, factory):
    isolated()
    if "mssp.tick" in worker.tasks:
        raise RuntimeError("isolated worker required")

    @worker.task(name="mssp.tick", shared=False, acks_late=True, ignore_result=True)
    def tick(deployment, incarnation, epoch):
        return asyncio.run(maintain(factory, host, (deployment, incarnation, epoch)))

    worker.conf.beat_schedule = {
        **(worker.conf.beat_schedule or {}),
        "mssp-contact": dict(
            task=tick.name,
            args=identity(host),
            schedule=2.0 if host.mode == "customer" else 60.0,
        ),
    }
