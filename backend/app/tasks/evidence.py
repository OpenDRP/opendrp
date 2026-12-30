"""Worker factory for explicit isolated deployments. No production task registration."""

from uuid import UUID
from fastapi import HTTPException
from sqlalchemy import select

from app.core.celery_app import async_task
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.evidence import Scope, Operation
from app.services.evidence.archive import publish, seal
from app.services.evidence.control import Runtime, event, locked, check
from app.services.evidence.delivery import send
from app.services.evidence.retention import expire_copies


async def issue(rt: Runtime, ref: UUID) -> None:
    async with AsyncSessionLocal() as db:
        try:
            await publish(db, rt, ref)
        except (HTTPException, ValueError):
            await db.rollback()
            item = await db.get(
                Operation, ref, with_for_update=True, populate_existing=True
            )
            if item and item.epoch == rt.epoch and item.state == "queued":
                item.state = "cancelled"
                await event(db, "failed", item.actor, ref, reason="issuance_cancelled")
                await db.commit()


async def sweep(rt: Runtime, mode: str) -> int:
    async with AsyncSessionLocal() as db:
        scope = await db.get(Scope, 1)
        if not scope or scope.frozen:
            return 0
        check(scope.epoch == rt.epoch and scope.installation == rt.installation, 503)
        if mode == "delivery":
            return await send(db, rt)
        if mode == "archive":
            return int(bool(scope.archive and await seal(db, rt)))
        if mode != "cases":
            raise ValueError("Unknown operation")
        scope = await locked(db, rt)
        count = await expire_copies(db, scope)
        refs = list(
            await db.scalars(
                select(Operation.id)
                .where(Operation.epoch == rt.epoch, Operation.state == "queued")
                .order_by(Operation.created)
                .limit(8)
            )
        )
        await db.commit()
    for ref in refs:
        await issue(rt, ref)
    return len(refs) + count


def register(worker, rt: Runtime):
    """Only a local composition supplies the private runtime. Messages carry a mode."""
    if (
        settings.APP_ENV not in ("integration", "test")
        or "audit_evidence_tick" in worker.tasks
    ):
        raise RuntimeError("isolated evidence worker required")

    @worker.task(
        name="audit_evidence_tick",
        acks_late=True,
        reject_on_worker_lost=True,
        shared=False,
    )
    @async_task
    async def tick(mode: str) -> int:
        return await sweep(rt, mode)

    for mode, seconds in (("archive", 300), ("delivery", 1), ("cases", 5)):
        worker.add_periodic_task(seconds, tick.s(mode), name="evidence-" + mode)
    return tick
