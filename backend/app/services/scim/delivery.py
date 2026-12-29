"""Local verification of a committed withdrawal. No positive effect runs in a worker."""

from uuid import UUID
from celery import Celery
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.celery_app import async_task
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.scim import Change, Impact, Outbox, Source
from app.services.identity import installation
from app.services.scim.common import CONFIRM_REDUCTION, audit, locked, now, touch


async def drain(db: AsyncSession) -> int:
    policy = await locked(db)
    deployment = UUID((await installation(db)).deployment_id)
    batch = list(
        await db.execute(
            select(Outbox, Source, Change, Impact)
            .join(Source, Source.id == Outbox.source_id)
            .join(Change, Change.id == Outbox.change_id)
            .join(Impact, (Impact.change_id == Change.id) & (Impact.target_id == Outbox.subject_id))
            .where(Outbox.installation_id == deployment, Outbox.state == "pending", Outbox.next_at <= now())
            .order_by(Outbox.created_at, Outbox.id)
            .limit(100)
            .with_for_update(of=Outbox, skip_locked=True)
        )
    )
    for item, source, event, impact in batch:
        current = (
            item.action == CONFIRM_REDUCTION
            and source.generation == event.generation == item.generation
            and policy.revision >= impact.current == item.effect_version == event.revision
            and event.outcome == "changed"
            and event.source_id == item.source_id == impact.source_id
        )
        item.state = "confirmed" if current else "discarded"
        item.attempts += 1
        touch(item, now())
        await audit(
            db,
            "outbox",
            event.correlation,
            item.state,
            revision=event.revision,
            source_id=str(source.id),
            target_id=str(item.subject_id),
        )
    await db.commit()
    return len(batch)


def register_directory_task(app: Celery):
    if settings.APP_ENV not in ("test", "integration"):
        raise RuntimeError("Directory tasks require an isolated worker")

    @app.task(
        name="directory.confirm",
        shared=False,
        acks_late=True,
        reject_on_worker_lost=True,
        ignore_result=True,
        soft_time_limit=30,
        time_limit=45,
    )
    @async_task
    async def confirm() -> None:
        async with AsyncSessionLocal() as db:
            await drain(db)

    return confirm
