"""Explicitly registered only on an isolated worker until application integration."""
from uuid import UUID

from celery import Celery
from sqlalchemy.exc import SQLAlchemyError

from app.core.audit import AuditPersistenceError
from app.core.celery_app import async_task
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.services.access_reports import Archive
from app.tasks.report_tasks import _report_execution_lock


def dispatch(app: Celery, report_id: UUID) -> None:
    """Only after Archive.submit commits. Reuse this ID after an uncertain send."""
    app.send_task("reports.restricted", args=[str(report_id)], queue="reports", ignore_result=True)


def register_archive_task(app: Celery):
    @app.task(
        name="reports.restricted", shared=False, acks_late=True, reject_on_worker_lost=True, ignore_result=True,
        soft_time_limit=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 10,
        time_limit=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 30,
        autoretry_for=(ConnectionError, TimeoutError, OSError), max_retries=1, retry_backoff=True,
    )
    @async_task
    async def generate(report_id: str) -> None:
        try:
            rid = UUID(report_id)
            async with _report_execution_lock(rid) as acquired:
                if acquired:
                    async with AsyncSessionLocal() as db:
                        await Archive(db).execute(rid)
        except (SQLAlchemyError, AuditPersistenceError, OSError, TimeoutError):
            raise ConnectionError("report_state_unavailable") from None
        except Exception:
            raise RuntimeError("report_unavailable") from None

    return generate
