import asyncio
from contextlib import asynccontextmanager
import hashlib
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import sqlalchemy as sa
from sqlalchemy.exc import SQLAlchemyError
import structlog
from sqlalchemy import update

from app.core.config import settings

from app.core.celery_app import async_task, celery_app

log = structlog.get_logger()


class ReportDeletedDuringGeneration(RuntimeError):
    """The report row disappeared while its PDF was being produced.

    Reported as this instead of letting SQLAlchemy's ``StaleDataError`` escape:
    the underlying situation is ordinary (a report was deleted while it was
    generating), and the previous code surfaced it as
    "Session's transaction has been rolled back due to a previous exception
    during flush" — because the failure handler tried to write ``failed`` on the
    session the failed flush had already poisoned.
    """

    def __init__(self, report_id) -> None:
        super().__init__(
            f"report {report_id} was deleted while it was being generated; "
            "nothing was left to update"
        )


def _completed_report_result(report, job_id: str | None) -> dict | None:
    """Return a stable result for a redelivered task whose artifact exists."""
    from app.core.artifact_path import resolve_artifact

    stored = getattr(report, "file_path", None)
    if getattr(report, "status", None) != "completed" or not stored:
        return None
    if resolve_artifact(stored) is None:
        return None
    return {
        "status": "completed",
        "report_id": str(report.id),
        "file": stored,
        "job_id": job_id,
    }


def _discard_artifact(stored: str | None) -> None:
    """Remove a PDF that no report row references any more.

    The stored value goes through the same containment check as a download. A
    cleanup path is not a reason to unlink whatever a string in a column happens
    to point at: "the platform deletes only what it can prove it wrote" is the
    property that makes this call site safe to keep.
    """
    from app.core.artifact_path import resolve_artifact

    if not stored:
        return
    resolved = resolve_artifact(stored)
    if resolved is None:
        log.warning("report_orphan_artifact_kept", file=stored)
        return
    try:
        os.remove(resolved)
    except FileNotFoundError:
        return
    except OSError as exc:
        log.warning("report_orphan_artifact_kept", file=stored, err=str(exc)[:200])


async def _discard_artifact_with_intent(db, stored: str | None) -> None:
    """Delete an unreferenced PDF or persist a cleanup intent if unlink fails."""
    from app.core.artifact_path import artifact_filename, classify_artifact, REASON_MISSING
    from app.models import ReportArtifactCleanup

    if not stored:
        return
    try:
        report_id = uuid.UUID(str(stored).removesuffix(".pdf"))
        if stored != artifact_filename(report_id):
            return
    except (ValueError, TypeError, AttributeError):
        return

    # The corresponding report was deleted during generation. Ensure the
    # durable tombstone exists before unlink so a transient filesystem error
    # remains recoverable by retention.
    intent = await db.get(ReportArtifactCleanup, stored)
    if intent is None:
        intent = ReportArtifactCleanup(artifact_name=stored, report_id=report_id)
        db.add(intent)
    await db.commit()

    resolved, reason = classify_artifact(stored)
    if resolved is None:
        if reason == REASON_MISSING:
            await db.execute(sa.delete(ReportArtifactCleanup).where(ReportArtifactCleanup.artifact_name == stored))
            await db.commit()
        return
    try:
        await asyncio.to_thread(os.remove, resolved)
    except FileNotFoundError:
        pass
    except OSError as exc:
        intent = await db.get(ReportArtifactCleanup, stored)
        if intent is not None:
            intent.report_id = report_id
            intent.attempts += 1
            intent.last_error = str(exc)[:500]
            intent.available_at = datetime.now(timezone.utc) + timedelta(minutes=2)
        await db.commit()
        log.warning("report_orphan_artifact_kept", file=stored, err=str(exc)[:200])
    else:
        await db.execute(
            sa.delete(ReportArtifactCleanup).where(
                ReportArtifactCleanup.artifact_name == stored
            )
        )
        await db.commit()


async def _set_status(
    db,
    report_id,
    *,
    status: str,
    file_path: str | None = None,
    is_truncated: bool | None = None,
    truncation_metadata: dict | None = None,
    audit_event: dict | None = None,
    job_id: str | None = None,
    job_status: str | None = None,
    job_error_message: str | None = None,
    job_result_summary: dict | None = None,
    expected: tuple[str, datetime | None] | None = None,
    started_at: datetime | None = None,
) -> bool:
    """Move a report to a state, returning False when the row no longer exists.

    Written as an explicit ``UPDATE`` with a row-count check rather than an ORM
    mutation: the task loads the row, then spends seconds building the PDF, and
    the row can be deleted in that window. An ORM flush would raise
    ``StaleDataError`` ("UPDATE ... expected to update 1 row(s); 0 were
    matched"), which is a *race that callers must handle*, not an internal
    error. Reporting a missing row as ``False`` keeps that decision with the
    caller.
    """
    from app.core.artifact_path import artifact_filename
    from app.models import Report, ReportArtifactCleanup

    values: dict = {"status": status}
    if status == "generating":
        values["generation_started_at"] = started_at or datetime.now(timezone.utc)
        values["file_path"] = ""
    elif status == "failed" and file_path is None:
        values["file_path"] = ""
    if file_path is not None:
        values["file_path"] = file_path
    if is_truncated is not None:
        values["is_truncated"] = is_truncated
        values["truncation_metadata"] = truncation_metadata
    if status in {"completed", "failed"}:
        values["generation_started_at"] = None
    elif status == "pending":
        values["generation_started_at"] = None
    statement = update(Report).where(Report.id == report_id, Report.status != "deleted")
    if expected is not None:
        statement = statement.where(
            Report.status == expected[0], Report.generation_started_at == expected[1],
        )
    result = await db.execute(statement.values(**values))

    if (result.rowcount or 0) == 0:
        await db.rollback()
        return False
    canonical = artifact_filename(report_id)
    if status == "generating":
        # Durable cleanup covers a worker lost after atomic file publication
        # but before its completion transaction. Retention skips live reports.
        deadline = values["generation_started_at"] + timedelta(
            seconds=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 60,
        )
        intent = await db.get(ReportArtifactCleanup, canonical)
        if intent is None:
            db.add(ReportArtifactCleanup(artifact_name=canonical, report_id=report_id, available_at=deadline))
        else:
            intent.available_at = deadline
    elif status == "completed":
        await db.execute(sa.delete(ReportArtifactCleanup).where(
            ReportArtifactCleanup.artifact_name == canonical,
        ))
    if job_id and job_status:
        from uuid import UUID
        from app.models import Job

        values = {"status": job_status}
        if job_status in {"pending", "running"}:
            values.update(finished_at=None, error_message=None)
            if job_status == "running":
                values["started_at"] = datetime.now(timezone.utc)
        else:
            values.update(
                finished_at=datetime.now(timezone.utc),
                error_message=job_error_message,
            )
        if job_result_summary is not None:
            values["result_summary"] = job_result_summary
        await db.execute(
            update(Job).where(Job.id == UUID(job_id)).values(**values)
        )
    if audit_event is not None:
        await _enqueue_report_audit(db, **audit_event)
    await db.commit()
    return True


async def _enqueue_report_audit(
    db,
    *,
    event_key: str,
    action: str,
    report_id,
    job_id: str | None,
    details: dict,
) -> None:
    """Persist a unique, retryable audit intent with its lifecycle change."""
    from app.models import AuditLog, ReportAuditOutbox
    from sqlalchemy import select

    exists = await db.scalar(
        select(ReportAuditOutbox.id).where(ReportAuditOutbox.event_key == event_key)
    )
    if exists is None:
        delivered = await db.scalar(select(AuditLog.id).where(
            AuditLog.action == action, AuditLog.details["event_key"].as_string() == event_key,
        ).limit(1))
        if delivered is not None:
            return
        db.add(
            ReportAuditOutbox(
                event_key=event_key,
                action=action,
                report_id=report_id,
                job_id=uuid.UUID(str(job_id)) if job_id else None,
                details=details,
            )
        )


async def deliver_report_audit_outbox(db, *, now=None, batch_size: int = 100) -> int:
    """Append durable report outcomes to the signed audit chain exactly once."""
    from datetime import timedelta

    from app.core.audit import AuditLogger
    from app.models import ReportAuditOutbox
    from sqlalchemy import select

    moment = now or datetime.now(timezone.utc)
    delivered = 0
    # Commit each event while its own row lock is held. A batch lock is
    # released on the first commit, so previously read rows cannot be trusted.
    for _ in range(batch_size):
        statement = (
            select(ReportAuditOutbox)
            .where(ReportAuditOutbox.available_at <= moment)
            .order_by(ReportAuditOutbox.created_at, ReportAuditOutbox.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if db.get_bind().dialect.name == "sqlite":
            # SQLite does not support FOR UPDATE. The no-op UPDATE acquires its
            # write transaction before the selected event is read.
            claimed = await db.execute(
                update(ReportAuditOutbox)
                .where(ReportAuditOutbox.id == statement.with_only_columns(ReportAuditOutbox.id).scalar_subquery())
                .values(available_at=ReportAuditOutbox.available_at)
                .returning(ReportAuditOutbox.id)
            )
            claimed_id = claimed.scalar_one_or_none()
            event = await db.get(ReportAuditOutbox, claimed_id, populate_existing=True) if claimed_id else None
        else:
            event = (await db.execute(statement)).scalar_one_or_none()
        if event is None:
            await db.rollback()
            break
        event_id = event.id
        report_id = event.report_id
        event_key = event.event_key
        action = event.action
        details = {**event.details, "event_key": event_key}
        try:
            await AuditLogger.emit(
                db,
                action=action,
                ip_address="internal:celery",
                user_id=None,
                details=details,
                require_persistence=True,
                commit=False,
            )
            await db.delete(event)
            await db.commit()
            delivered += 1
        except Exception as exc:
            await db.rollback()
            try:
                retry = await db.get(ReportAuditOutbox, event_id)
                if retry is not None:
                    retry.attempts += 1
                    retry.last_error = type(exc).__name__[:200]
                    retry.available_at = moment + timedelta(
                        minutes=min(60, 2 ** min(retry.attempts, 6))
                    )
                    await db.commit()
            except Exception:
                await db.rollback()
            log.error(
                "report_outcome_audit_pending",
                report_id=str(report_id),
                event_key=event_key,
                error_type=type(exc).__name__,
            )
            break
    return delivered


@asynccontextmanager
async def _report_execution_lock(report_id: uuid.UUID):
    """A live PostgreSQL worker owns the report until its connection closes.

    A separate session lock survives the snapshot's COMMIT and is released on
    process death. SQLite relies on the conditional timestamp claim below.
    """
    from app.core.database import engine

    if engine.dialect.name != "postgresql":
        yield True
        return
    key = int.from_bytes(hashlib.blake2b(report_id.bytes, digest_size=8, person=b"OpenDRP.report").digest(),
                         byteorder="big", signed=True)
    async with engine.connect() as connection:
        acquired = False
        try:
            acquired = bool(await connection.scalar(sa.text("SELECT pg_try_advisory_lock(:key)"), {"key": key}))
            await connection.commit()
            yield acquired
        finally:
            if acquired:
                try:
                    await connection.execute(sa.text("SELECT pg_advisory_unlock(:key)"), {"key": key})
                    await connection.commit()
                except Exception:
                    # Returning a connection with an unknown lock state to the
                    # pool would strand the report across later deliveries.
                    await connection.invalidate()


async def _deliver_outcomes(db) -> None:
    try:
        await deliver_report_audit_outbox(db, batch_size=100)
    except SQLAlchemyError:
        await db.rollback()
        log.warning("report_outcome_audit_unavailable")


async def _cleanup_owned_artifact(db, report_id: uuid.UUID) -> None:
    from app.core.artifact_path import artifact_filename
    from app.models import Report

    try:
        report = await db.get(Report, report_id, populate_existing=True)
        if report is None or report.status in {"failed", "deleted"}:
            await _discard_artifact_with_intent(db, artifact_filename(report_id))
    except SQLAlchemyError:
        # The intent from the claim remains durable for the retention sweep.
        await db.rollback()
        log.warning("report_artifact_cleanup_pending", report_id=str(report_id))


@celery_app.task(
    name="generate_report",
    bind=True,
    acks_late=True,
    reject_on_worker_lost=True,
    soft_time_limit=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 10,
    time_limit=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 30,
    max_retries=1,
    autoretry_for=(TimeoutError, ConnectionError, OSError),
    retry_backoff=True,
    retry_jitter=True,
)
@async_task
async def generate_report_task(
    self, report_id: str, user_id: str = "", user_email: str = "", job_id: str | None = None,
):
    # Old messages can still carry positional identity hints. Never trust them.
    rid = uuid.UUID(report_id)
    try:
        async with _report_execution_lock(rid) as acquired:
            if not acquired:
                return {"status": "already_running", "report_id": report_id, "job_id": job_id}
            return await _generate_report(self, rid, job_id)
    except SQLAlchemyError:
        # Includes loss of database connectivity before the claim. An
        # unconfirmed DB outcome is never reported as completed.
        raise ConnectionError("report_state_unavailable") from None


async def _generate_report(task, rid: uuid.UUID, job_id: str | None):
    from fastapi import HTTPException

    from app.core.database import AsyncSessionLocal
    from app.core.permissions import Capability
    from app.models import AccessReportProof, Job, Report, ReportBrandingVersion, User
    from app.services.report_branding import ReportBrandingService
    from app.services.report_executive import ExecutivePresentation
    from app.services.report_service import ReportService
    from app.tasks.retention_tasks import abandoned_generation_cutoff

    report_id = str(rid)
    async with AsyncSessionLocal() as db:
        r = await db.get(Report, rid)
        if not r or r.status in {"deleted", "restricted"} or await db.get(AccessReportProof, rid) is not None:
            return {"error": "not_found", "job_id": job_id}
        existing = _completed_report_result(r, job_id)
        if existing is not None:
            return {**existing, "is_truncated": r.is_truncated, "truncation": r.truncation_metadata}
        if r.status == "completed":
            # A missing artifact is an integrity incident. A redelivery must
            # not render a new PDF for a historical completed report.
            return {"error": "artifact_unavailable", "report_id": report_id, "job_id": job_id}
        if r.status == "failed":
            return {"status": "failed", "report_id": report_id, "job_id": job_id}

        template, created_by = r.template, r.created_by
        # Resolve bound work by the durable report link, not an optional broker id.
        from sqlalchemy import select as select_job

        bound = (await db.scalars(select_job(Job).where(
            Job.job_type == "report.generate", Job.params["report_id"].as_string() == report_id,
            Job.session_authority.is_not(None),
        ))).one_or_none()
        if bound is not None and (str(bound.id) != job_id or bound.created_by != created_by):
            return {"error": "report_job_mismatch", "report_id": report_id, "job_id": job_id}
        sections, branding_version = r.sections, r.branding_version
        if template == "executive_v1":
            try:
                job = await db.get(Job, uuid.UUID(job_id)) if job_id else None
            except ValueError:
                job = None
            if (
                job is None or job.job_type != "report.generate"
                or not isinstance(job.params, dict) or job.params.get("report_id") != report_id
            ):
                return {"error": "report_job_mismatch", "report_id": report_id, "job_id": job_id}
        started = datetime.now(timezone.utc)
        if r.status == "generating" and db.get_bind().dialect.name == "sqlite":
            prior = r.generation_started_at
            if prior and prior.replace(tzinfo=timezone.utc) > abandoned_generation_cutoff(now=started):
                return {"status": "already_running", "report_id": report_id, "job_id": job_id}
        if r.status not in {"pending", "generating"}:
            return {"error": "invalid_report_state", "report_id": report_id, "job_id": job_id}
        if not await _set_status(
            db, rid, status="generating", expected=(r.status, r.generation_started_at),
            started_at=started, job_id=job_id, job_status="running" if job_id else None,
        ):
            return {"status": "claim_lost", "report_id": report_id, "job_id": job_id}

        async def current_actor(session, *, lock=False):
            if bound is not None:
                from app.services.legacy_effects import verify_work

                try:
                    await verify_work(session, bound.session_authority, created_by)
                except HTTPException:
                    raise ValueError("report_actor_forbidden") from None
            actor = await session.get(User, created_by, populate_existing=True,
                                      with_for_update={"read": True} if lock else None) if created_by else None
            if actor is None or actor.must_enrol_mfa or not ReportBrandingService.actor_allowed(
                actor, Capability.VIEW_PLATFORM,
            ):
                raise ValueError("report_actor_forbidden")
            if template == "executive_v1":
                try:
                    await ReportBrandingService(session).require_feature(lock=lock)
                except HTTPException as exc:
                    if exc.status_code == 503:
                        raise ConnectionError("license_unavailable") from None
                    raise ValueError(str(exc.detail)) from None
            return actor

        async def publish(temporary, target):
            await current_actor(db, lock=True)
            # Serialize the final rename with DELETE and retention using a
            # fenced write on the current attempt. Hold its row lock until
            # the Report/Job/outbox completion transaction commits.
            owned = await db.execute(update(Report).where(
                Report.id == rid, Report.status == "generating", Report.generation_started_at == started,
            ).values(generation_started_at=started))
            if not owned.rowcount:
                await db.rollback()
                raise ReportDeletedDuringGeneration(rid)
            os.replace(temporary, target)

        generation_started = time.monotonic()
        owner = ("generating", started)
        try:
            presentation = None
            # Release this transaction before collecting the MVCC snapshot.
            async with AsyncSessionLocal() as authorization_db:
                actor = await current_actor(authorization_db)
                user_email = actor.email
                if template == "executive_v1":
                    if branding_version is None or not isinstance(sections, list):
                        raise ValueError("invalid_branding_snapshot")
                    profile = await authorization_db.get(ReportBrandingVersion, branding_version)
                    if profile is None:
                        raise ValueError("branding_unavailable")
                    presentation = ExecutivePresentation(
                        sections=tuple(sections), version=profile.version,
                        display_name=profile.display_name, accent_color=profile.accent_color,
                        logo_png=profile.logo_png,
                    )
                elif template != "standard":
                    raise ValueError("unsupported_report_template")
            service = ReportService(db, publish=publish)
            if presentation is None:
                generated = await service.generate_and_save(report_id=report_id, user_email=user_email)
            else:
                generated = await service.generate_and_save(
                    report_id=report_id, user_email=user_email, presentation=presentation,
                )
            fp, metadata = generated if isinstance(generated, tuple) else (generated, None)
            is_truncated = bool(metadata.get("truncated")) if isinstance(metadata, dict) else False
            counts = (metadata or {}).get("sections", {}) if isinstance(metadata, dict) else {}
            if not await _set_status(
                db, rid, expected=owner, status="completed", file_path=fp,
                is_truncated=is_truncated, truncation_metadata=metadata,
                job_id=job_id, job_status="success" if job_id else None,
                job_result_summary={"status": "completed", "report_id": report_id, "file": fp,
                                    "job_id": job_id, "is_truncated": is_truncated, "truncation": metadata},
                audit_event={
                    "event_key": f"{rid}:report.generate.completed",
                    "action": "report.generate.completed", "report_id": rid, "job_id": job_id,
                    "details": {
                        "report_id": report_id, "job_id": job_id, "status": "completed",
                        "is_truncated": is_truncated,
                        "duration_ms": max(0, int((time.monotonic() - generation_started) * 1000)),
                        "included_rows": sum(section.get("included", 0) for section in counts.values()),
                        "total_rows": sum(section.get("total", 0) for section in counts.values()),
                    },
                },
            ):
                raise ReportDeletedDuringGeneration(rid)
        except Exception as exc:
            await db.rollback()
            # A database commit may have succeeded before its connection failed.
            # Resolve the persisted outcome before trying to fail or clean it.
            current = await db.get(Report, rid, populate_existing=True)
            if current and current.status == "completed":
                existing = _completed_report_result(current, job_id)
                if existing is not None:
                    result = {**existing, "is_truncated": current.is_truncated, "truncation": current.truncation_metadata}
                    await _deliver_outcomes(db)
                    return result
                return {"error": "artifact_unavailable", "report_id": report_id, "job_id": job_id}
            if current is None or current.status == "deleted":
                await _cleanup_owned_artifact(db, rid)
                if template == "executive_v1":
                    raise ReportDeletedDuringGeneration(rid) from None
                raise ReportDeletedDuringGeneration(rid) from exc
            retryable = isinstance(exc, (TimeoutError, ConnectionError, OSError, SQLAlchemyError))
            retries = int(getattr(getattr(task, "request", None), "retries", 0) or 0)
            will_retry = retryable and retries < int(getattr(task, "max_retries", 0) or 0)
            safe_errors = {
                "license_unavailable", "license_feature_unavailable", "report_actor_forbidden",
                "branding_unavailable", "invalid_branding_snapshot", "invalid_report_sections",
                "invalid_logo", "normalized_logo_too_large", "pdf_unsupported_text",
            }
            code = str(exc) if str(exc) in safe_errors else (
                "report_generation_timeout" if isinstance(exc, TimeoutError) else
                "report_storage_unavailable" if isinstance(exc, OSError) else
                "report_state_unavailable" if isinstance(exc, SQLAlchemyError) else
                "report_generation_failed"
            )
            log.error("report_retry_scheduled" if will_retry else "report_failed",
                      err=code if template == "executive_v1" else str(exc)[:500],
                      report_id=report_id, job_id=job_id, retryable=retryable, retries=retries)
            status = "pending" if will_retry else "failed"
            action = "report.generate.retry" if will_retry else "report.generate.failed"
            if not await _set_status(
                db, rid, expected=owner, status=status,
                job_id=job_id, job_status="pending" if will_retry else "error",
                job_error_message=None if will_retry else (
                    code if template == "executive_v1" else "report_generation_failed"
                ),
                audit_event={
                    "event_key": f"{rid}:{action}:{retries + 1}",
                    "action": action, "report_id": rid, "job_id": job_id,
                    "details": {
                        "report_id": report_id, "job_id": job_id, "status": status,
                        "error_type": type(exc).__name__, "retryable": retryable,
                        "attempt": retries + 1,
                        "duration_ms": max(0, int((time.monotonic() - generation_started) * 1000)),
                    },
                },
            ):
                await _cleanup_owned_artifact(db, rid)
                if template == "executive_v1":
                    raise ReportDeletedDuringGeneration(rid) from None
                raise ReportDeletedDuringGeneration(rid) from exc
            if not will_retry:
                await _cleanup_owned_artifact(db, rid)
            await _deliver_outcomes(db)
            if template == "executive_v1":
                # Celery itself logs exceptions and serializes them. Preserve
                # the bounded retry classification but expose only safe codes.
                if retryable:
                    raise ConnectionError(code) from None
                raise ValueError(code) from None
            if isinstance(exc, SQLAlchemyError):
                raise ConnectionError("report_state_unavailable") from None
            raise

        await _deliver_outcomes(db)
        return {"status": "completed", "report_id": report_id, "file": fp, "job_id": job_id,
                "is_truncated": is_truncated, "truncation": metadata}



async def _acquire_weekly_digest_guard(week_key: str) -> bool:
    """Acquire an idempotent Redis dedup lock for the ISO week digest."""
    try:
        import redis.asyncio as aioredis

        redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            acquired = await redis.set(
                f"opendrp:weekly_exec_digest:{week_key}",
                "1",
                ex=8 * 24 * 3600,
                nx=True,
            )
            return bool(acquired)
        finally:
            await redis.aclose()
    except Exception:
        return True


@celery_app.task(
    name="send_weekly_executive_digest",
    time_limit=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 30,
    soft_time_limit=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 10,
)
@async_task
async def send_weekly_executive_digest(force: bool = False) -> dict:
    """Generate the weekly 7-day Executive Summary PDF and notify configured channels.

    Idempotent per ISO week via Redis NX guard so worker restarts or beat
    redeliveries never generate duplicate weekly executive reports.
    """
    from sqlalchemy import func, select

    from app.core.database import AsyncSessionLocal
    from app.models import Breach, Finding, PhishingDomain, Report
    from app.services.report_service import ReportService

    now = datetime.now(timezone.utc)
    iso_year, iso_week, _ = now.isocalendar()
    week_key = f"{iso_year}-W{iso_week:02d}"

    if not force and not await _acquire_weekly_digest_guard(week_key):
        return {"status": "duplicate_skipped", "week": week_key}

    period_start = now - timedelta(days=7)
    async with AsyncSessionLocal() as db:
        report = Report(
            report_name=f"Weekly Executive Summary ({week_key})",
            file_path="",
            status="generating",
        )
        db.add(report)
        await db.commit()
        # expire_on_commit=False retains the generated ID. Refreshing here
        # would start a read transaction before the snapshot sets its mode.
        report_id = report.id

        try:
            generated = await ReportService(db).generate_and_save(
                report_id=str(report_id),
                user_email="system@opendrp.local",
            )
        except Exception as exc:
            await db.rollback()
            persisted = await db.get(Report, report_id)
            if persisted is not None:
                persisted.status = "failed"
                await db.commit()
            log.error("weekly_executive_digest_failed", week=week_key, err=str(exc)[:200])
            return {"status": "failed", "week": week_key, "report_id": str(report_id)}

        fp, truncation_metadata = (
            generated if isinstance(generated, tuple) else (generated, None)
        )
        report.status = "completed"
        report.file_path = fp
        report.is_truncated = bool(
            isinstance(truncation_metadata, dict) and truncation_metadata.get("truncated")
        )
        report.truncation_metadata = truncation_metadata

        confirmed_phishing = (
            await db.execute(
                select(func.count(PhishingDomain.id)).where(
                    PhishingDomain.verdict == "confirmed",
                    PhishingDomain.created_at >= period_start,
                )
            )
        ).scalar_one()
        new_breaches = (
            await db.execute(
                select(func.count(Breach.id)).where(Breach.created_at >= period_start)
            )
        ).scalar_one()
        brand_abuse_count = (
            await db.execute(
                select(func.count(Finding.id)).where(
                    Finding.module == "brand_abuse",
                    Finding.created_at >= period_start,
                )
            )
        ).scalar_one()
        await db.commit()

        summary_payload = {
            "week": week_key,
            "report_id": str(report.id),
            "file": fp,
            "confirmed_phishing_7d": int(confirmed_phishing),
            "new_breaches_7d": int(new_breaches),
            "brand_abuse_7d": int(brand_abuse_count),
        }
        try:
            from app.services.alert_service import AlertService

            notified = await AlertService(db).send_system_notification(
                subject=f"[OpenDRP] Weekly Executive Summary ({week_key})",
                body=(
                    f"Weekly 7-day executive PDF report is ready ({report.report_name}).\n"
                    f"- Confirmed phishing: {int(confirmed_phishing)}\n"
                    f"- New breach matches: {int(new_breaches)}\n"
                    f"- Brand abuse findings: {int(brand_abuse_count)}\n"
                    "Sign in to Reports to download the full PDF."
                ),
                category="reports",
                event="opendrp.weekly_digest",
            )
            summary_payload["notified_channels"] = notified
        except Exception as exc:
            log.warning("weekly_executive_digest_notify_failed", week=week_key, err=str(exc)[:200])

        log.info("weekly_executive_digest_completed", **summary_payload)
        return {"status": "completed", **summary_payload}
