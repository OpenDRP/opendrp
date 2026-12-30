import asyncio
import base64
import binascii

import anyio
import math
import os
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import ValidationError
from sqlalchemy import delete, func, orm, select, true
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    extract_ip,
    get_db,
    require_admin,
    require_active_account,
)
from app.core.config import settings
from app.core.artifact_path import (
    REASON_NOT_A_NAME,
    REASON_OUTSIDE_STORE,
    classify_artifact,
    describe_rejection,
    resolve_artifact,
)
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.exceptions import ForbiddenException, NotFoundException
from app.core.permissions import Capability
from app.core.request_rate_limit import RequestRateLimiter
from app.core.logging_config import get_logger
from app.core.manual_rate_limit import SCOPE_REPORTS, enforce_manual_rate_limit
from app.core.request_context import request_id_header
from app.licensing.verifier import json_object
from app.models import AccessReportProof, Report, ReportArtifactCleanup
from app.models.report_branding import ReportBrandingVersion
from app.models.user import User
from app.schemas.common import MAX_PAGE_SIZE, PaginatedResponse
from app.schemas.report import ReportCreate, ReportListResponse, ReportQueued, ReportResponse
from app.schemas.report_branding import (
    MAX_BRANDING_BODY, BrandingInput, BrandingResponse, ReportCapabilities,
)
from app.services.report_branding import ReportBrandingService
from app.services.report_logo import InvalidLogo, normalize_logo


router = APIRouter(prefix="/reports", tags=["Reports"])

log = get_logger("opendrp.reports")

#: Reasons a stored artifact is refused *because the row is wrong* rather than
#: because the file is gone. The two are answered with the same 404 — the caller
#: learns nothing either way, and should not — but they are different events for
#: the operator: one is a missing PDF, the other is a row pointing somewhere the
#: platform never writes.
_INTEGRITY_REASONS = frozenset({REASON_NOT_A_NAME, REASON_OUTSIDE_STORE})


@router.post("/generate", status_code=202, response_model=ReportQueued)
async def generate_report(
    request: Request,
    data_in: ReportCreate,
    db: AsyncSession = Depends(get_db),
    u=Depends(require_active_account),
):
    from app.api.v1.routers.auth import _forbid_demo_account_mutation
    from app.models import Job, ReportQueueControl
    from app.services.report_submission import create_report_job
    from app.tasks.report_tasks import generate_report_task

    if getattr(u, "is_service_token", False):
        raise ForbiddenException("Service API tokens cannot generate reports")
    _forbid_demo_account_mutation(u)
    if data_in.template == "executive_v1":
        branding = ReportBrandingService(db)
        branding.require_actor(u, Capability.VIEW_PLATFORM)
        await branding.require_feature()

    # Every role may generate a report, so the throttle is what keeps a single
    # account from flooding the report queue.
    await enforce_manual_rate_limit(
        db=db,
        user=u,
        scope=SCOPE_REPORTS,
        action="report.generate",
        ip_address=extract_ip(request),
    )

    # The singleton is inserted by the additive migration. A no-op conflict
    # update obtains PostgreSQL's row lock without taking SQLite's database-wide
    # write lock (SQLite serializes the following transaction itself).
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    def queue_lock_statement():
        if db.get_bind().dialect.name == "sqlite":
            return sqlite_insert(ReportQueueControl)
        return pg_insert(ReportQueueControl)
    await db.execute(
        queue_lock_statement()
        .values(id=1, touched_at=datetime.now(timezone.utc))
        .on_conflict_do_update(
            index_elements=[ReportQueueControl.id],
            set_={"touched_at": datetime.now(timezone.utc)},
        )
    )
    pending_count = int((await db.execute(
        select(func.count(Report.id)).where(Report.status.in_(("pending", "generating")))
    )).scalar_one())
    if pending_count >= settings.REPORT_QUEUE_MAX_PENDING:
        await db.rollback()
        raise HTTPException(status_code=429, detail="Report queue is full; try again later")

    r, job = await create_report_job(db, data_in, u)
    name = r.report_name
    # Bind the delivery to its Job before publishing; a fast worker may run
    # before apply_async returns. Never overwrite its completion on a broker error.
    job.task_id = str(uuid.uuid4())
    task_id = job.task_id
    job_id = job.id
    await AuditLogger.emit(db,action="report.intent",user_id=u.id,ip_address=extract_ip(request),
                           details={"report_id":str(r.id),"job_id":str(job_id)},
                           commit=False,require_persistence=True)
    await db.commit()
    schedule_ok = True
    schedule_error = None
    try:
        generate_report_task.apply_async(
            args=[str(r.id)], kwargs={"job_id": str(job_id)},
            task_id=task_id, queue="reports",
            # Carries this request's id into the worker, so the task's audit rows
            # and log lines join up with the HTTP request that caused them.
            headers=request_id_header(),
        )
    except Exception as e:
        # Do not execute report generation inside the API process. A local
        # asyncio task would be lost on restart and would violate the
        # stateless API contract when several replicas are behind a load
        # balancer. Leave an explicit failed job for the operator to retry.
        schedule_ok = False
        schedule_error = "celery_unavailable" if data_in.template == "executive_v1" else str(e)[:100]
        from sqlalchemy import update

        refused = await db.execute(
            update(Report).where(Report.id == r.id, Report.status == "pending")
            .values(status="failed", generation_started_at=None)
            .returning(Report.id)
        )
        if refused.scalar_one_or_none() is not None:
            await db.execute(update(Job).where(Job.id == job_id).values(
                status="error", finished_at=datetime.now(timezone.utc),
                error_message=schedule_error or "celery_unavailable",
            ))
        await db.commit()

    await AuditLogger.emit(
        db,
        action="report.generate",
        ip_address=extract_ip(request),
        user_id=u.id,
        details={
            "report_id": str(r.id),
            "report_name": name,
            "schedule_ok": schedule_ok,
            "schedule_error": schedule_error,
            "job_id": str(job_id),
        },
    )
    await db.commit()
    if not schedule_ok:
        raise HTTPException(
            status_code=503,
            detail="Report queue is temporarily unavailable; the report job was marked failed",
        )
    return ReportQueued(
        status="scheduled",
        queue_state="queued",
        report_id=str(r.id),
        job_id=str(job_id),
    )


_branding_inputs = anyio.CapacityLimiter(2)


def _branding_response(profile: ReportBrandingVersion) -> BrandingResponse:
    return BrandingResponse(
        version=profile.version, display_name=profile.display_name,
        accent_color=profile.accent_color, has_logo=profile.logo_png is not None,
    )


@router.get("/capabilities", response_model=ReportCapabilities)
async def report_capabilities(
    db: AsyncSession = Depends(get_db), user: User = Depends(require_active_account),
):
    service = ReportBrandingService(db)
    standard = service.actor_allowed(user, Capability.VIEW_PLATFORM)
    denial: str | None = "report_actor_forbidden"
    manage = False
    executive = False
    if standard:
        try:
            await service.require_feature()
        except HTTPException as exc:
            denial = str(exc.detail)
        else:
            denial = None
            executive = True
            manage = service.actor_allowed(user, Capability.ADMINISTER)
    return ReportCapabilities(
        can_generate_standard=standard, can_generate_executive=executive,
        can_manage_branding=manage, executive_denial=denial,
    )


@router.get("/branding", response_model=BrandingResponse)
async def get_branding(
    db: AsyncSession = Depends(get_db), user: User = Depends(require_admin),
):
    service = ReportBrandingService(db)
    service.require_actor(user, Capability.ADMINISTER)
    await service.require_feature()
    return _branding_response(await service.current())


async def _read_branding_input(request: Request) -> BrandingInput:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "invalid_branding_input")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BRANDING_BODY:
            raise HTTPException(413, "branding_body_too_large")
        body.extend(chunk)
    try:
        return BrandingInput.model_validate(json_object(bytes(body)))
    except (ValueError, ValidationError):
        raise HTTPException(400, "invalid_branding_input") from None


@router.put(
    "/branding", response_model=BrandingResponse,
    openapi_extra={"requestBody": {"required": True, "content": {
        "application/json": {"schema": BrandingInput.model_json_schema()},
    }}},
)
async def put_branding(
    request: Request, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin),
):
    service = ReportBrandingService(db)
    service.require_actor(user, Capability.ADMINISTER)
    await service.require_feature()
    verdict = await RequestRateLimiter.check(f"report-branding:{user.id}", limit_per_minute=10)
    if not verdict.allowed:
        raise HTTPException(429, "branding_rate_limited")
    try:
        _branding_inputs.acquire_nowait()
    except anyio.WouldBlock:
        raise HTTPException(503, "branding_busy") from None
    try:
        data = await _read_branding_input(request)
        logo = None
        if data.logo_png_b64 is not None:
            try:
                raw = base64.b64decode(data.logo_png_b64, validate=True)
                logo = await anyio.to_thread.run_sync(normalize_logo, raw)
            except (ValueError, binascii.Error, InvalidLogo):
                raise HTTPException(400, "invalid_logo") from None
        profile = await service.replace(
            actor=user, expected_version=data.expected_version, display_name=data.display_name,
            accent_color=data.accent_color, normalized_logo_png=logo,
            preserve_logo="logo_png_b64" not in data.model_fields_set,
            ip_address=extract_ip(request),
        )
        return _branding_response(profile)
    except (AuditPersistenceError, SQLAlchemyError):
        await db.rollback()
        raise HTTPException(503, "branding_unavailable") from None
    finally:
        _branding_inputs.release()


def _shared_reports():
    # Neither a missing proof nor a changed status makes a private result public.
    return Report.status.notin_(("deleted", "restricted")) & ~select(
        AccessReportProof.report_id
    ).where(AccessReportProof.report_id == Report.id).exists()


@router.get("", response_model=ReportListResponse)
async def list_reports(
    request: Request,
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_active_account),
):
    skip = (page - 1) * size
    visible_reports = _shared_reports()
    page_rows = (
        select(Report.id.label("id"), Report.created_at.label("created_at"))
        .where(visible_reports)
        .order_by(Report.created_at.desc(), Report.id.desc())
        .offset(skip)
        .limit(size)
        .cte("report_page")
    )
    report_count = (
        select(func.count(Report.id).label("total"))
        .where(visible_reports)
        .cte("report_count")
    )
    # Both page rows and total are evaluated by one statement/snapshot. The
    # count CTE is the preserved left side so an out-of-range page still returns
    # its real total with an empty item list.
    result_rows = (
        await db.execute(
            select(Report, report_count.c.total)
            .select_from(
                report_count.outerjoin(page_rows, true()).outerjoin(
                    Report, Report.id == page_rows.c.id
                )
            )
            .options(orm.joinedload(Report.created_by_user))
            .order_by(
                page_rows.c.created_at.desc().nulls_last(),
                page_rows.c.id.desc().nulls_last(),
            )
        )
    ).unique().all()
    total = int(result_rows[0][1]) if result_rows else 0
    items = [row[0] for row in result_rows if row[0] is not None]
    items_dto = []
    for r in items:
        dto = ReportResponse.model_validate(r, from_attributes=True)
        dto.created_by_email = r.created_by_user.email if r.created_by_user else None
        items_dto.append(dto)
    # realpath/is_file may touch a slow or network-mounted volume. Keep those
    # bounded checks off the async event loop; the list page is capped at 200.
    availability = await asyncio.gather(
        *(
            asyncio.to_thread(resolve_artifact, report.file_path)
            for report in items
        )
    )
    for dto, artifact in zip(items_dto, availability):
        dto.file_available = artifact is not None
    pages = math.ceil(total / size) if size > 0 else 0
    return PaginatedResponse(items=items_dto, total=total, page=page, size=size, pages=pages)


@router.get("/{report_id}/download")
async def download_report(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_active_account),
):
    from fastapi.responses import FileResponse
    from app.models import Report

    r = (await db.execute(select(Report).where(Report.id == report_id, _shared_reports()))).scalar_one_or_none()
    if not r or r.status != "completed" or not r.file_path:
        raise NotFoundException("Report file not found or not ready")
    resolved, reason = classify_artifact(r.file_path)
    if resolved is None:
        # The response is the same 404 either way — a caller has no business
        # learning the layout of the host, and "the row is wrong" is not their
        # problem to fix. The audit record distinguishes them, because for the
        # operator they are different events: an artifact that is gone is an
        # operational incident (a backup that missed the volume, a manual
        # cleanup), while a value that is not an artifact name is a row pointing
        # somewhere this platform never writes.
        if reason in _INTEGRITY_REASONS:
            await AuditLogger.emit(
                db,
                action="report.artifact.rejected",
                ip_address=extract_ip(request),
                user_id=user.id,
                details={
                    "report_id": str(report_id),
                    "report_name": r.report_name,
                    "operation": "download",
                    **describe_rejection(r.file_path, reason),
                },
            )
        else:
            await AuditLogger.emit(
                db,
                action="report.download.missing",
                ip_address=extract_ip(request),
                user_id=user.id,
                details={
                    "report_id": str(report_id),
                    "report_name": r.report_name,
                    "status": r.status,
                    "reason": reason,
                },
            )
        raise NotFoundException(
            "Report file is no longer available on the server — regenerate the report"
        )
    fname = r.report_name.replace("/", "_").replace("\\", "_") or f"opendrp-report-{report_id}"
    await AuditLogger.emit(
        db,
        action="report.download",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={
            "report_id": str(report_id),
            "report_name": r.report_name,
            "status": r.status,
            "artifact_name": resolved.name,
            "file_name": f"{fname}.pdf",
            "delivery_state": "response_started",
        },
    )
    return FileResponse(resolved, media_type="application/pdf", filename=f"{fname}.pdf")


@router.delete("/{report_id}", status_code=204)
async def delete_report(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    from sqlalchemy import update
    from app.core.artifact_path import artifact_filename
    from app.models import Job, Report

    if db.get_bind().dialect.name == "sqlite":
        # SQLite has no SELECT FOR UPDATE. Take the writer lock before
        # reading the artifact and lifecycle state used to delete this row.
        await db.execute(update(Report).where(Report.id == report_id, _shared_reports()).values(status=Report.status))
    r = (await db.execute(
        select(Report).where(Report.id == report_id, _shared_reports())
        .with_for_update().execution_options(populate_existing=True)
    )).scalar_one_or_none()
    if not r:
        raise NotFoundException("Report not found")

    original_status = r.status
    stored = r.file_path
    resolved, reason = classify_artifact(stored)
    details = {
        "report_id": str(report_id),
        "report_name": r.report_name,
        "status": r.status,
        "artifact_removed": False,
    }
    if stored and resolved is None:
        # The row is still deleted — this is an administrator acting on a report
        # record, and refusing would leave a broken report in the list forever —
        # but the file is left exactly where it is, with the reason recorded. A
        # path the platform cannot prove it wrote is not a path it deletes.
        details.update(describe_rejection(stored, reason))

    try:
        if stored and resolved is not None:
            if await db.get(ReportArtifactCleanup, stored) is None:
                if original_status == "generating":
                    from datetime import timedelta
                    db.add(ReportArtifactCleanup(artifact_name=stored, report_id=report_id,
                        available_at=datetime.now(timezone.utc) + timedelta(
                            seconds=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 60
                        )))
                else:
                    db.add(ReportArtifactCleanup(artifact_name=stored, report_id=report_id))
        elif stored and reason not in {"missing", "no_name"}:
            details["cleanup_refused"] = reason
        if original_status in {"pending", "generating"}:
            details["cancelled_generation"] = True
            await db.execute(update(Job).where(
                Job.job_type == "report.generate",
                Job.params["report_id"].as_string() == str(report_id),
                Job.status.in_(("pending", "running")),
            ).values(status="cancelled", finished_at=datetime.now(timezone.utc),
                     error_message="report_deleted"))
            if original_status == "generating":
                canonical = artifact_filename(report_id)
                if not (stored == canonical and resolved is not None) and await db.get(ReportArtifactCleanup, canonical) is None:
                    from datetime import timedelta
                    db.add(ReportArtifactCleanup(
                        artifact_name=canonical, report_id=report_id,
                        available_at=datetime.now(timezone.utc) + timedelta(
                            seconds=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 60
                        ),
                    ))
        r.status = "deleted"
        r.generation_started_at = None
        r.file_path = ""
        await AuditLogger.emit(
            db,
            action="report.delete",
            ip_address=extract_ip(request),
            user_id=user.id,
            details={
                **details,
                "artifact_cleanup_pending": original_status == "generating" or bool(stored and resolved is not None),
            },
            require_persistence=True,
            commit=False,
        )
        await db.commit()
    except Exception:
        await db.rollback()
        raise
    if stored and resolved is not None:
        # A report being generated derives its final artifact name from report_id.
        # Retain its tombstone until that worker has stopped so cleanup cannot win
        # against a late atomic publication. Other artifacts can be unlinked now.
        intent = await db.get(ReportArtifactCleanup, stored)
        if original_status not in {"pending", "generating"}:
            try:
                await asyncio.to_thread(os.remove, resolved)
                await db.execute(
                    delete(ReportArtifactCleanup).where(ReportArtifactCleanup.artifact_name == stored)
                )
                await db.commit()
            except FileNotFoundError:
                await db.execute(
                    delete(ReportArtifactCleanup).where(ReportArtifactCleanup.artifact_name == stored)
                )
                await db.commit()
            except OSError as exc:
                from datetime import timedelta
                from sqlalchemy import update as sql_update

                await db.execute(
                    sql_update(ReportArtifactCleanup)
                    .where(ReportArtifactCleanup.artifact_name == stored)
                    .values(
                        attempts=ReportArtifactCleanup.attempts + 1,
                        last_error=str(exc)[:500],
                        available_at=datetime.now(timezone.utc) + timedelta(minutes=2),
                    )
                )
                await db.commit()
                log.warning("report_delete_artifact_kept", report_id=str(report_id), err=str(exc)[:200])
        elif intent is not None:
            from datetime import timedelta

            intent.available_at = datetime.now(timezone.utc) + timedelta(
                seconds=settings.REPORT_GENERATION_TIMEOUT_SECONDS + 60
            )
            await db.commit()
    return None
