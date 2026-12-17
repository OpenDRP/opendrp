"""Recover the caller's last setup from committed scan events and owned jobs."""
import uuid
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.job import Job, JobStatus

MODULES = ("phishing", "dns", "breaches", "threat_feeds", "brand_abuse")


class InitialScanResult(BaseModel):
    module: str
    connector: str | None = None
    status: str
    job_ids: list[str] = Field(default_factory=list)
    job_status: str | None = None
    coverage: Literal["unknown", "checked"] = "unknown"


class SetupHistory(BaseModel):
    setup_id: str | None = None
    primary_domain: str | None = None
    scan_results: list[InitialScanResult] = Field(default_factory=list)


async def latest_setup(db: AsyncSession, actor: uuid.UUID) -> dict:
    details = await db.scalar(
        select(AuditLog.details)
        .where(AuditLog.user_id == actor, AuditLog.action == "onboarding.quick_setup")
        .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(1)
    )
    return details or {}


def source_result(module: str, source: dict) -> InitialScanResult:
    state = source["status"]
    if state == "blocked" and source.get("reason") == "No active assets or capabilities match this request":
        state = "no_matching_assets"
    return InitialScanResult(module=module, connector=source["connector"], status=state,
                             job_ids=source.get("job_ids", []))


async def setup_history(db: AsyncSession, actor: uuid.UUID) -> SetupHistory:
    details = await latest_setup(db, actor)
    operation = details.get("operation")
    domain = details.get("primary_domain")
    if not operation or not domain:
        return SetupHistory()
    # One committed event per module. Replaying a targeted retry replaces only
    # that connector. A missing event cannot establish a successful dispatch.
    events: Sequence[dict] = (await db.scalars(
        select(AuditLog.details).where(
            AuditLog.user_id == actor,
            AuditLog.action == "source.scan.queued",
            AuditLog.details["operation"].as_string() == operation,
        ).order_by(AuditLog.timestamp, AuditLog.id)
    )).all()
    groups: dict[str, dict[str | None, InitialScanResult]] = {m: {} for m in MODULES}
    for event in events:
        module = event.get("module")
        if not isinstance(module, str) or module not in groups:
            continue
        group = groups[module]
        if not event.get("target"):
            group.clear()
        if not event.get("sources"):
            if not group:
                group[None] = InitialScanResult(module=module, status="no_source")
            continue
        group.pop(None, None)
        for source in event["sources"]:
            row = source_result(module, source)
            group[row.connector] = row

    results: list[InitialScanResult] = []
    for module, group in groups.items():
        if group:
            results.extend(group.values())
        else:
            results.append(InitialScanResult(module=module, status=details.get("skip_reason") or "error"))
    references = {jid: row for row in results for jid in row.job_ids}
    ids = []
    for jid in references:
        try:
            ids.append(uuid.UUID(jid))
        except ValueError:
            continue
    if ids:
        jobs = await db.scalars(select(Job).where(Job.id.in_(ids), Job.created_by == actor))
        for job in jobs:
            row = references[str(job.id)]
            params = job.params if isinstance(job.params, dict) else {}
            summary = job.result_summary if isinstance(job.result_summary, dict) else {}
            if (params.get("setup_id") != operation or params.get("connector") != row.connector
                    or params.get("module") != row.module):
                continue
            row.job_status = job.status
            if (job.status == JobStatus.success and job.finished_at is not None
                    and params.get("primary_domain") == domain
                    and isinstance(params.get("domains"), list) and domain in params["domains"]
                    and summary.get("checked_domain") == domain):
                row.coverage = "checked"
    return SetupHistory(setup_id=operation, primary_domain=domain, scan_results=results)
