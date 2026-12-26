"""Persist report and job together, with presentation pinned before dispatch."""

from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.licensing.service import LicenseService
from app.models import Report
from app.models.job import Job, JobType
from app.models.user import User
from app.schemas.report import ReportCreate
from app.services.job_service import JobService
from app.services.report_branding import ReportBrandingService


async def create_report_job(
    db: AsyncSession, data: ReportCreate, actor: User,
    *, license_service: LicenseService | None = None,
) -> tuple[Report, Job]:
    """The caller owns queue admission, transaction commit and broker dispatch."""
    version = None
    if data.template == "executive_v1":
        version = await ReportBrandingService(db, license_service).pin_current(actor)
    prefix = "OpenDRP Report" if data.template == "standard" else "Executive Risk Brief"
    name = data.report_name or f"{prefix} {datetime.now(timezone.utc).strftime('%Y-%m-%d %H%M UTC')}"
    report = Report(
        report_name=name, created_by=actor.id, file_path="", status="pending",
        template=data.template, sections=data.sections, branding_version=version,
    )
    db.add(report)
    await db.flush()
    job = await JobService(db).create_job(
        job_type=JobType.report_generate, created_by=actor.id,
        title=f"Generate report: {name}",
        params={"report_id": str(report.id), "report_name": name},
    )
    return report, job
