"""Build an offline, synthetic walkthrough in a fresh public demo only."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import os

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models import Asset, Breach, DrpPhishingDomain, User
from app.models.dns_observation import DNSObservation
from app.models.job import Job
from app.models.report import Report
from app.schemas.asset import validate_and_normalize_asset_value
from app.services.breach_severity import severity_for_data_classes
from app.services.report_service import ReportService
from scripts.seed_demo import seed_demo_data

DOMAINS = ("northwind.example", "shop.northwind.example", "id.northwind.example", "mail.northwind.example")
MAIL = ("support@example.org", "billing@example.org", "ops@example.org")
ASSETS = (
    *(("domain", domain) for domain in DOMAINS),
    *(("email_account", address) for address in MAIL),
    ("ip_address", "192.0.2.10"),
    ("ip_address", "192.0.2.11"),
    ("keyword_domain", "northwind"),
    ("keyword_domain", "northwind-pay"),
    ("keyword_title", "Northwind Customer Portal"),
)


async def populate(db: AsyncSession, email: str, password: str) -> None:
    if not settings.DEMO_MODE or os.getenv("DEMO_DATASET") != "showcase":
        raise RuntimeError("Public demo mode and explicit showcase opt-in required")
    if not email.strip() or not password or email.strip().lower() == settings.DEMO_VIEWER_EMAIL.strip().lower():
        raise RuntimeError("A separate demo administrator is required")
    for model in (User, Asset, DrpPhishingDomain, Breach, DNSObservation, Job, Report):
        if await db.scalar(select(model.id).limit(1)) is not None:
            raise RuntimeError("Showcase requires a fresh database")
    await seed_demo_data(db, admin_email=email, admin_password=password, trigger_scans=False)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    for i, (kind, value) in enumerate(ASSETS):
        db.add(Asset(
            asset_type=kind, asset_value=value,
            normalized_value=validate_and_normalize_asset_value(kind, value),
            criticality=("high", "critical", "medium")[i % 3], is_active=True,
            created_at=now - timedelta(days=31),
        ))
    for i, domain in enumerate(DOMAINS):
        db.add(DNSObservation(
            observation_key=f"demo-a-{i}", observation_type="dns_record", subject=domain,
            record_type="A", value=f"192.0.2.{10 + i}", source="demo",
            first_seen_at=now - timedelta(days=29), last_seen_at=now,
        ))
    for i in range(30):
        at = now - timedelta(days=i, minutes=5)
        target = DOMAINS[i % len(DOMAINS)]
        db.add(DrpPhishingDomain(
            phishing_domain=f"northwind-{('login', 'pay', 'verify')[i % 3]}-{i + 1:02}.example",
            matched_asset=target, original_domain=target, detection_source="demo",
            ip_address=f"198.51.100.{i + 1}", web_ports="443",
            whois_registrar="Example Registrar", whois_abuse_email="abuse@example.org",
            status=("active", "investigating", "resolved", "active", "resolved")[i % 5],
            domain_created_at=at - timedelta(days=9), created_at=at, updated_at=at,
        ))
        db.add(Job(
            title="Demo · Daily monitoring snapshot", job_type="demo.snapshot",
            status="success", created_at=at, updated_at=at, started_at=at - timedelta(seconds=20),
            finished_at=at, params={"synthetic": True}, result_summary={"phishing": 1},
        ))
    for i in range(16):
        at = now - timedelta(days=(i * 7) % 30, minutes=10)
        classes = ["Email addresses", ("Passwords", "Phone numbers", "Names")[i % 3]]
        name = f"Demo · {('Workspace', 'Store', 'Rewards', 'Travel')[i % 4]} {i + 1:02}"
        db.add(Breach(
            source_id="demo", breach_name=name, title=name, domain=f"service-{i + 1}.example",
            matched_email=MAIL[i % len(MAIL)], breach_date=at.date(), pwn_count=1200 + 751 * i,
            description="Synthetic exposure for the OpenDRP demonstration.",
            data_classes=classes, severity=severity_for_data_classes(classes),
            created_at=at, updated_at=at,
        ))
    report = Report(report_name="Demo · Synthetic risk overview", status="generating", file_path="")
    db.add(report)
    await db.flush()
    report_id = report.id
    await db.commit()
    name, metadata = await ReportService(db).generate_and_save(
        report_id=report_id, user_email="demo@example.org"
    )
    report.file_path = name
    report.status = "completed"
    report.truncation_metadata = metadata
    report.is_truncated = bool(metadata and metadata.get("is_truncated"))
    await db.commit()


async def main() -> None:
    async with AsyncSessionLocal() as db:
        await populate(db, os.environ["DEMO_ADMIN_EMAIL"], os.environ["DEMO_ADMIN_PASSWORD"])


if __name__ == "__main__":
    asyncio.run(main())
