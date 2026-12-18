"""Build an offline, synthetic walkthrough in a fresh public demo only."""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models import Asset, Breach, DrpPhishingDomain, User
from app.models.dns_observation import DNSObservation
from app.models.finding import Finding
from app.models.job import Job
from app.models.phishing import PhishingCandidateSignal
from app.models.report import Report
from app.models.source_observation import SourceObservation
from app.schemas.asset import validate_and_normalize_asset_value
from app.services.breach_severity import severity_for_data_classes
from app.services.phishing_score_service import fired_signals, score_signals
from app.services.report_service import ReportService
from scripts.seed_demo import seed_demo_data
from scripts.showcase_contract import ASSETS, HISTORY, MODULES

DOMAINS = (
    "northwind.example", "shop.northwind.example", "id.northwind.example", "mail.northwind.example",
    "northwind-store.example", "northwind-pay.example", "northwind-care.example", "northwind-news.example",
)
MAIL = ("support@example.org", "billing@example.org", "ops@example.org", "contact@example.org")
INVENTORY = (
    *(("domain", domain) for domain in DOMAINS),
    *(("email_account", address) for address in MAIL),
    *(("ip_address", f"192.0.2.{i}") for i in range(10, 18)),
    ("keyword_domain", "northwind"),
    ("keyword_domain", "northwind-pay"),
    ("keyword_title", "Northwind Customer Portal"),
    ("brand_name", "Northwind"),
)


def _job(section: str, at: datetime, count: int) -> Job:
    # Use the same history filters as live installations. Only terminal rows,
    # without a worker, task, credentials or a real person as initiator.
    return Job(
        id=uuid4(), title=f"Demo · {section.title()} snapshot", job_type=HISTORY[section][0],
        status="success", created_at=at - timedelta(seconds=30), started_at=at - timedelta(seconds=25),
        finished_at=at, updated_at=at, params={"synthetic": True},
        result_summary={"findings": count, "synthetic": True},
    )


async def _report(db: AsyncSession, at: datetime) -> None:
    # Each report reads the data accrued up to its own checkpoint.
    report = Report(
        id=uuid4(), report_name=f"Demo · Synthetic risk overview · {at:%Y-%m-%d}",
        status="generating", file_path="", created_at=at, updated_at=at,
    )
    db.add(report)
    report_id = report.id
    await db.commit()
    name, metadata = await ReportService(db, snapshot_time=at).generate_and_save(
        report_id=report_id, user_email="Synthetic demo / Northwind"
    )
    report.file_path = name
    report.status = "completed"
    report.truncation_metadata = metadata
    report.is_truncated = bool(metadata and metadata.get("truncated"))
    report.updated_at = at
    job = _job("reports", at, 1)
    job.result_summary = {"report_id": str(report_id), "synthetic": True}
    db.add(job)
    await db.commit()


def _dns(i: int, at: datetime) -> DNSObservation:
    domain = DOMAINS[i % len(DOMAINS)]
    kind, value = (
        ("A", f"192.0.2.{10 + i % 8}"),
        ("AAAA", f"2001:db8::{10 + i % 8}"),
        ("TXT", "v=spf1 -all"),
        ("MX", f"10 mx.{domain}"),
        ("NS", "ns1.example.org"),
    )[i // len(DOMAINS)]
    return DNSObservation(
        observation_key=f"demo-dns-{i}", observation_type="dns_record", subject=domain,
        record_type=kind, value=value, source="demo", first_seen_at=at, last_seen_at=at,
        created_at=at, updated_at=at,
    )


def _breach(i: int, at: datetime) -> Breach:
    classes = ["Email addresses", ("Passwords", "Phone numbers", "Names")[i % 3]]
    name = f"Demo · {('Workspace', 'Store', 'Rewards', 'Travel')[i % 4]} {i + 1:02}"
    return Breach(
        source_id="demo", breach_name=name, title=name, domain=f"service-{i + 1}.example",
        matched_email=MAIL[i % len(MAIL)], breach_date=at.date(), pwn_count=1200 + 751 * i,
        description="Synthetic exposure for the OpenDRP demonstration.",
        data_classes=classes, severity=severity_for_data_classes(classes),
        created_at=at, updated_at=at,
    )


async def _phishing(db: AsyncSession, i: int, at: datetime, job: Job) -> None:
    # Persist the same facts, contributions and provenance used by the UI's
    # Signals drawer, filter and alert policy. No external observations.
    patterns = (
        ({"mail_ready": True}, "resolved", "rejected"),
        ({"young_domain": 9, "title_match": True}, "investigating", None),
        ({"young_domain": 9, "mail_ready": True, "mx_without_spf": True,
          "brand_in_body": True, "title_match": True}, "active", "confirmed"),
        ({"brand_in_body": True, "title_match": True}, "active", None),
        ({"young_domain": 9, "title_match": True, "html_similarity": 0.91}, "resolved", "confirmed"),
    )
    facts, status, verdict = patterns[i % len(patterns)]
    target = DOMAINS[i % len(DOMAINS)]
    domain = f"northwind-{('login', 'pay', 'verify')[i % 3]}-{i + 1:02}.example"
    candidate_id = uuid4()
    db.add(DrpPhishingDomain(
        id=candidate_id, phishing_domain=domain, matched_asset=target,
        original_domain=target, detection_source="demo", ip_address=f"198.51.100.{i + 1}",
        web_ports="443", whois_registrar="Example Registrar", whois_abuse_email="abuse@example.org",
        status=status, signals=facts, confidence=score_signals(facts),
        verdict=verdict, verdict_at=at if verdict else None,
        verdict_reason="Demo: unrelated mail service" if verdict == "rejected" else None,
        domain_created_at=at - timedelta(days=9 if "young_domain" in facts else 180),
        created_at=at, updated_at=at,
    ))
    await db.flush()
    for name, points in fired_signals(facts).items():
        db.add(PhishingCandidateSignal(
            candidate_id=candidate_id, name=name, value=facts[name], confidence=points,
            observed_at=at, source="demo",
        ))
    db.add(SourceObservation(
        module="phishing", source="demo", observation_key=f"demo-phishing-{i}",
        subject=domain, candidate_id=candidate_id, matched_asset=target, job_id=job.id,
        first_seen_at=at, last_seen_at=at, observed_at=at, created_at=at, updated_at=at,
        provenance={"synthetic": True}, payload={"capability": "demo", "signals": facts},
    ))


def _exposure(i: int, at: datetime, job: Job) -> SourceObservation:
    asset = DOMAINS[i % len(DOMAINS)]
    return SourceObservation(
        module="exposure", source="demo", observation_key=f"demo-service-{i}",
        subject=f"service-{i + 1}.{asset}", matched_asset=asset, job_id=job.id,
        first_seen_at=at, observed_at=at, last_seen_at=at, created_at=at, updated_at=at,
        status=("observed", "investigating", "resolved")[i % 3],
        provenance={"synthetic": True},
        payload={"port": (443, 8443, 9443)[i % 3], "transport": "tcp", "protocol": "https"},
    )


def _module_examples(db: AsyncSession, day: int, at: datetime) -> None:
    for offset, (module, total) in enumerate(MODULES.items()):
        i = day * total // 30
        if i == (day + 1) * total // 30:
            continue
        asset = DOMAINS[i % len(DOMAINS)]
        when = at + timedelta(minutes=offset)
        url = f"https://demo.example/{module}/{i + 1}"
        if module == "brand_abuse":
            asset = "Northwind"
            title = f"Demo · Northwind {('Rewards', 'Wallet', 'Support')[i % 3]} {i + 1}"
            payload = {
                "display_name": title, "publisher_or_owner": "Example Studio",
                "platform": ("apple_appstore", "google_play", "youtube")[i % 3],
                "external_id": f"sample-{i}", "handle_or_app_id": f"northwind-sample-{i}",
                "url": url, "summary": "Synthetic listing for brand review.",
            }
        elif module == "leaks":
            title = f"demo/northwind-sample-{i + 1}"
            payload = {
                "repo_full_name": title, "file_path": ("example.conf", "sample.ini")[i % 2],
                "html_url": url, "secret_pattern": "Synthetic configuration",
                "snippet_redacted": f"Host {asset} · example value [REDACTED]",
            }
        else:
            title = asset
            payload = {
                "feed": f"Demo list {1 + i // len(DOMAINS)}", "indicator": asset,
                "category": ("Test match", "Review requested")[i % 2],
                "summary": "Illustrative match only. No external feed was imported.",
            }
        db.add(Finding(
            module=module, finding_kind={"leaks": "secret_leak", "threat_feeds": "threat_feed_match",
                                        "brand_abuse": "brand_abuse"}[module],
            connector_name="demo", dedup_key=f"demo-{module}-{i}", title=title,
            matched_asset=asset, status=("active", "investigating", "resolved")[i % 3],
            payload=payload, created_at=when, updated_at=when,
        ))


async def populate(db: AsyncSession, email: str, password: str, *, now: datetime | None = None) -> None:
    if not settings.is_showcase:
        raise RuntimeError("Public demo mode and explicit showcase opt-in required")
    if not email.strip() or not password or email.strip().lower() == settings.DEMO_VIEWER_EMAIL.strip().lower():
        raise RuntimeError("A separate demo administrator is required")
    for model in (User, Asset, DrpPhishingDomain, Breach, DNSObservation, Job, Report, Finding, SourceObservation):
        if await db.scalar(select(model.id).limit(1)) is not None:
            raise RuntimeError("Showcase requires a fresh database")
    if len(INVENTORY) != ASSETS:
        raise RuntimeError("Unexpected showcase inventory")
    await seed_demo_data(db, admin_email=email, admin_password=password, trigger_scans=False, starter_assets=False)
    end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    start = end - timedelta(days=29, hours=1)
    for i, (kind, value) in enumerate(INVENTORY):
        db.add(Asset(
            asset_type=kind, asset_value=value,
            normalized_value=validate_and_normalize_asset_value(kind, value),
            criticality=("high", "critical", "medium")[i % 3], is_active=True,
            created_at=start - timedelta(hours=1), updated_at=start - timedelta(hours=1),
        ))

    for day in range(30):
        base = start + timedelta(days=day)
        for minute, (section, (_, runs, total)) in enumerate(HISTORY.items(), 1):
            if section == "reports":
                continue
            # Spread whole runs over 30 days, then distribute rows across those runs.
            first, last = day * runs // 30, (day + 1) * runs // 30
            if last == first:
                continue
            indices = range(first * total // runs, last * total // runs)
            at = base + timedelta(minutes=minute * 5)
            job = _job(section, at, len(indices))
            db.add(job)
            for i in indices:
                when = at - timedelta(seconds=1 + i % 2)
                if section == "dns":
                    db.add(_dns(i, when))
                elif section == "phishing":
                    await _phishing(db, i, when, job)
                elif section == "breaches":
                    db.add(_breach(i, when))
                elif section == "exposure":
                    db.add(_exposure(i, when, job))
        _module_examples(db, day, base + timedelta(minutes=30))
        if (day + 1) % 10 == 0:
            await _report(db, base + timedelta(hours=1))


async def main() -> None:
    async with AsyncSessionLocal() as db:
        await populate(db, os.environ["DEMO_ADMIN_EMAIL"], os.environ["DEMO_ADMIN_PASSWORD"])


if __name__ == "__main__":
    asyncio.run(main())
