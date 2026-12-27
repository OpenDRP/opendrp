"""Build both PDF templates solely from the allowlisted scoped projections."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from io import BytesIO
import json
from types import SimpleNamespace
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import DataFilter
from app.core.config import settings
from app.models.asset import Asset
from app.models.breach import Breach
from app.services.access_data import _dto
from app.services.access_projection import MODELS, projection
from app.services.report_executive import ExecutivePresentation, generate_executive_pdf_sync
from app.services.report_service import MAX_RENDERED_REPORT_ROWS, ReportService

SECTIONS = ("assets", "phishing", "breaches", "exposure", "dns")
Rows = dict[str, list[dict[str, Any]]]


def digest(value: Any) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def evidence(rows: Rows) -> dict[str, dict[str, str]]:
    return {key: {str(row["id"]): digest(row) for row in items} for key, items in rows.items()}


async def snapshot(
    db: AsyncSession, assets: frozenset[UUID], sensitive: bool,
    sources: dict[str, dict[str, str]] | None = None,
) -> Rows:
    """Freeze source identities too. Later inserts never enter a queued result.

    Repeat the same bounded proof at publication and for non-admin readers.
    Missing, ambiguous, re-created or changed evidence requires a new report.
    """
    scope = DataFilter(assets, assets if sensitive else frozenset())
    pg = db.get_bind().dialect.name == "postgresql"
    rows: Rows = {}
    remaining = MAX_RENDERED_REPORT_ROWS
    for key in SECTIONS:
        limit = min(settings.REPORT_MAX_ROWS, remaining)
        model = MODELS[key]
        stmt = projection(key, scope, pg)
        if key == "breaches":
            stmt = stmt.add_columns((Breach.source_id == "hibp").label("hibp"))
        if key == "assets":
            stmt = stmt.add_columns(Asset.updated_at.label("modified"))
        if sources is not None:
            stmt = stmt.where(model.id.in_([UUID(item) for item in sources[key]]))
        # Do not silently turn a truncated sample into executive totals.
        result = await db.execute(stmt.order_by(model.id).limit(limit + 1))
        items = []
        for row in result.mappings():
            item = _dto(row)
            if key == "breaches":
                item["hibp"] = bool(row["hibp"])
            if key == "assets":
                item["modified"] = row["modified"]
            items.append(item)
        if len(items) > limit:
            raise ValueError("restricted_report_too_large")
        remaining -= len(items)
        rows[key] = items
    if {item["id"] for item in rows["assets"]} != assets:
        raise ValueError("unverified_assets")
    if sources is not None and evidence(rows) != sources:
        raise ValueError("unverified_sources")
    return rows


def _row(key: str, item: dict[str, Any]) -> SimpleNamespace:
    # These are renderer inputs, never ORM objects, provider payloads or raw links.
    name = item["label"]
    status = item["status"]
    contact = item.get("contact")
    if key == "assets":
        return SimpleNamespace(asset_value=contact or name, asset_type=item["kind"],
                               criticality=item["level"], is_active=status == "active")
    if key == "phishing":
        return SimpleNamespace(phishing_domain=name, created_at=item["created_at"],
                               ip_address=None, detection_source="Restricted", status=status)
    if key == "breaches":
        return SimpleNamespace(
            matched_email=contact, matched_domain=name, domain=name, breach_name="Restricted",
            source_id="hibp" if item["hibp"] else "unattributed", exposure_kind="Restricted",
            breach_date=item.get("date"), metadata_incomplete=False, severity=item["level"], status=status,
        )
    return SimpleNamespace(
        subject=name, matched_asset=name, source="Restricted", payload={}, observed_at=None,
        first_seen_at="withheld", last_seen_at="withheld", observation_type=item.get("record_type"),
        value=None,
    )


def render(rows: Rows, instant: datetime, branding: ExecutivePresentation | None) -> bytes:
    """No file names, global catalogue, global cache, caller-controlled titles or emails."""
    instant = instant.astimezone(timezone.utc)
    start = instant - timedelta(days=7)
    data: dict[str, Any] = {k: [_row(k, item) for item in v] for k, v in rows.items()}
    active = {key: [r for r in rows[key] if r["status"] in ("active", "investigating")]
              for key in ("breaches", "phishing")}
    recent = {key: sum(start <= r["created_at"].replace(tzinfo=timezone.utc) <= instant for r in items)
              for key, items in active.items()}
    data.update(
        restricted=True, generated_at_iso=instant.isoformat(), snapshot_at=instant.isoformat(),
        assets_by_criticality=Counter(r["level"] for r in rows["assets"]),
        truncation={"sections": {key: dict(included=len(items), total=len(items), truncated=False,
                                           limit=settings.REPORT_MAX_ROWS) for key, items in rows.items()}},
        kpi=dict(total_assets=sum(r["status"] == "active" for r in rows["assets"]),
                 total_phishing=len(rows["phishing"]), total_breaches=len(rows["breaches"]),
                 active_threats_7d=sum(recent.values()),
                 breach_kpi=dict(window_days=7, active_findings_7d=recent["breaches"])),
        executive_summary=dict(
            open_breaches=len(active["breaches"]), open_phishing=len(active["phishing"]),
            critical_open_breaches=sum(r["level"] == "critical" for r in active["breaches"]),
            recent_open_phishing=recent["phishing"], hibp_catalogue=False,
        ),
    )
    with BytesIO() as stream:
        if branding is None:
            ReportService.generate_pdf_sync(stream, data, "Restricted scope")
        else:
            generate_executive_pdf_sync(stream, data, "Restricted scope", presentation=branding)
        return stream.getvalue()
