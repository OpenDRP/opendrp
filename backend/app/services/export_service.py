"""Bounded CSV, JSON, and STIX 2.1 export helpers (Plan 048 / batch-13)."""

from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset
from app.models.audit import AuditLog
from app.models.breach import Breach
from app.models.dns_observation import DNSObservation
from app.models.finding import Finding
from app.models.phishing import PhishingDomain

EXPORT_MAX_ROWS = 5000
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (OWASP CSV injection defense)."""
    if value is None:
        return ""
    text = str(value)
    if text and (text[0] in _FORMULA_PREFIXES or text.lstrip().startswith(_FORMULA_PREFIXES)):
        return "'" + text
    return text


def render_csv(columns: Sequence[str], rows: Iterable[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([sanitize_csv_cell(row.get(col)) for col in columns])
    return buf.getvalue()


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


async def collect_export_rows(
    db: AsyncSession,
    dataset: str,
    *,
    limit: int = EXPORT_MAX_ROWS,
) -> tuple[list[str], list[dict[str, Any]]]:
    capped = min(max(limit, 1), EXPORT_MAX_ROWS)

    if dataset == "phishing":
        cols = [
            "id",
            "phishing_domain",
            "matched_asset",
            "detection_source",
            "confidence",
            "verdict",
            "status",
            "ip_address",
            "created_at",
        ]
        phishing_rows = (
            await db.execute(
                select(PhishingDomain).order_by(PhishingDomain.created_at.desc()).limit(capped)
            )
        ).scalars().all()
        return cols, [
            {
                "id": str(r.id),
                "phishing_domain": r.phishing_domain,
                "matched_asset": r.matched_asset,
                "detection_source": r.detection_source,
                "confidence": r.confidence,
                "verdict": r.verdict,
                "status": r.status,
                "ip_address": r.ip_address,
                "created_at": _iso(r.created_at),
            }
            for r in phishing_rows
        ]

    if dataset == "breaches":
        cols = [
            "id",
            "breach_name",
            "domain",
            "email",
            "exposure_kind",
            "pwn_count",
            "status",
            "created_at",
        ]
        breach_rows = (
            await db.execute(select(Breach).order_by(Breach.created_at.desc()).limit(capped))
        ).scalars().all()
        return cols, [
            {
                "id": str(r.id),
                "breach_name": r.breach_name,
                "domain": r.domain,
                "email": r.matched_email,
                "exposure_kind": r.exposure_kind,
                "pwn_count": r.pwn_count,
                "status": r.status,
                "created_at": _iso(r.created_at),
            }
            for r in breach_rows
        ]

    if dataset == "assets":
        cols = ["id", "asset_type", "asset_value", "criticality", "is_active", "created_at"]
        asset_rows = (
            await db.execute(select(Asset).order_by(Asset.created_at.desc()).limit(capped))
        ).scalars().all()
        return cols, [
            {
                "id": str(r.id),
                "asset_type": getattr(r.asset_type, "value", str(r.asset_type)),
                "asset_value": r.asset_value,
                "criticality": r.criticality,
                "is_active": r.is_active,
                "created_at": _iso(r.created_at),
            }
            for r in asset_rows
        ]

    if dataset == "dns":
        cols = ["id", "subject", "source", "observation_type", "value", "last_seen_at"]
        dns_rows = (
            await db.execute(
                select(DNSObservation).order_by(DNSObservation.last_seen_at.desc()).limit(capped)
            )
        ).scalars().all()
        return cols, [
            {
                "id": str(r.id),
                "subject": r.subject,
                "source": r.source,
                "observation_type": r.observation_type,
                "value": r.value,
                "last_seen_at": _iso(r.last_seen_at),
            }
            for r in dns_rows
        ]

    if dataset == "brand_abuse":
        cols = [
            "id",
            "platform",
            "display_name",
            "handle_or_app_id",
            "publisher_or_owner",
            "url",
            "matched_asset",
            "status",
            "connector_name",
            "created_at",
        ]
        finding_rows = (
            await db.execute(
                select(Finding)
                .where(Finding.module == "brand_abuse")
                .order_by(Finding.created_at.desc())
                .limit(capped)
            )
        ).scalars().all()
        return cols, [
            {
                "id": str(r.id),
                "platform": (r.payload or {}).get("platform"),
                "display_name": (r.payload or {}).get("display_name") or r.title,
                "handle_or_app_id": (r.payload or {}).get("handle_or_app_id"),
                "publisher_or_owner": (r.payload or {}).get("publisher_or_owner"),
                "url": (r.payload or {}).get("url"),
                "matched_asset": r.matched_asset,
                "status": r.status,
                "connector_name": r.connector_name,
                "created_at": _iso(r.created_at),
            }
            for r in finding_rows
        ]

    if dataset == "audit_log":
        cols = ["id", "action", "user_id", "ip_address", "timestamp"]
        audit_rows = (
            await db.execute(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(capped))
        ).scalars().all()
        return cols, [
            {
                "id": str(r.id),
                "action": r.action,
                "user_id": str(r.user_id) if r.user_id else None,
                "ip_address": r.ip_address,
                "timestamp": _iso(r.timestamp),
            }
            for r in audit_rows
        ]

    raise ValueError(f"Unsupported export dataset: {dataset}")


async def build_stix_bundle(
    db: AsyncSession,
    *,
    confirmed_only: bool = True,
    limit: int = EXPORT_MAX_ROWS,
) -> dict[str, Any]:
    """Build a STIX 2.1 Bundle for phishing domains and threat-feed matches."""
    capped = min(max(limit, 1), EXPORT_MAX_ROWS)
    stmt = select(PhishingDomain).order_by(PhishingDomain.created_at.desc()).limit(capped)
    if confirmed_only:
        stmt = stmt.where(PhishingDomain.verdict == "confirmed")
    phishing_rows = (await db.execute(stmt)).scalars().all()

    threat_rows = (
        await db.execute(
            select(Finding)
            .where(Finding.module == "threat_feeds")
            .order_by(Finding.created_at.desc())
            .limit(capped)
        )
    ).scalars().all()

    now_iso = _iso(datetime.now(timezone.utc)) or "1970-01-01T00:00:00Z"
    objects: list[dict[str, Any]] = []

    for row in phishing_rows:
        domain = (row.phishing_domain or "").strip().lower().rstrip(".")
        if not domain:
            continue
        created = _iso(row.created_at) or now_iso
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'opendrp:phishing:{row.id}')}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": created,
                "modified": created,
                "name": domain,
                "description": (
                    f"OpenDRP phishing domain targeting {row.matched_asset or 'monitored asset'} "
                    f"(source={row.detection_source}, verdict={row.verdict or 'unreviewed'})."
                ),
                "indicator_types": ["malicious-activity", "phishing"],
                "pattern_type": "stix",
                "pattern": f"[domain-name:value = '{_stix_escape(domain)}']",
                "valid_from": created,
                "confidence": int(row.confidence or 50),
                "labels": ["opendrp", "phishing", row.detection_source or "unknown"],
            }
        )

    for frow in threat_rows:
        payload = frow.payload or {}
        indicator = str(payload.get("indicator") or frow.title or "").strip()
        if not indicator:
            continue
        created = _iso(frow.created_at) or now_iso
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'opendrp:threat_feed:{frow.id}')}"
        pattern = (
            f"[url:value = '{_stix_escape(indicator)}']"
            if indicator.lower().startswith(("http://", "https://"))
            else f"[domain-name:value = '{_stix_escape(indicator)}']"
        )
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": created,
                "modified": created,
                "name": indicator[:255],
                "description": str(payload.get("summary") or f"Threat feed match ({payload.get('feed')})"),
                "indicator_types": ["malicious-activity"],
                "pattern_type": "stix",
                "pattern": pattern,
                "valid_from": created,
                "labels": ["opendrp", "threat_feeds", str(payload.get("feed") or "open_feeds")],
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects,
    }
