"""Bounded CSV, JSON, and STIX 2.1 export endpoints (Plan 048 / batch-13)."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_active_account
from app.core.access import decide_legacy, legacy_subject
from app.core.audit import AuditLogger
from app.core.permissions import Capability
from app.models.user import User
from app.services.export_service import (
    EXPORT_MAX_ROWS,
    build_stix_bundle,
    collect_export_rows,
    render_csv,
)

router = APIRouter(prefix="/exports", tags=["Exports"])

ExportDataset = Literal["phishing", "breaches", "assets", "dns", "brand_abuse", "audit_log"]


class StixBundleResponse(BaseModel):
    type: str
    id: str
    spec_version: str
    objects: list[dict[str, Any]]


@router.get("/stix", response_model=StixBundleResponse)
async def export_stix_bundle(
    request: Request,
    confirmed_only: bool = Query(default=True),
    limit: int = Query(default=1000, ge=1, le=EXPORT_MAX_ROWS),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_active_account),
) -> StixBundleResponse:
    bundle = await build_stix_bundle(db, confirmed_only=confirmed_only, limit=limit)
    await AuditLogger.emit(
        db,
        action="export.downloaded",
        ip_address=extract_ip(request),
        user_id=current_user.id,
        details={
            "dataset": "stix",
            "format": "stix+json",
            "confirmed_only": confirmed_only,
            "objects": len(bundle["objects"]),
        },
    )
    await db.commit()
    return StixBundleResponse(**bundle)


@router.get("/{dataset}")
async def export_dataset(
    dataset: ExportDataset,
    request: Request,
    format: Literal["csv", "json"] = Query(default="csv"),
    limit: int = Query(default=1000, ge=1, le=EXPORT_MAX_ROWS),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_active_account),
) -> Response:
    if dataset == "audit_log" and not decide_legacy(legacy_subject(current_user), Capability.ADMINISTER).allowed:
        from app.api.deps import _refuse_role

        await _refuse_role(
            request,
            db,
            current_user,
            required=Capability.ADMINISTER.value,
            detail="Administrator role required to export audit_log",
        )

    columns, rows = await collect_export_rows(db, dataset, limit=limit)
    await AuditLogger.emit(
        db,
        action="export.downloaded",
        ip_address=extract_ip(request),
        user_id=current_user.id,
        details={"dataset": dataset, "format": format, "rows": len(rows)},
    )
    await db.commit()

    if format == "json":
        body = json.dumps({"dataset": dataset, "count": len(rows), "items": rows}, indent=2)
        return Response(
            content=body.encode("utf-8"),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="opendrp-{dataset}.json"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    csv_text = render_csv(columns, rows)
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="opendrp-{dataset}.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )
