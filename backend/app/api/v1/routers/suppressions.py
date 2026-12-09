"""Operator-managed allowlist / suppression rules API."""

from __future__ import annotations

import math
import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_active_account, require_analyse
from app.core.audit import AuditLogger
from app.core.exceptions import BadRequestException, ConflictException, NotFoundException
from app.models.suppression import SuppressionRule
from app.schemas.common import MAX_PAGE_SIZE
from app.schemas.suppression import (
    SuppressionCreateResponse,
    SuppressionListResponse,
    SuppressionMatchType,
    SuppressionRuleCreate,
    SuppressionRuleResponse,
    SuppressionRuleUpdate,
    SuppressionScope,
)
from app.services.suppression_service import (
    apply_rule_to_existing_phishing,
    normalize_suppression_pattern,
)

router = APIRouter(prefix="/suppressions", tags=["Suppressions"])


@router.get("", response_model=SuppressionListResponse)
async def list_suppression_rules(
    scope: SuppressionScope | None = None,
    match_type: SuppressionMatchType | None = None,
    is_active: bool | None = None,
    search: str | None = None,
    page: int = Query(1, ge=1),
    size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_active_account),
):
    R = SuppressionRule
    filters: list[ColumnElement[bool]] = []
    if scope is not None:
        filters.append(R.scope == scope)
    if match_type is not None:
        filters.append(R.match_type == match_type)
    if is_active is not None:
        filters.append(R.is_active == is_active)
    if search:
        raw = search.strip()[:100]
        escaped = raw.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        filters.append(R.pattern.ilike(f"%{escaped}%", escape="\\"))

    q = select(R)
    cnt_q = select(func.count(R.id))
    if filters:
        cond = and_(*filters)
        q = q.where(cond)
        cnt_q = cnt_q.where(cond)

    total = int((await db.execute(cnt_q)).scalar_one())
    items = (
        await db.execute(
            q.order_by(R.created_at.desc(), R.id.desc())
            .offset((page - 1) * size)
            .limit(size)
        )
    ).scalars().all()
    return SuppressionListResponse(
        items=[SuppressionRuleResponse.model_validate(item) for item in items],
        total=total,
        page=page,
        size=size,
        pages=max(1, math.ceil(total / size)) if total else 0,
    )


@router.post("", status_code=201, response_model=SuppressionCreateResponse)
async def create_suppression_rule(
    request: Request,
    data: SuppressionRuleCreate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_analyse),
):
    try:
        pattern = normalize_suppression_pattern(data.match_type, data.pattern)
    except ValueError as exc:
        raise BadRequestException(str(exc)) from exc

    existing = (
        await db.execute(
            select(SuppressionRule).where(
                SuppressionRule.scope == data.scope,
                SuppressionRule.match_type == data.match_type,
                SuppressionRule.pattern == pattern,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ConflictException(
            f"Suppression rule already exists for {data.scope}/{data.match_type}: {pattern}"
        )

    reason = (data.reason or "").strip() or None
    rule = SuppressionRule(
        scope=data.scope,
        match_type=data.match_type,
        pattern=pattern,
        reason=reason,
        is_active=True,
        created_by=user.id,
    )
    db.add(rule)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise ConflictException(
            f"Suppression rule already exists for {data.scope}/{data.match_type}: {pattern}"
        ) from exc

    suppressed_existing = 0
    if data.apply_to_existing:
        suppressed_existing = await apply_rule_to_existing_phishing(
            db, rule, actor_id=user.id
        )

    await AuditLogger.emit(
        db,
        action="suppression.rule.create",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={
            "rule_id": str(rule.id),
            "scope": rule.scope,
            "match_type": rule.match_type,
            "pattern": rule.pattern,
            "suppressed_existing": suppressed_existing,
        },
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    await db.refresh(rule)
    return SuppressionCreateResponse(
        rule=SuppressionRuleResponse.model_validate(rule),
        suppressed_existing=suppressed_existing,
    )


@router.patch("/{rule_id}", response_model=SuppressionRuleResponse)
async def update_suppression_rule(
    request: Request,
    rule_id: uuid.UUID,
    data: SuppressionRuleUpdate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_analyse),
):
    rule = (
        await db.execute(select(SuppressionRule).where(SuppressionRule.id == rule_id))
    ).scalar_one_or_none()
    if rule is None:
        raise NotFoundException("Suppression rule not found")

    payload = data.model_dump(exclude_unset=True)
    if "is_active" in payload and payload["is_active"] is not None:
        rule.is_active = bool(payload["is_active"])
    if "reason" in payload:
        rule.reason = (payload["reason"] or "").strip() or None

    await db.flush()
    await AuditLogger.emit(
        db,
        action="suppression.rule.update",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={
            "rule_id": str(rule.id),
            "changed_fields": sorted(payload.keys()),
            "is_active": rule.is_active,
        },
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    await db.refresh(rule)
    return SuppressionRuleResponse.model_validate(rule)


@router.delete("/{rule_id}", status_code=204)
async def delete_suppression_rule(
    request: Request,
    rule_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_analyse),
):
    rule = (
        await db.execute(select(SuppressionRule).where(SuppressionRule.id == rule_id))
    ).scalar_one_or_none()
    if rule is None:
        raise NotFoundException("Suppression rule not found")

    details = {
        "rule_id": str(rule.id),
        "scope": rule.scope,
        "match_type": rule.match_type,
        "pattern": rule.pattern,
    }
    await db.delete(rule)
    await AuditLogger.emit(
        db,
        action="suppression.rule.delete",
        ip_address=extract_ip(request),
        user_id=user.id,
        details=details,
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    return None
