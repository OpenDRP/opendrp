"""Admin management endpoints for Service API tokens (Plan 048 / batch-13)."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_admin
from app.core.audit import AuditLogger
from app.core.exceptions import NotFoundException
from app.models.service_token import ServiceApiToken
from app.models.user import User
from app.services.access_policy import require_policy_admin
from app.services.admin_invariants import lock_active_admin_set
from app.services.service_token_service import generate_service_token

router = APIRouter(prefix="/api-tokens", tags=["API Tokens"])


class ServiceTokenCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    role: Literal["viewer", "analyst"] = "viewer"
    expires_in_days: int | None = Field(default=90, ge=1, le=3650)


class ServiceTokenItem(BaseModel):
    id: uuid.UUID
    name: str
    token_prefix: str
    role: str
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_used_at: datetime | None = None
    created_at: datetime


class ServiceTokenListResponse(BaseModel):
    items: list[ServiceTokenItem]


class ServiceTokenCreatedResponse(ServiceTokenItem):
    token: str


class ServiceTokenRevokedResponse(BaseModel):
    id: uuid.UUID
    revoked_at: datetime


def _serialize(row: ServiceApiToken) -> ServiceTokenItem:
    return ServiceTokenItem(
        id=row.id,
        name=row.name,
        token_prefix=row.token_prefix,
        role=row.role,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
        last_used_at=row.last_used_at,
        created_at=row.created_at,
    )


@router.get("", response_model=ServiceTokenListResponse)
async def list_service_tokens(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> ServiceTokenListResponse:
    rows = (
        await db.execute(
            select(ServiceApiToken).order_by(ServiceApiToken.created_at.desc())
        )
    ).scalars().all()
    return ServiceTokenListResponse(items=[_serialize(row) for row in rows])


@router.post("", response_model=ServiceTokenCreatedResponse, status_code=status.HTTP_201_CREATED)
async def create_service_token(
    body: ServiceTokenCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> ServiceTokenCreatedResponse:
    await lock_active_admin_set(db)
    await require_policy_admin(db, current_user.id)
    plaintext, prefix, digest = generate_service_token()
    now = datetime.now(timezone.utc)
    expires_at = (
        now + timedelta(days=body.expires_in_days)
        if body.expires_in_days is not None
        else None
    )
    row = ServiceApiToken(
        name=body.name.strip(),
        token_prefix=prefix,
        token_hash=digest,
        role=body.role,
        created_by=current_user.id,
        expires_at=expires_at,
    )
    db.add(row)
    await db.flush()
    await AuditLogger.emit(
        db,
        action="service_token.created",
        ip_address=extract_ip(request),
        user_id=current_user.id,
        details={
            "token_id": str(row.id),
            "name": row.name,
            "token_prefix": row.token_prefix,
            "role": row.role,
            "expires_at": expires_at.isoformat() if expires_at else None,
        },
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    await db.refresh(row)
    return ServiceTokenCreatedResponse(**_serialize(row).model_dump(), token=plaintext)


@router.delete("/{token_id}", response_model=ServiceTokenRevokedResponse)
async def revoke_service_token(
    token_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> ServiceTokenRevokedResponse:
    row = await db.get(ServiceApiToken, token_id)
    if row is None:
        raise NotFoundException("Service API token not found")
    now = datetime.now(timezone.utc)
    if row.revoked_at is None:
        row.revoked_at = now
        await AuditLogger.emit(
            db,
            action="service_token.revoked",
            ip_address=extract_ip(request),
            user_id=current_user.id,
            details={"token_id": str(row.id), "name": row.name, "token_prefix": row.token_prefix},
            require_persistence=True,
            commit=False,
        )
        await db.commit()
    return ServiceTokenRevokedResponse(id=row.id, revoked_at=row.revoked_at or now)
