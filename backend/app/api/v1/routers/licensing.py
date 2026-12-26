"""Administrator-only installation license management."""

from datetime import datetime
from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_admin
from app.core.audit import AuditLogger, AuditPersistenceError
from app.core.config import settings
from app.core.exceptions import ForbiddenException
from app.core.request_rate_limit import RequestRateLimiter
from app.licensing.policy import Edition, LicenseState
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError, MAX_SEQUENCE, json_object
from app.models.user import User

router = APIRouter(prefix="/license", tags=["License"])
_NO_STORE = {"Cache-Control": "no-store"}
MAX_BODY_BYTES = 24 * 1024


class LicenseCard(BaseModel):
    state: LicenseState
    edition: Edition | None
    deployment_id: str
    version: int
    license_id: str | None
    display_name: str | None
    expires_at: str | None
    grace_end: datetime | None
    days_remaining: int | None
    limits: dict[str, int]
    features: list[str]
    activation_available: bool


class LicensePreview(BaseModel):
    license: LicenseCard
    fingerprint: str


class PreviewInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    document: str


class ActivationInput(PreviewInput):
    expected_version: int = Field(ge=1, le=MAX_SEQUENCE)
    expected_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")


def service_dependency(db: AsyncSession = Depends(get_db)) -> LicenseService:
    return LicenseService(db)


def forbid_demo_or_token(user: User) -> None:
    if settings.DEMO_MODE or getattr(user, "is_service_token", False):
        raise ForbiddenException("License management requires an administrator of a non-demo installation")


async def read_input(request: Request, *, activation: bool = False) -> PreviewInput:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise LicenseError("invalid_format")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY_BYTES:
            raise LicenseError("document_too_large")
        body.extend(chunk)
    try:
        data = json_object(bytes(body))
        return (ActivationInput if activation else PreviewInput).model_validate(data)
    except (ValidationError, ValueError):
        raise LicenseError("invalid_format") from None


def error_response(code: str) -> JSONResponse:
    if code in {"license_conflict", "preview_mismatch", "stale_sequence", "incompatible_replacement"}:
        status = 409
    elif code == "document_too_large":
        status = 413
    elif code == "rate_limited":
        status = 429
    elif code in {"license_unavailable", "audit_unavailable", "activation_unavailable", "invalid_stored_license"}:
        status = 503
    else:
        status = 400
    return JSONResponse(status_code=status, content={"detail": "License operation refused", "code": code},
                        headers=_NO_STORE)


@router.get("", response_model=LicenseCard)
async def get_license(
    response: Response, user: User = Depends(require_admin),
    service: LicenseService = Depends(service_dependency),
):
    forbid_demo_or_token(user)
    response.headers.update(_NO_STORE)
    try:
        return await service.status()
    except (LicenseError, SQLAlchemyError):
        return error_response("license_unavailable")


async def rejected(service: LicenseService, request: Request, user: User, code: str) -> JSONResponse:
    user_id = user.id
    await service.db.rollback()
    if code not in {"license_unavailable", "rate_limited", "audit_unavailable"}:
        await AuditLogger.emit(
            service.db, action="license.rejected", user_id=user_id,
            ip_address=extract_ip(request), details={"reason": code},
        )
    return error_response(code)


async def check_rate(user: User) -> None:
    verdict = await RequestRateLimiter.check(f"license:{user.id}", limit_per_minute=15)
    if not verdict.allowed:
        raise LicenseError("rate_limited")


@router.post(
    "/preview", response_model=LicensePreview,
    openapi_extra={"requestBody": {"required": True, "content": {
        "application/json": {"schema": PreviewInput.model_json_schema()},
    }}},
)
async def preview_license(
    request: Request, response: Response, user: User = Depends(require_admin),
    service: LicenseService = Depends(service_dependency),
):
    forbid_demo_or_token(user)
    response.headers.update(_NO_STORE)
    try:
        await check_rate(user)
        data = await read_input(request)
        return await service.preview(data.document)
    except LicenseError as exc:
        return await rejected(service, request, user, str(exc))
    except SQLAlchemyError:
        await service.db.rollback()
        return error_response("license_unavailable")


@router.put(
    "", response_model=LicenseCard,
    openapi_extra={"requestBody": {"required": True, "content": {
        "application/json": {"schema": ActivationInput.model_json_schema()},
    }}},
)
async def activate_license(
    request: Request, response: Response, user: User = Depends(require_admin),
    service: LicenseService = Depends(service_dependency),
):
    forbid_demo_or_token(user)
    response.headers.update(_NO_STORE)
    try:
        await check_rate(user)
        data = await read_input(request, activation=True)
        assert isinstance(data, ActivationInput)
        return await service.activate(
            data.document, data.expected_version, data.expected_fingerprint,
            user_id=user.id, ip_address=extract_ip(request),
        )
    except LicenseError as exc:
        return await rejected(service, request, user, str(exc))
    except AuditPersistenceError:
        await service.db.rollback()
        return error_response("audit_unavailable")
    except SQLAlchemyError:
        await service.db.rollback()
        return error_response("license_unavailable")
