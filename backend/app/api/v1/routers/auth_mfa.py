"""TOTP second-factor enrolment, QR rendering, recovery codes, and removal."""

from __future__ import annotations

from datetime import datetime, timezone
import io

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response
from fastapi.responses import Response as FastAPIResponse
import qrcode
from qrcode.image.svg import SvgPathImage
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_self_service
from app.api.v1.routers.auth_common import (
    _REFRESH_COOKIE,
    _clear_mfa_failures,
    _current_family_id,
    _decrypted_totp_secret,
    _forbid_demo_account_mutation,
    _mfa_is_locked,
    _record_mfa_failure,
)
from app.core import recovery_codes, totp
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.crypto import encrypt_value
from app.core.exceptions import ConflictException, UnauthorizedException
from app.core.security import verify_password_async
from app.models.user import User
from app.models.session_policy import FamilyAssurance
from app.schemas.user import (
    MfaCodeRequest,
    MfaEnableResponse,
    MfaRecoveryCodesResponse,
    MfaSetupRequest,
    MfaSetupResponse,
    MfaStatusResponse,
)
from app.services.refresh_sessions import revoke_refresh_families

router = APIRouter()


async def _closed_credential_change(
    request: Request, db: AsyncSession, user: User, *, allow_factor_required: bool = False,
) -> FamilyAssurance | None:
    if not hasattr(request.app.state, "access_queue"):
        return None
    from app.services.family_assurance import lock_credential_session

    return await lock_credential_session(
        db, user, getattr(request.state, "access_session", None), allow_factor_required=allow_factor_required,
    )


async def _protect_local_recovery(db: AsyncSession, user: User) -> None:
    from sqlalchemy import select
    from app.core.mfa_policy import mfa_required_by_policy
    from app.models.session_policy import SessionPolicy
    from app.services.identity import installation
    from app.services.session_policies import ensure_policy_recovery, matching_selectors
    from uuid import UUID

    if not user.local_recovery_ready or user.role != "admin":
        return
    installed = await installation(db)
    future_requirement = await db.scalar(select(SessionPolicy.id).where(
        SessionPolicy.installation_id == UUID(installed.deployment_id),
        SessionPolicy.phase.in_(("scheduled", "enforced")), matching_selectors(user),
    ).limit(1))
    if future_requirement is not None or mfa_required_by_policy(user.role, None):
        await ensure_policy_recovery(db, excluded=frozenset({user.id}))


@router.post("/mfa/recovery-codes/rotate", response_model=MfaRecoveryCodesResponse)
async def rotate_recovery_codes(
    request: Request,
    response: Response,
    payload: MfaCodeRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> MfaRecoveryCodesResponse:
    """Replace recovery codes after re-authentication with password and TOTP."""
    ip = extract_ip(request)
    _forbid_demo_account_mutation(current_user)
    assurance = await _closed_credential_change(request, db, current_user)
    if current_user.totp_enabled_at is None:
        raise ConflictException("Enable a second factor before creating recovery codes")
    if _mfa_is_locked(current_user, datetime.now(timezone.utc)):
        raise HTTPException(
            status_code=429, detail="Too many MFA attempts. Please try again later."
        )
    if not await verify_password_async(
        payload.password.get_secret_value(), current_user.password_hash
    ):
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.failure",
            ip_address=ip,
            user_id=current_user.id,
            details={"reason": "invalid_password_on_recovery_codes"},
        )
        raise UnauthorizedException("Invalid password")
    secret = _decrypted_totp_secret(current_user)
    step = totp.verify(secret, payload.code.get_secret_value()) if secret and payload.code else None
    if step is None or (
        current_user.totp_last_used_step is not None
        and step <= current_user.totp_last_used_step
    ):
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.failure",
            ip_address=ip,
            user_id=current_user.id,
            details={"reason": "invalid_code_on_recovery_codes"},
        )
        raise UnauthorizedException("Invalid MFA code")
    current_user.totp_last_used_step = step
    await _clear_mfa_failures(current_user, db)
    plain, hashed = recovery_codes.generate()
    current_user.mfa_recovery_codes = hashed
    if assurance is not None:
        from app.services.family_assurance import record_local_factor

        record_local_factor(assurance, datetime.now(timezone.utc))
    await AuditLogger.emit(
        db,
        action="auth.mfa.recovery_codes.rotated",
        ip_address=extract_ip(request),
        user_id=current_user.id,
        details={"count": len(plain)},
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return MfaRecoveryCodesResponse(codes=plain)


@router.get("/mfa", response_model=MfaStatusResponse)
async def mfa_status(
    current_user: User = Depends(require_self_service),
) -> MfaStatusResponse:
    """Whether this account has a second factor, and since when."""
    return MfaStatusResponse(
        enabled=current_user.totp_enabled_at is not None,
        enabled_at=current_user.totp_enabled_at,
    )


@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def setup_mfa(
    request: Request,
    response: Response,
    payload: MfaSetupRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> MfaSetupResponse:
    """Generate a candidate TOTP secret for this account (not enabled until confirmed)."""
    ip = extract_ip(request)
    _forbid_demo_account_mutation(current_user)
    await _closed_credential_change(request, db, current_user, allow_factor_required=True)

    if current_user.totp_enabled_at is not None:
        raise ConflictException(
            "A second factor is already enabled. Disable it before enrolling a new one."
        )

    if _mfa_is_locked(current_user, datetime.now(timezone.utc)):
        raise HTTPException(
            status_code=429, detail="Too many MFA attempts. Please try again later."
        )
    if not await verify_password_async(
        payload.password.get_secret_value(), current_user.password_hash
    ):
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.setup_failed",
            ip_address=ip,
            user_id=current_user.id,
            details={"email": current_user.email, "reason": "invalid_password"},
        )
        raise UnauthorizedException("Invalid password")

    secret = totp.generate_secret()
    current_user.totp_secret = encrypt_value(secret)
    current_user.totp_enabled_at = None
    current_user.totp_last_used_step = None
    await AuditLogger.emit(
        db,
        action="auth.mfa.setup_started",
        ip_address=ip,
        user_id=current_user.id,
        details={"email": current_user.email},
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return MfaSetupResponse(
        secret=secret,
        otpauth_uri=totp.provisioning_uri(
            secret, account=current_user.email, issuer=settings.MFA_ISSUER
        ),
    )


@router.get("/mfa/qr")
async def mfa_qr(
    current_user: User = Depends(require_self_service),
) -> FastAPIResponse:
    """Render the pending otpauth URI as an SVG QR code without exposing it in JSON."""
    if current_user.totp_enabled_at is not None or not current_user.totp_secret:
        raise ConflictException("Start MFA enrolment before requesting its QR code")
    secret = _decrypted_totp_secret(current_user)
    if not secret:
        raise ConflictException("The pending MFA secret cannot be read")
    uri = totp.provisioning_uri(secret, account=current_user.email, issuer=settings.MFA_ISSUER)
    image = qrcode.make(uri, image_factory=SvgPathImage)
    buffer = io.BytesIO()
    image.save(buffer)
    return FastAPIResponse(
        content=buffer.getvalue(),
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@router.post("/mfa/enable", response_model=MfaEnableResponse)
async def enable_mfa(
    request: Request,
    response: Response,
    payload: MfaCodeRequest,
    refresh_cookie: str | None = Cookie(default=None, alias=_REFRESH_COOKIE),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> MfaEnableResponse:
    """Enable the second factor once a code from the pending secret verifies."""
    ip = extract_ip(request)
    _forbid_demo_account_mutation(current_user)
    assurance = await _closed_credential_change(request, db, current_user, allow_factor_required=True)

    if current_user.totp_enabled_at is not None:
        raise ConflictException("A second factor is already enabled for this account")
    if payload.code is None or not payload.code.get_secret_value().strip():
        raise HTTPException(
            status_code=400, detail="A code from the authenticator app is required"
        )

    if _mfa_is_locked(current_user, datetime.now(timezone.utc)):
        raise HTTPException(
            status_code=429, detail="Too many MFA attempts. Please try again later."
        )
    if not await verify_password_async(
        payload.password.get_secret_value(), current_user.password_hash
    ):
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.setup_failed",
            ip_address=ip,
            user_id=current_user.id,
            details={"email": current_user.email, "reason": "invalid_password"},
        )
        raise UnauthorizedException("Invalid password")

    secret = _decrypted_totp_secret(current_user)
    if not secret:
        raise ConflictException("Start the enrolment before confirming it")

    now = datetime.now(timezone.utc)
    if _mfa_is_locked(current_user, now):
        raise HTTPException(
            status_code=429, detail="Too many MFA attempts. Please try again later."
        )
    step = totp.verify(secret, payload.code.get_secret_value())
    if step is None:
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.setup_failed",
            ip_address=ip,
            user_id=current_user.id,
            details={"email": current_user.email, "reason": "invalid_code"},
        )
        raise UnauthorizedException(
            "That code does not match. Check the device clock and try the current code."
        )

    enabled_at = datetime.now(timezone.utc)
    current_user.totp_enabled_at = enabled_at
    current_user.totp_last_used_step = step
    await _clear_mfa_failures(current_user, db)
    plain_recovery_codes, hashed_recovery_codes = recovery_codes.generate()
    current_user.mfa_recovery_codes = hashed_recovery_codes
    was_required = current_user.must_enrol_mfa
    current_user.must_enrol_mfa = False
    revoked = await revoke_refresh_families(
        db,
        current_user.id,
        reason="mfa_enabled",
        except_family_id=assurance.family_id if assurance is not None else _current_family_id(refresh_cookie, request),
    )
    if assurance is not None:
        from app.services.family_assurance import record_local_factor

        record_local_factor(assurance, enabled_at)
    await AuditLogger.emit(
        db,
        action="auth.mfa.enrolled",
        ip_address=ip,
        user_id=current_user.id,
        details={
            "email": current_user.email,
            "enabled_at": enabled_at.isoformat(),
            "was_required": was_required,
            "refresh_families_revoked": revoked,
        },
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return MfaEnableResponse(
        enabled=True,
        enabled_at=enabled_at,
        recovery_codes=plain_recovery_codes,
    )


@router.post("/mfa/disable", response_model=MfaStatusResponse)
async def disable_mfa(
    request: Request,
    payload: MfaCodeRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> MfaStatusResponse:
    """Remove the second factor. Requires the password and a live code."""
    ip = extract_ip(request)
    _forbid_demo_account_mutation(current_user)
    assurance = await _closed_credential_change(request, db, current_user)

    if current_user.totp_enabled_at is None:
        raise ConflictException("No second factor is enabled for this account")

    if _mfa_is_locked(current_user, datetime.now(timezone.utc)):
        raise HTTPException(
            status_code=429, detail="Too many MFA attempts. Please try again later."
        )
    if not await verify_password_async(
        payload.password.get_secret_value(), current_user.password_hash
    ):
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.failure",
            ip_address=ip,
            user_id=current_user.id,
            details={"email": current_user.email, "reason": "invalid_password_on_disable"},
        )
        raise UnauthorizedException("Invalid password")

    if payload.code is None or not payload.code.get_secret_value().strip():
        raise HTTPException(
            status_code=400, detail="A code from the authenticator app is required"
        )

    secret = _decrypted_totp_secret(current_user)
    step = totp.verify(secret, payload.code.get_secret_value()) if secret else None
    replayed = (
        step is not None
        and current_user.totp_last_used_step is not None
        and step <= current_user.totp_last_used_step
    )
    if secret is None or step is None or replayed:
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.failure",
            ip_address=ip,
            user_id=current_user.id,
            details={
                "email": current_user.email,
                "reason": "secret_unreadable"
                if secret is None
                else ("replay_detected" if replayed else "invalid_code"),
            },
        )
        raise UnauthorizedException("Invalid MFA code")

    revoked = None
    if hasattr(request.app.state, "access_queue"):
        await _protect_local_recovery(db, current_user)
    if assurance is not None:
        current_user.access_version += 1
        revoked = await revoke_refresh_families(db, current_user.id, reason="mfa_disabled")
    current_user.totp_secret = None
    current_user.totp_enabled_at = None
    current_user.totp_last_used_step = None
    current_user.mfa_recovery_codes = None
    await _clear_mfa_failures(current_user, db)
    await AuditLogger.emit(
        db,
        action="auth.mfa.disabled",
        ip_address=ip,
        user_id=current_user.id,
        details={"email": current_user.email, **({"refresh_families_revoked": revoked} if revoked is not None else {})},
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise

    return MfaStatusResponse(enabled=False, enabled_at=None)
