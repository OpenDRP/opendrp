"""Self-service profile, password, active sessions, and security-activity routes."""

from __future__ import annotations

from datetime import datetime, timezone
import uuid as _uuid_mod

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy import desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_self_service
from app.api.v1.routers.auth_common import (
    _LOCKOUT_DETAIL,
    _MFA_LOCK_WINDOW,
    _REFRESH_COOKIE,
    _current_family_id,
    _forbid_demo_account_mutation,
    _is_demo_locked_user,
    _issue_session,
    _mfa_is_locked,
    _record_mfa_failure,
    _self_profile,
)
from app.core.audit import AuditLogger
from app.core.exceptions import ConflictException, UnauthorizedException
from app.core.security import hash_password_async, verify_password_async
from app.core.access import AccessMode, legacy_subject
from app.models.audit import AuditLog
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.schemas.common import RevokedSessionsResponse
from app.schemas.user import (
    PasswordChangeRequest,
    SecurityActivityResponse,
    SessionResponse,
    TokenResponse,
    UserResponse,
)
from app.services.refresh_sessions import revoke_refresh_families

router = APIRouter()


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(require_self_service)) -> UserResponse:
    return _self_profile(current_user)


@router.post("/password", response_model=TokenResponse)
async def change_password(
    request: Request,
    response: Response,
    payload: PasswordChangeRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> TokenResponse:
    """Replace the signed-in account's own password and revoke all other sessions."""
    _forbid_demo_account_mutation(current_user)
    ip = extract_ip(request)
    assurance = None
    if hasattr(request.app.state, "access_queue"):
        from app.services.family_assurance import lock_credential_session

        assurance = await lock_credential_session(
            db, current_user, getattr(request.state, "access_session", None), allow_factor_required=True,
        )
    now = datetime.now(timezone.utc)

    if _mfa_is_locked(current_user, now):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(int(_MFA_LOCK_WINDOW.total_seconds()))},
        )

    if not await verify_password_async(
        payload.current_password.get_secret_value(), current_user.password_hash
    ):
        await _record_mfa_failure(current_user, db)
        await AuditLogger.emit(
            db,
            action="auth.password.change_failed",
            ip_address=ip,
            user_id=current_user.id,
            details={"email": current_user.email, "reason": "invalid_current_password"},
        )
        raise UnauthorizedException("Current password is incorrect")

    new_password = payload.new_password.get_secret_value()
    if await verify_password_async(new_password, current_user.password_hash):
        raise ConflictException(
            "The new password must be different from the current one"
        )

    was_required = current_user.must_change_password
    current_user.password_hash = await hash_password_async(new_password)
    current_user.must_change_password = False
    current_user.failed_login_attempts = 0
    current_user.locked_until = None
    if assurance is not None:
        current_user.access_version += 1

    revoked = await revoke_refresh_families(db, current_user.id, reason="password_change")
    await AuditLogger.emit(
        db,
        action="auth.password.changed",
        ip_address=ip,
        user_id=current_user.id,
        details={
            "email": current_user.email,
            "refresh_families_revoked": revoked,
            "was_required": was_required,
        },
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise

    record_assurance = hasattr(request.app.state, "access_queue")
    if record_assurance:
        from app.services.family_assurance import lock_policy_read

        await lock_policy_read(db)
        await db.refresh(current_user, with_for_update=True)
        if not current_user.is_active or not await verify_password_async(
            payload.new_password.get_secret_value(), current_user.password_hash,
        ):
            raise UnauthorizedException("Sign in again")
        now = datetime.now(timezone.utc)
    session, _refresh_fid = await _issue_session(
        response, current_user, db, now, record_assurance=record_assurance,
    )
    try:
        await db.commit()
    except Exception as exc:
        await db.rollback()
        raise HTTPException(
            status_code=503,
            detail=(
                "The password was changed, but a new session could not be issued; "
                "sign in again with the new password."
            ),
            headers={"Retry-After": "5"},
        ) from exc
    return session


@router.get("/sessions", response_model=list[SessionResponse])
async def list_sessions(
    request: Request,
    refresh_cookie: str | None = Cookie(default=None, alias=_REFRESH_COOKIE),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> list[SessionResponse]:
    """List active refresh-token sessions for the current user."""
    if _is_demo_locked_user(current_user):
        return []
    current_family = _current_family_id(refresh_cookie, request)
    rows = (
        await db.execute(
            select(RefreshTokenFamily)
            .where(
                RefreshTokenFamily.user_id == current_user.id,
                RefreshTokenFamily.revoked.is_(False),
            )
            .order_by(
                desc(RefreshTokenFamily.last_issued_at),
                desc(RefreshTokenFamily.created_at),
            )
        )
    ).scalars().all()
    return [
        SessionResponse(
            id=row.family_id,
            created_at=row.created_at,
            last_used_at=row.last_issued_at,
            current=row.family_id == current_family,
        )
        for row in rows
    ]


@router.delete("/sessions/{family_id}", status_code=204)
async def revoke_session(
    family_id: _uuid_mod.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> None:
    """Revoke one of the caller's sessions; tokens are never returned."""
    _forbid_demo_account_mutation(current_user)
    family = (
        await db.execute(
            select(RefreshTokenFamily).where(
                RefreshTokenFamily.family_id == family_id,
                RefreshTokenFamily.user_id == current_user.id,
            )
        )
    ).scalar_one_or_none()
    if family is not None and not family.revoked:
        family.revoked = True
        family.revoked_at = datetime.now(timezone.utc)
        family.revoked_reason = "user_revoked"
        await AuditLogger.emit(
            db,
            action="auth.session.revoked",
            ip_address="authenticated-session",
            user_id=current_user.id,
            details={"family_id": str(family_id), "scope": "single"},
            require_persistence=True,
            commit=False,
        )
        await db.commit()
    return None


@router.post(
    "/sessions/revoke-others",
    status_code=200,
    response_model=RevokedSessionsResponse,
)
async def revoke_other_sessions(
    request: Request,
    refresh_cookie: str | None = Cookie(default=None, alias=_REFRESH_COOKIE),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> RevokedSessionsResponse:
    """Revoke every session except the browser currently presenting the cookie."""
    _forbid_demo_account_mutation(current_user)
    current_family = _current_family_id(refresh_cookie, request)
    if current_family is None:
        raise UnauthorizedException("The current browser session could not be identified")
    result = await db.execute(
        select(RefreshTokenFamily).where(
            RefreshTokenFamily.user_id == current_user.id,
            RefreshTokenFamily.revoked.is_(False),
            RefreshTokenFamily.family_id != current_family,
        )
    )
    rows = list(result.scalars().all())
    now = datetime.now(timezone.utc)
    for family in rows:
        family.revoked = True
        family.revoked_at = now
        family.revoked_reason = "user_revoked_others"
    await AuditLogger.emit(
        db,
        action="auth.sessions.revoked_others",
        ip_address=extract_ip(request),
        user_id=current_user.id,
        details={"revoked_count": len(rows)},
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    return RevokedSessionsResponse(revoked=len(rows))


@router.get("/security-activity", response_model=list[SecurityActivityResponse])
async def security_activity(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_self_service),
) -> list[SecurityActivityResponse]:
    """Show recent security events for this account, with secrets excluded."""
    if _is_demo_locked_user(current_user):
        return []
    security_actions = (
        "auth.login.success",
        "auth.login.failure",
        "auth.login.locked",
        "auth.mfa.success",
        "auth.mfa.failure",
        "auth.mfa.enrolled",
        "auth.mfa.disabled",
        "auth.password.changed",
        "auth.password.change_failed",
        "auth.session.revoked",
        "auth.session_policy.revoked",
        "auth.reauthentication.success",
        "auth.reauthentication.failure",
        "auth.sessions.revoked_others",
        "auth.logout",
        "auth.refresh.failure",
    )
    rows = (
        await db.execute(
            select(AuditLog)
            .where(AuditLog.user_id == current_user.id,
                   or_(AuditLog.actor_kind.is_(None), AuditLog.actor_kind == "human"),
                   AuditLog.action.in_(security_actions))
            .order_by(desc(AuditLog.timestamp))
            .limit(50)
        )
    ).scalars().all()
    return [
        SecurityActivityResponse(
            id=row.id,
            timestamp=row.timestamp,
            action=row.action,
            ip_address=row.ip_address,
            details={} if legacy_subject(current_user).mode is AccessMode.MANAGED else {
                key: value
                for key, value in (row.details or {}).items()
                if key
                not in {
                    "email",
                    "password",
                    "secret",
                    "code",
                    "recovery_code",
                    "audit_hash",
                    "audit_prev_hash",
                }
            },
        )
        for row in rows
    ]
