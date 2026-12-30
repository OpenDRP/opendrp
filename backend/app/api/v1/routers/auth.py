"""Authentication router: login, demo sign-in, invitations, refresh, and logout.

Sub-routers for OIDC (``auth_oidc``), self-service sessions/password
(``auth_sessions``), and TOTP MFA (``auth_mfa``) are included on ``router``
so every ``/api/v1/auth/*`` URL contract stays unchanged while each file remains
small and focused.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
from typing import NoReturn, Optional
import uuid as _uuid_mod

from fastapi import APIRouter, Body, Cookie, Depends, Header, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db
from app.api.v1.routers.auth_common import (
    _CSRF_COOKIE,
    _LOCK_WINDOW,
    _LOCKOUT_DETAIL,
    _MAX_DB_FAILED_ATTEMPTS,
    _REFRESH_COOKIE,
    _clear_login_rate_limit,
    _clear_mfa_failures,
    _consume_recovery_code,
    _current_family_id,
    _decrypted_totp_secret,
    _forbid_demo_account_mutation,
    _issue_session,
    _mfa_is_locked,
    _rate_limiter,
    _record_failed_login,
    _record_mfa_failure,
    _self_profile,
    _user_is_db_locked,
)
from app.api.v1.routers.auth_mfa import router as mfa_router
from app.api.v1.routers.auth_oidc import (
    _resolve_oidc_redirect_uri,
    router as oidc_router,
)
from app.api.v1.routers.auth_sessions import router as sessions_router
from app.core import totp
from app.core.session_policy import Evidence, Factor
from app.core.access import AccessMode, legacy_subject
from app.services.access_sessions import binding_from_verified, session_data
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.crypto import decrypt_value
from app.core.exceptions import (
    ForbiddenException,
    NotFoundException,
    UnauthorizedException,
)
from app.core.request_rate_limit import RequestRateLimiter
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password_async,
    verify_password_async,
)
from app.models.token import RefreshTokenFamily
from app.models.user import User, role_name
from app.schemas.user import (
    AcceptInvitationRequest,
    DemoStatusResponse,
    InvitationAccepted,
    LoginRequest,
    RefreshTokenRequest,
    TokenResponse,
)
from app.services import invitations
from app.services.refresh_sessions import revoke_refresh_families

__all__ = [
    "router",
    "_current_family_id",
    "_decrypted_totp_secret",
    "_forbid_demo_account_mutation",
    "_issue_session",
    "_rate_limiter",
    "_resolve_oidc_redirect_uri",
    "decrypt_value",
]

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse, status_code=200)
async def login(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    form_data: Optional[OAuth2PasswordRequestForm] = Depends(lambda: None),
    body: Optional[LoginRequest] = Body(default=None),
) -> TokenResponse:
    email: Optional[str] = None
    password: Optional[str] = None

    if form_data is not None:
        email = form_data.username
        password = form_data.password
    elif body is not None:
        email = body.email
        password = body.password.get_secret_value()

    ip = extract_ip(request)
    now = datetime.now(timezone.utc)

    if not email or not password:
        await AuditLogger.emit(
            db,
            action="auth.login.failure",
            ip_address=ip,
            details={"reason": "missing_credentials", "email_provided": bool(email)},
        )
        raise HTTPException(status_code=400, detail="Email and password are required")

    email_key = email.lower()

    email_locked = await _rate_limiter.is_locked(f"email:{email_key}")
    ip_locked = await _rate_limiter.is_locked(f"ip:{ip}")
    if email_locked or ip_locked:
        await AuditLogger.emit(
            db,
            action="auth.login.locked",
            ip_address=ip,
            details={
                "reason": "rate_limit_lock",
                "email": email_key,
                "email_locked": email_locked,
                "ip_locked": ip_locked,
                "lock_window_seconds": _rate_limiter.lock_window_seconds,
            },
        )
        retry_after = _rate_limiter.lock_window_seconds
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(retry_after)},
        )

    result = await db.execute(select(User).where(User.email == email_key).execution_options(populate_existing=True))
    user: User | None = result.scalar_one_or_none()

    if user is None:
        await verify_password_async(password, DUMMY_PASSWORD_HASH)
        password_ok = False
    else:
        password_ok = await verify_password_async(password, user.password_hash)
    user_active = bool(user and user.is_active)
    user_db_locked = bool(user and _user_is_db_locked(user, now))

    if not password_ok or not user_active or user_db_locked:
        await _record_failed_login(email_key, ip)
        if user is not None:
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= _MAX_DB_FAILED_ATTEMPTS:
                user.locked_until = datetime.now(timezone.utc) + _LOCK_WINDOW
        if user is None:
            details_reason = "invalid_credentials"
        elif user_db_locked:
            details_reason = "account_locked"
        elif not user.is_active:
            details_reason = "account_disabled"
        else:
            details_reason = "invalid_credentials"
        await AuditLogger.emit(
            db,
            action="auth.login.failure",
            ip_address=ip,
            user_id=user.id if user else None,
            details={"email": email_key, "reason": details_reason},
        )
        if user is not None:
            try:
                await db.commit()
            except Exception:
                await db.rollback()
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if user is None:  # pragma: no cover - unreachable by construction
        raise HTTPException(status_code=401, detail="Invalid email or password")

    if hasattr(request.app.state, "access_queue"):
        from app.services.family_assurance import lock_policy_read

        await lock_policy_read(db)
    if legacy_subject(user).mode is AccessMode.MANAGED or hasattr(request.app.state, "access_queue"):
        # Serialize TOTP consumption with concurrent password and OIDC logins.
        verified_hash = user.password_hash
        await db.refresh(user, with_for_update=True)
        if not user.is_active or user.password_hash != verified_hash or _user_is_db_locked(user, now):
            raise UnauthorizedException("Invalid email or password")
    verified_factor = None
    recovery_ok = False
    if user.totp_enabled_at is not None:
        supplied_code = (
            body.totp_code.get_secret_value()
            if body is not None and body.totp_code is not None
            else ""
        )
        supplied_recovery = (
            body.recovery_code.get_secret_value()
            if body is not None and body.recovery_code is not None
            else ""
        )
        if _mfa_is_locked(user, now):
            raise HTTPException(
                status_code=429, detail="Too many MFA attempts. Please try again later."
            )
        secret = _decrypted_totp_secret(user)
        step = totp.verify(secret, supplied_code) if secret and supplied_code else None
        replayed = (
            step is not None
            and user.totp_last_used_step is not None
            and step <= user.totp_last_used_step
        )
        recovery_ok = bool(supplied_recovery) and await _consume_recovery_code(
            user, supplied_recovery
        )

        if (step is None or replayed) and not recovery_ok:
            if not supplied_code and not supplied_recovery:
                await _record_mfa_failure(user, db)
                await AuditLogger.emit(
                    db,
                    action="auth.mfa.failure",
                    ip_address=ip,
                    user_id=user.id,
                    details={"email": email_key, "reason": "code_missing"},
                )
                raise HTTPException(status_code=401, detail="MFA code required")

            await _record_failed_login(email_key, ip)
            await _record_mfa_failure(user, db)
            user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
            if user.failed_login_attempts >= _MAX_DB_FAILED_ATTEMPTS:
                user.locked_until = datetime.now(timezone.utc) + _LOCK_WINDOW
            await AuditLogger.emit(
                db,
                action="auth.mfa.failure",
                ip_address=ip,
                user_id=user.id,
                details={
                    "email": email_key,
                    "reason": "replay_detected" if replayed else "invalid_code",
                    "failed_login_attempts": user.failed_login_attempts,
                },
            )
            try:
                await db.commit()
            except Exception:
                await db.rollback()
            raise HTTPException(status_code=401, detail="Invalid MFA code")

        if not recovery_ok:
            user.totp_last_used_step = step
            verified_factor = Factor.LOCAL_TOTP
        await _clear_mfa_failures(user, db)
        await AuditLogger.emit(
            db,
            action="auth.mfa.success",
            ip_address=ip,
            user_id=user.id,
            details={
                "email": email_key,
                "step": step,
                "method": "recovery_code" if recovery_ok else "totp",
            },
            require_persistence=hasattr(request.app.state, "access_queue"),
            commit=not hasattr(request.app.state, "access_queue"),
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    if hasattr(request.app.state, "access_queue"):
        now = datetime.now(timezone.utc)
        evidence = Evidence(verified_factor, now) if verified_factor is not None else None
        session, refresh_fid = await _issue_session(
            response, user, db, now, record_assurance=True, evidence=evidence,
        )
    else:
        session, refresh_fid = await _issue_session(response, user, db, now)
    await AuditLogger.emit(
        db,
        action="auth.login.success",
        ip_address=ip,
        user_id=user.id,
        details={
            "email": email_key,
            "role": role_name(user.role),
            "refresh_family_id": refresh_fid,
        },
        verified={"method": "password", "access_version": user.access_version,
                  "factor": "recovery" if recovery_ok else "totp" if verified_factor else "primary"},
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception as exc:
        await db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Session could not be persisted; sign-in was not completed",
            headers={"Retry-After": "5"},
        ) from exc

    await _clear_login_rate_limit(email_key, ip)
    return session


@router.get("/demo-status", response_model=DemoStatusResponse)
async def demo_status() -> DemoStatusResponse:
    """Expose whether public one-click demo viewer sign-in is enabled."""
    if not settings.DEMO_MODE:
        return DemoStatusResponse(enabled=False, email=None)
    return DemoStatusResponse(
        enabled=True,
        email=settings.DEMO_VIEWER_EMAIL.strip().lower(),
    )


@router.post("/demo-login", response_model=TokenResponse, status_code=200)
async def demo_login(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Sign into the shared read-only demo viewer account when ``DEMO_MODE=true``."""
    if not settings.DEMO_MODE:
        raise NotFoundException("Demo login is not enabled")

    ip = extract_ip(request)
    demo_verdict = await RequestRateLimiter.check(f"public-demo:{ip}", limit_per_minute=30)
    if not demo_verdict.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(demo_verdict.retry_after or 60)},
        )
    if await _rate_limiter.is_locked(f"ip:{ip}"):
        retry_after = _rate_limiter.lock_window_seconds
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(retry_after)},
        )

    demo_email = settings.DEMO_VIEWER_EMAIL.strip().lower()
    user = (
        await db.execute(select(User).where(func.lower(User.email) == demo_email))
    ).scalar_one_or_none()
    if (user is None or not user.is_active or role_name(user.role) != "viewer"
            or legacy_subject(user).mode is AccessMode.MANAGED):
        raise ForbiddenException("Demo viewer account is not configured")

    now = datetime.now(timezone.utc)
    user.last_login_at = now
    session, refresh_fid = await _issue_session(response, user, db, now)
    await AuditLogger.emit(
        db,
        action="auth.login.success",
        ip_address=ip,
        user_id=user.id,
        details={
            "email": demo_email,
            "role": role_name(user.role),
            "refresh_family_id": refresh_fid,
            "demo": True,
        },
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception as exc:
        await db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Session could not be persisted; sign-in was not completed",
            headers={"Retry-After": "5"},
        ) from exc
    return session


@router.post("/accept-invitation", status_code=200, response_model=InvitationAccepted)
async def accept_invitation(
    request: Request,
    payload: AcceptInvitationRequest,
    db: AsyncSession = Depends(get_db),
) -> InvitationAccepted:
    """Spend an invitation token and set the account's password."""
    ip = extract_ip(request)
    inv_verdict = await RequestRateLimiter.check(f"public-invite:{ip}", limit_per_minute=20)
    if not inv_verdict.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(inv_verdict.retry_after or 60)},
        )
    user = await invitations.find_by_token(db, payload.token.get_secret_value())
    if user is None or not user.is_active or invitations.is_expired(user):
        raise UnauthorizedException("This invitation is invalid or has expired")

    user.password_hash = await hash_password_async(
        payload.new_password.get_secret_value()
    )
    user.must_change_password = False
    user.failed_login_attempts = 0
    user.locked_until = None
    invitations.clear_invitation(user)
    await revoke_refresh_families(db, user.id, reason="invitation_accepted")
    await AuditLogger.emit(
        db,
        action="auth.invitation.accepted",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={"email": user.email},
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise
    return InvitationAccepted(status="accepted")


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(
    request: Request,
    response: Response,
    body: RefreshTokenRequest | None = Body(default=None),
    refresh_cookie: str | None = Cookie(default=None, alias=_REFRESH_COOKIE),
    csrf_cookie: str | None = Cookie(default=None, alias=_CSRF_COOKIE),
    csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    ip = extract_ip(request)
    refresh_value = body.refresh_token if body and body.refresh_token else refresh_cookie
    cookie_presented = bool(refresh_cookie) and not (body and body.refresh_token)
    if cookie_presented and (
        not csrf_cookie
        or not csrf_header
        or not secrets.compare_digest(csrf_cookie, csrf_header)
    ):
        raise UnauthorizedException("CSRF validation failed")
    if not refresh_value:
        raise UnauthorizedException("Refresh token is required")

    def refuse(detail: str) -> NoReturn:
        headers = None
        if cookie_presented:
            clearing = Response()
            clearing.delete_cookie(_REFRESH_COOKIE, path="/api/v1/auth")
            headers = {"set-cookie": clearing.headers["set-cookie"]}
        raise UnauthorizedException(detail, headers=headers)

    payload = decode_token(refresh_value)
    if not payload:
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            details={"reason": "invalid_token"},
        )
        refuse("Invalid refresh token")
    if payload.get("type") != "refresh":
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            details={"reason": "bad_token_type", "got": payload.get("type")},
        )
        refuse("Invalid token type")
    user_id_str = payload.get("sub")
    family_id_str = payload.get("family_id")
    jti = payload.get("jti")
    user_id = None
    try:
        user_id = _uuid_mod.UUID(user_id_str) if user_id_str else None
    except (ValueError, TypeError):
        refuse("Invalid token payload")
    if not user_id or not family_id_str:
        refuse("Invalid token payload")

    result = await db.execute(select(User).where(User.id == user_id).execution_options(populate_existing=True))
    user = result.scalar_one_or_none()
    if not user or not user.is_active:
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            user_id=user_id,
            details={"reason": "user_missing_or_inactive"},
        )
        refuse("User not found or inactive")

    regulated_composition = hasattr(request.app.state, "access_queue")
    if regulated_composition:
        from app.services.family_assurance import lock_policy_read

        await lock_policy_read(db)
        await db.refresh(user, with_for_update={"read": True})
        if not user.is_active:
            refuse("User not found or inactive")
    now = datetime.now(timezone.utc)
    try:
        family_uuid = _uuid_mod.UUID(family_id_str)
    except (ValueError, TypeError):
        refuse("Invalid refresh token payload")

    family_query = select(RefreshTokenFamily).where(
        RefreshTokenFamily.family_id == family_uuid
    )
    if db.get_bind().dialect.name == "postgresql":
        family_query = family_query.with_for_update()
    fam = (
        await db.execute(family_query.execution_options(populate_existing=True))
    ).scalar_one_or_none()

    if fam is None:
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            user_id=user_id,
            details={"reason": "family_not_found", "family_id": family_id_str},
        )
        refuse("Refresh token family unknown")

    if fam.revoked:
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            user_id=user_id,
            details={
                "reason": "family_revoked",
                "family_id": family_id_str,
                "revoked_reason": fam.revoked_reason,
            },
        )
        refuse("Refresh token has been revoked")

    if fam.user_id != user.id:
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            user_id=user_id,
            details={"reason": "family_user_mismatch"},
        )
        refuse("Refresh token does not match user")

    if fam.last_jti and fam.last_jti != jti:
        old_jti = fam.last_jti
        fam.revoked = True
        fam.revoked_at = now
        fam.revoked_reason = "reuse_detected"
        await AuditLogger.emit(
            db,
            action="auth.refresh.failure",
            ip_address=ip,
            user_id=user_id,
            details={
                "reason": "reuse_detected",
                "family_id": family_id_str,
                "old_jti": old_jti,
                "presented_jti": jti,
            },
            require_persistence=True,
            commit=False,
        )
        await db.commit()
        refuse("Refresh token reuse detected; family revoked")

    if payload.get("method") == "oidc":
        from app.services.identity import oidc_session_active

        if not await oidc_session_active(db, user.id, family_uuid):
            refuse("OIDC session requires sign-in")
    if legacy_subject(user).mode is AccessMode.MANAGED:
        binding = binding_from_verified(user, payload)
        if binding is None or binding.version != user.access_version:
            refuse("Session changed; sign in again")
    access_deadline = None
    refresh_deadline = None
    if regulated_composition:
        from app.services.family_assurance import runtime_decision

        now = datetime.now(timezone.utc)
        assurance_result = await runtime_decision(
            db, user, family_uuid, payload.get("method"), now, record_terminal=True,
        )
        if assurance_result is not None:
            decision, row = assurance_result
            if not decision.allowed:
                await db.commit()
                refuse(decision.status.value)
            access_deadline = min(decision.idle_until, decision.absolute_until)
            if row is not None and row.valid_until is not None:
                from app.core.session_policy import utc

                access_deadline = min(access_deadline, utc(row.valid_until))
            refresh_deadline = decision.absolute_until
    data = session_data(user, payload.get("method", "password"))
    access_token, expires_in = create_access_token(
        {**data, "family_id": family_id_str},
        expires_delta=timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES),
        deadline=access_deadline,
    )
    new_refresh, new_refresh_expires, new_jti, _ = create_refresh_token(
        data, family_id=family_id_str, deadline=refresh_deadline
    )
    user_response = _self_profile(user)
    response.set_cookie(
        _REFRESH_COOKIE,
        new_refresh,
        httponly=True,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite="lax",
        max_age=new_refresh_expires,
        path="/api/v1/auth",
    )
    response.set_cookie(
        _CSRF_COOKIE,
        secrets.token_urlsafe(32),
        httponly=False,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite="lax",
        max_age=new_refresh_expires,
        path="/",
    )
    fam.last_jti = new_jti
    fam.last_issued_at = now
    await AuditLogger.emit(
        db,
        action="auth.refresh.success",
        ip_address=ip,
        user_id=user_id,
        details={"family_id": family_id_str, "new_jti": new_jti},
        require_persistence=True,
        commit=False,
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        raise HTTPException(
            status_code=503, detail="Refresh rotation could not be committed"
        )

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        user=user_response,
    )


@router.post("/logout", status_code=204)
async def logout(
    request: Request,
    response: Response,
    body: RefreshTokenRequest | None = Body(default=None),
    refresh_cookie: str | None = Cookie(default=None, alias=_REFRESH_COOKIE),
    csrf_cookie: str | None = Cookie(default=None, alias=_CSRF_COOKIE),
    csrf_header: str | None = Header(default=None, alias="X-CSRF-Token"),
    db: AsyncSession = Depends(get_db),
) -> None:
    refresh_value = body.refresh_token if body and body.refresh_token else refresh_cookie
    if (
        refresh_cookie
        and not (body and body.refresh_token)
        and (
            not csrf_cookie
            or not csrf_header
            or not secrets.compare_digest(csrf_cookie, csrf_header)
        )
    ):
        raise UnauthorizedException("CSRF validation failed")
    if refresh_value:
        refresh_payload = decode_token(refresh_value)
        family_id = (
            refresh_payload.get("family_id")
            if refresh_payload and refresh_payload.get("type") == "refresh"
            else None
        )
        if family_id:
            try:
                family = (
                    await db.execute(
                        select(RefreshTokenFamily).where(
                            RefreshTokenFamily.family_id == _uuid_mod.UUID(family_id)
                        )
                    )
                ).scalar_one_or_none()
                if family:
                    family.revoked = True
                    family.revoked_at = datetime.now(timezone.utc)
                    family.revoked_reason = "logout"
                    await db.commit()
            except (ValueError, TypeError):
                pass
    response.delete_cookie(_REFRESH_COOKIE, path="/api/v1/auth")
    response.delete_cookie(_CSRF_COOKIE, path="/")

    current_user: Optional[User] = None
    try:
        from app.api.deps import reusable_oauth2

        token = await reusable_oauth2(request)
        if token:
            payload = decode_token(token)
            if payload and payload.get("type") == "access":
                user_id_str = payload.get("sub")
                if user_id_str:
                    user_id = _uuid_mod.UUID(user_id_str)
                    result = await db.execute(select(User).where(User.id == user_id))
                    u = result.scalar_one_or_none()
                    if u and u.is_active:
                        current_user = u
    except Exception:
        current_user = None

    if current_user is not None:
        try:
            await AuditLogger.emit(
                db,
                action="auth.logout",
                ip_address=extract_ip(request),
                user_id=current_user.id,
                details={"email": current_user.email},
            )
        except Exception:
            pass
    return None


router.include_router(oidc_router)
router.include_router(sessions_router)
router.include_router(mfa_router)
