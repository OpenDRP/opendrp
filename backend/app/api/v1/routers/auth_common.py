"""Shared helpers, constants, and session issuance for ``app.api.v1.routers.auth``."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import secrets
import uuid as _uuid_mod

from fastapi import Request, Response
from sqlalchemy.ext.asyncio import AsyncSession
import structlog

from app.services.access_sessions import session_data
from app.core import recovery_codes
from app.core.config import settings
from app.core.session_policy import Evidence
from app.core.crypto import decrypt_value
from app.core.exceptions import ForbiddenException
from app.core.rate_limit import RateLimiter
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    verify_password_async,
)
from app.models.token import RefreshTokenFamily
from app.models.session_policy import ProviderAssuranceProfile
from app.models.user import User, role_name
from app.schemas.user import TokenResponse, UserResponse

log = structlog.get_logger()

_LOCK_WINDOW = timedelta(minutes=15)
_MAX_DB_FAILED_ATTEMPTS = 5
_rate_limiter = RateLimiter(lock_window=_LOCK_WINDOW)
_REFRESH_COOKIE = "opendrp_refresh"
_CSRF_COOKIE = "opendrp_csrf"

# The single lockout answer, shared by the Redis limiter and the database
# counter so the two paths cannot be told apart. Status, detail and
# ``Retry-After`` must stay identical on both branches.
_LOCKOUT_DETAIL = "Too many failed login attempts. Please try again later."

_MFA_MAX_FAILED_ATTEMPTS = 5
_MFA_LOCK_WINDOW = timedelta(minutes=15)


def _mfa_is_locked(user: User, now: datetime) -> bool:
    locked_until = user.mfa_locked_until
    if locked_until is None:
        return False
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > now


async def _record_mfa_failure(user: User, db: AsyncSession) -> None:
    user.mfa_failed_attempts = (user.mfa_failed_attempts or 0) + 1
    if user.mfa_failed_attempts >= _MFA_MAX_FAILED_ATTEMPTS:
        user.mfa_locked_until = datetime.now(timezone.utc) + _MFA_LOCK_WINDOW
    await db.commit()


async def _clear_mfa_failures(user: User, db: AsyncSession) -> None:
    user.mfa_failed_attempts = 0
    user.mfa_locked_until = None


async def _consume_recovery_code(user: User, supplied: str) -> bool:
    """Consume one recovery code, accepting both HMAC and earlier bcrypt hashes."""
    code = supplied.strip().upper()
    hashes = list(user.mfa_recovery_codes or [])
    for index, stored_hash in enumerate(hashes):
        if recovery_codes.is_bcrypt_hash(stored_hash):
            matched = await verify_password_async(code, stored_hash)
        else:
            matched = recovery_codes.verify(code, stored_hash)
        if matched:
            hashes.pop(index)
            user.mfa_recovery_codes = hashes
            return True
    return False


async def _record_failed_login(email_key: str, ip: str) -> None:
    """Best-effort Redis failure counters for brute-force protection."""
    try:
        await asyncio.gather(
            _rate_limiter.incr_failure(f"email:{email_key}"),
            _rate_limiter.incr_failure(f"ip:{ip}"),
        )
    except Exception as exc:
        log.warning("login_failure_counter_error", error=str(exc)[:200])


async def _clear_login_rate_limit(email_key: str, ip: str) -> None:
    try:
        await asyncio.gather(
            _rate_limiter.reset(f"email:{email_key}"),
            _rate_limiter.reset(f"ip:{ip}"),
        )
    except Exception as exc:
        log.warning("login_rate_limit_reset_error", error=str(exc)[:200])


async def _issue_session(
    response: Response, user: User, db: AsyncSession, now: datetime, *, method: str = "password",
    record_assurance: bool = False, evidence: Evidence | None = None,
    assurance_profile: ProviderAssuranceProfile | None = None,
) -> tuple[TokenResponse, str]:
    """Mint one browser session: access token, refresh cookie, CSRF cookie, family."""
    data = session_data(user, method)
    absolute_bound = None
    access_bound = None
    installed = None
    if record_assurance:
        from app.services.session_policies import applicable_limits
        from app.services.identity import installation

        installed = await installation(db)
        limits = await applicable_limits(db, installation_id=_uuid_mod.UUID(installed.deployment_id),
                                         user=user, at=now, family_started=now)
        if limits is not None:
            absolute_bound = now + timedelta(hours=limits.absolute_hours)
            access_bound = min(absolute_bound, now + timedelta(minutes=limits.idle_minutes))
            if evidence is not None and evidence.valid_until is not None:
                access_bound = min(access_bound, evidence.valid_until)
    refresh_token, refresh_expires, refresh_jti, refresh_fid = create_refresh_token(
        data, deadline=absolute_bound,
    )
    access_token, expires_in = create_access_token(
        {**data, "family_id": refresh_fid},
        expires_delta=timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES),
        deadline=access_bound,
    )
    db.add(
        RefreshTokenFamily(
            id=_uuid_mod.uuid4(),
            family_id=_uuid_mod.UUID(refresh_fid),
            user_id=user.id,
            last_jti=refresh_jti,
            last_issued_at=now,
            revoked=False,
        )
    )

    if record_assurance:
        from app.services.family_assurance import stage_new_family

        await db.flush()
        assert installed is not None
        await stage_new_family(
            db, user=user, family_id=_uuid_mod.UUID(refresh_fid),
            installation_id=_uuid_mod.UUID(installed.deployment_id), method=method,
            authenticated_at=now, evidence=evidence, profile=assurance_profile,
        )

    response.set_cookie(
        _REFRESH_COOKIE,
        refresh_token,
        httponly=True,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite="lax",
        max_age=refresh_expires if absolute_bound is not None else settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path="/api/v1/auth",
    )
    response.set_cookie(
        _CSRF_COOKIE,
        secrets.token_urlsafe(32),
        httponly=False,
        secure=settings.AUTH_COOKIE_SECURE,
        samesite="lax",
        max_age=refresh_expires if absolute_bound is not None else settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path="/",
    )

    return (
        TokenResponse(
            access_token=access_token,
            token_type="bearer",
            expires_in=expires_in,
            user=_self_profile(user),
        ),
        refresh_fid,
    )


def _is_demo_locked_user(user: User) -> bool:
    """True when the account is the shared public demo viewer and must stay immutable."""
    if not settings.DEMO_MODE:
        return False
    return (
        user.email.strip().lower() == settings.DEMO_VIEWER_EMAIL.strip().lower()
        and role_name(user.role) == "viewer"
    )


def _self_profile(user: User) -> UserResponse:
    """Shared guests have no private sign-in history. Keep the admin view intact."""
    profile = UserResponse.model_validate(user)
    if "is_showcase" in UserResponse.model_fields:
        profile.is_showcase = settings.is_showcase
    if _is_demo_locked_user(user):
        # The 0.11.0 showcase mounts this router over its original profile schema.
        if "is_demo_guest" in UserResponse.model_fields:
            profile.is_demo_guest = True
        profile.last_login_at = None
        profile.updated_at = profile.created_at
        profile.failed_login_attempts = 0
        profile.locked_until = None
    return profile


def _forbid_demo_account_mutation(user: User) -> None:
    if _is_demo_locked_user(user):
        raise ForbiddenException(
            "This demo account is read-only; password, MFA, and session changes are disabled."
        )


def _user_is_db_locked(user: User, now: datetime) -> bool:
    if user.locked_until is None:
        return False
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > now


def _current_family_id(
    refresh_cookie: str | None, request: Request | None = None
) -> _uuid_mod.UUID | None:
    """Identify the current browser from its cookie, with an access-token fallback."""
    token = refresh_cookie
    if not token and request is not None:
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
    if not token:
        return None
    import sys

    auth_mod = sys.modules.get("app.api.v1.routers.auth")
    decode_fn = getattr(auth_mod, "decode_token", decode_token) if auth_mod else decode_token
    payload = decode_fn(token)
    try:
        family_id = payload.get("family_id")
        return _uuid_mod.UUID(str(family_id)) if family_id else None
    except (ValueError, TypeError):
        return None


def _decrypted_totp_secret(user: User) -> str | None:
    """The user's TOTP secret, or None when the stored value cannot be read."""
    if not user.totp_secret:
        return None
    import sys

    auth_mod = sys.modules.get("app.api.v1.routers.auth")
    decrypt_fn = getattr(auth_mod, "decrypt_value", decrypt_value) if auth_mod else decrypt_value
    try:
        return decrypt_fn(user.totp_secret)
    except RuntimeError:
        log.error("mfa_secret_undecryptable", user_id=str(user.id))
        return None
