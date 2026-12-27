"""OIDC / SSO endpoints (Authorization Code + PKCE) mounted under ``/auth``."""

from __future__ import annotations

from datetime import datetime, timezone
import secrets
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, SecretStr
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
import structlog

from app.api.deps import extract_ip, get_db
from app.api.v1.routers.auth_common import (
    _LOCKOUT_DETAIL, _issue_session, _clear_mfa_failures, _decrypted_totp_secret,
    _mfa_is_locked, _record_mfa_failure,
)
from app.core import totp
from app.core.access import AccessMode, legacy_subject
from app.services.access_sessions import prepare_new_account
from app.services.admin_invariants import lock_active_admin_set
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import ForbiddenException, NotFoundException, UnauthorizedException
from app.core.request_rate_limit import RequestRateLimiter
from app.core.security import hash_password_async
from app.models.user import User, role_name
from app.schemas.user import TokenResponse
from app.services import invitations

router = APIRouter()
log = structlog.get_logger()


class OidcConfigResponse(BaseModel):
    enabled: bool
    provider_name: str


class OidcLoginStartResponse(BaseModel):
    authorization_url: str
    state: str


class OidcCallbackRequest(BaseModel):
    code: str
    state: str
    totp_code: SecretStr | None = None


def _resolve_oidc_redirect_uri(request: Request) -> str:
    configured = (settings.OIDC_REDIRECT_URI or "").strip()
    if configured:
        return configured
    origin = invitations.public_origin()
    if origin:
        return f"{origin}/login"
    return f"{str(request.base_url).rstrip('/')}/login"


@router.get("/oidc/config", response_model=OidcConfigResponse)
async def oidc_config() -> OidcConfigResponse:
    from app.services.oidc_service import is_oidc_configured

    return OidcConfigResponse(
        enabled=is_oidc_configured(),
        provider_name=(settings.OIDC_PROVIDER_NAME or "SSO").strip() or "SSO",
    )


@router.get("/oidc/login", response_model=OidcLoginStartResponse)
async def oidc_login_start(request: Request) -> OidcLoginStartResponse:
    from app.services.oidc_service import (
        build_oidc_authorization_url,
        discover_oidc_metadata,
        generate_pkce_pair,
        is_oidc_configured,
        store_oidc_state,
    )

    if not is_oidc_configured():
        raise NotFoundException("OIDC SSO is not configured")

    ip = extract_ip(request)
    oidc_verdict = await RequestRateLimiter.check(f"public-oidc-login:{ip}", limit_per_minute=30)
    if not oidc_verdict.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(oidc_verdict.retry_after or 60)},
        )

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier, code_challenge = generate_pkce_pair()
    try:
        metadata = await discover_oidc_metadata()
        redirect_uri = _resolve_oidc_redirect_uri(request)
        auth_url = await build_oidc_authorization_url(
            metadata,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            redirect_uri=redirect_uri,
        )
    except Exception as exc:
        log.warning("oidc_login_start_failed", err=type(exc).__name__, ip=ip)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC identity provider is unavailable or misconfigured",
        ) from exc
    await store_oidc_state(state, nonce=nonce, code_verifier=code_verifier)
    return OidcLoginStartResponse(authorization_url=auth_url, state=state)


@router.post("/oidc/callback", response_model=TokenResponse)
async def oidc_login_callback(
    body: OidcCallbackRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    from app.services.oidc_service import (
        consume_oidc_state,
        exchange_code_and_verify_id_token,
        is_oidc_configured,
        resolve_oidc_role,
        validate_oidc_email_domain,
    )

    if not is_oidc_configured():
        raise NotFoundException("OIDC SSO is not configured")

    ip = extract_ip(request)
    cb_verdict = await RequestRateLimiter.check(f"public-oidc-cb:{ip}", limit_per_minute=30)
    if not cb_verdict.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=_LOCKOUT_DETAIL,
            headers={"Retry-After": str(cb_verdict.retry_after or 60)},
        )
    saved = await consume_oidc_state(body.state)
    if saved is None:
        raise UnauthorizedException("Invalid or expired OIDC state")

    try:
        claims = await exchange_code_and_verify_id_token(
            code=body.code,
            code_verifier=saved["code_verifier"],
            expected_nonce=saved["nonce"],
            redirect_uri=_resolve_oidc_redirect_uri(request),
        )
    except Exception as exc:
        log.warning("oidc_callback_failed", err=type(exc).__name__, ip=ip)
        raise UnauthorizedException("OIDC authentication failed") from exc

    email = str(claims.get("email") or claims.get("preferred_username") or "").strip().lower()
    if not email or "@" not in email:
        raise UnauthorizedException("OIDC ID token did not include a valid email claim")
    issuer_host = (urlsplit((settings.OIDC_ISSUER_URL or "").strip()).hostname or "").lower()
    is_entra = issuer_host in {"login.microsoftonline.com", "sts.windows.net"}
    verified_claim = claims.get("email_verified")
    if verified_claim is False:
        raise ForbiddenException("OIDC account email is not verified")
    if verified_claim is not True and not (is_entra and verified_claim is None):
        raise ForbiddenException("OIDC account email is not verified")

    resolved_role = resolve_oidc_role(claims)
    full_name = str(claims.get("name") or email.split("@")[0]).strip()[:120]
    now = datetime.now(timezone.utc)

    # Role mapping and administrator creation share the administrator writer
    # lock before reading the target, so role/activity observations stay current.
    await lock_active_admin_set(db)

    user = (
        await db.execute(select(User).where(func.lower(User.email) == email).with_for_update().execution_options(populate_existing=True))
    ).scalar_one_or_none()
    domain_refusal = validate_oidc_email_domain(email, claims, is_new_user=user is None)
    if domain_refusal is not None:
        raise ForbiddenException(domain_refusal)

    if user is None:
        user = User(
            email=email,
            full_name=full_name,
            password_hash=await hash_password_async(secrets.token_urlsafe(32)),
            role=resolved_role,
            is_active=True,
            must_change_password=False,
            must_enrol_mfa=False,
            totp_enabled_at=None,
        )
        await prepare_new_account(db, user, oidc=True)
        if settings.DEMO_MODE and user.access_mode == AccessMode.MANAGED.value:
            raise ForbiddenException("access_unavailable")
        db.add(user)
        await db.flush()
    else:
        if not user.is_active:
            raise ForbiddenException("User account is inactive")
        if legacy_subject(user).mode is AccessMode.MANAGED:
            if settings.DEMO_MODE:
                raise ForbiddenException("access_unavailable")
            if user.totp_enabled_at is not None:
                if _mfa_is_locked(user, now):
                    raise HTTPException(429, "Too many MFA attempts. Please try again later.")
                secret = _decrypted_totp_secret(user)
                code = body.totp_code.get_secret_value() if body.totp_code else None
                step = totp.verify(secret, code) if secret and code else None
                if step is None or (user.totp_last_used_step is not None and step <= user.totp_last_used_step):
                    if code:
                        await _record_mfa_failure(user, db)
                    await AuditLogger.emit(db, action="auth.mfa.failure", user_id=user.id, ip_address=ip,
                                           details={"method": "oidc"})
                    raise UnauthorizedException("Second factor required")
                user.totp_last_used_step = step
                await _clear_mfa_failures(user, db)
                await AuditLogger.emit(db, action="auth.mfa.success", user_id=user.id, ip_address=ip,
                                       details={"method": "oidc"}, require_persistence=True, commit=False)
        elif (settings.OIDC_GROUP_ROLE_MAP or "").strip() and user.role != resolved_role:
            from app.services.admin_invariants import (
                LastActiveAdminError,
                ensure_active_admin_remains,
            )

            try:
                await ensure_active_admin_remains(
                    db, user, final_role=role_name(resolved_role)
                )
                user.role = resolved_role
            except LastActiveAdminError:
                pass

    user.last_login_at = now
    session, refresh_fid = await _issue_session(response, user, db, now, method="oidc")
    await AuditLogger.emit(
        db,
        action="auth.oidc_login",
        ip_address=ip,
        user_id=user.id,
        details={
            "email": email,
            "role": role_name(user.role),
            "provider": settings.OIDC_PROVIDER_NAME,
            "refresh_family_id": refresh_fid,
        },
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    return session
