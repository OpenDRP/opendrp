"""OIDC / SSO endpoints (Authorization Code + PKCE) mounted under ``/auth``."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from uuid import UUID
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
from app.core.session_policy import Evidence, Factor
from app.core.access import AccessMode, legacy_subject
from app.services.access_sessions import prepare_new_account
from app.services.admin_invariants import lock_active_admin_set
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import ForbiddenException, NotFoundException, UnauthorizedException
from app.core.request_rate_limit import RequestRateLimiter
from app.core.security import hash_password_async
from app.models.user import User, UserRole, role_name
from app.models.identity import IdentityLink
from app.models.session_policy import ProviderAssuranceProfile
from app.schemas.user import TokenResponse
from app.services import invitations, identity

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
async def oidc_login_start(request: Request, db: AsyncSession = Depends(get_db)) -> OidcLoginStartResponse:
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
        max_age = None
        acr_values = None
        if hasattr(request.app.state, "access_queue"):
            from app.services.session_policies import current_provider_profile

            profile = await current_provider_profile(db)
            if profile is not None:
                max_age = profile.max_age_seconds
                acr_values = " ".join(sorted(profile.accepted_acr))
        auth_url = await build_oidc_authorization_url(
            metadata,
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            redirect_uri=redirect_uri,
            max_age=max_age, acr_values=acr_values,
        )
    except Exception as exc:
        log.warning("oidc_login_start_failed", err=type(exc).__name__, ip=ip)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC identity provider is unavailable or misconfigured",
        ) from exc
    await store_oidc_state(state, nonce=nonce, code_verifier=code_verifier, redirect_uri=redirect_uri)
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
        oidc_context,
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
    redirect_uri = _resolve_oidc_redirect_uri(request)
    if saved is None or saved.get("context") != oidc_context(redirect_uri):
        raise UnauthorizedException("Invalid or expired OIDC state")

    try:
        claims = await exchange_code_and_verify_id_token(
            code=body.code,
            code_verifier=saved["code_verifier"],
            expected_nonce=saved["nonce"],
            redirect_uri=redirect_uri,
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

    proof = identity.verified_proof(claims, now)
    from dataclasses import replace
    from app.services.scim.evidence import candidate, enroll

    if saved.get("challenge_at"):
        proof = replace(proof, challenge_at=datetime.fromtimestamp(float(saved["challenge_at"]), timezone.utc))
    link = await identity.find_link(db, proof)
    matched = await candidate(db, proof, claims, link)
    if link is None:
        if await db.scalar(select(User.id).where(func.lower(User.email) == email)):
            raise ForbiddenException("OIDC identity requires administrator verification")
        user = None
    else:
        user = await db.get(User, link.user_id, populate_existing=True, with_for_update=True) if link.user_id else None
        if user is None:
            raise UnauthorizedException("OIDC identity is unavailable")
    domain_refusal = validate_oidc_email_domain(email, claims, is_new_user=user is None)
    if domain_refusal is not None:
        raise ForbiddenException(domain_refusal)

    if user is None:
        user = User(
            email=email,
            full_name=full_name,
            password_hash=await hash_password_async(secrets.token_urlsafe(32)),
            role=UserRole.viewer if matched else resolved_role,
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
        link = await identity.new_link(db, user, proof)
        if matched:
            await enroll(db, matched, link, user, now)
    else:
        if not user.is_active:
            raise ForbiddenException("User account is inactive")
        if settings.DEMO_MODE and legacy_subject(user).mode is AccessMode.MANAGED:
            raise ForbiddenException("access_unavailable")

    if link is None:
        raise UnauthorizedException("OIDC identity is unavailable")
    verified_local_factor = False
    if user.totp_enabled_at is not None:
        code = body.totp_code.get_secret_value() if body.totp_code else None
        if code is None:
            from app.services.oidc_service import store_oidc_challenge

            challenge = secrets.token_urlsafe(32)
            await store_oidc_challenge(challenge, {
                "link": str(link.id), "version": str(link.version), "user_version": str(user.access_version),
                "challenge_at": proof.challenge_at.isoformat() if proof.challenge_at else "",
                "iat": proof.issued_at.isoformat(), "verified_at": proof.verified_at.isoformat(),
                "valid_until": proof.valid_until.isoformat(),
                "groups": json.dumps(sorted(proof.groups) if proof.groups is not None else None),
                "role": role_name(resolved_role), "context": oidc_context(redirect_uri),
            })
            raise HTTPException(401, "Second factor required", headers={"X-OIDC-Challenge": challenge})
        await _verify_factor(db, user, code, ip)
        verified_local_factor = True
    record_assurance = hasattr(request.app.state, "access_queue")
    assurance_profile = None
    provider_evidence = None
    if record_assurance and user.totp_enabled_at is None and link.state == "approved":
        from app.core.mfa_policy import mfa_required_by_policy
        from app.services.session_policies import current_provider_profile, verified_idp_evidence

        if not mfa_required_by_policy(user.role, user.totp_enabled_at) and not user.must_enrol_mfa:
            profile = await current_provider_profile(db)
            if profile is not None:
                provider_evidence = verified_idp_evidence(
                    claims, profile=profile, installation_id=link.installation_id,
                    expected_issuer=link.issuer, expected_subject=link.subject, at=datetime.now(timezone.utc),
                )
                if provider_evidence is not None:
                    assurance_profile = profile
    return await _finish_oidc(
        db, response, user, link, proof, resolved_role, ip,
        record_assurance=record_assurance, verified_local_factor=verified_local_factor,
        provider_evidence=provider_evidence, assurance_profile=assurance_profile,
    )


async def _verify_factor(db: AsyncSession, user: User, code: str, ip: str) -> None:
    now = datetime.now(timezone.utc)
    if _mfa_is_locked(user, now):
        raise HTTPException(429, "Too many MFA attempts. Please try again later.")
    secret = _decrypted_totp_secret(user)
    step = totp.verify(secret, code) if secret else None
    if step is None or (user.totp_last_used_step is not None and step <= user.totp_last_used_step):
        await _record_mfa_failure(user, db)
        await AuditLogger.emit(db, action="auth.mfa.failure", user_id=user.id, ip_address=ip,
                               details={"method": "oidc"})
        raise UnauthorizedException("Second factor required")
    user.totp_last_used_step = step
    await _clear_mfa_failures(user, db)
    await AuditLogger.emit(db, action="auth.mfa.success", user_id=user.id, ip_address=ip,
                           details={"method": "oidc"}, require_persistence=True, commit=False)


class OidcMfaRequest(BaseModel):
    challenge: SecretStr
    totp_code: SecretStr


@router.post("/oidc/mfa", response_model=TokenResponse)
async def oidc_mfa(body: OidcMfaRequest, request: Request, response: Response,
                   db: AsyncSession = Depends(get_db)) -> TokenResponse:
    from app.services.oidc_service import consume_oidc_challenge, oidc_context

    ip = extract_ip(request)
    verdict = await RequestRateLimiter.check(f"public-oidc-cb:{ip}", limit_per_minute=30)
    if not verdict.allowed:
        raise HTTPException(429, _LOCKOUT_DETAIL, headers={"Retry-After": str(verdict.retry_after or 60)})
    saved = await consume_oidc_challenge(body.challenge.get_secret_value())
    if saved is None or saved.get("context") != oidc_context(_resolve_oidc_redirect_uri(request)):
        raise UnauthorizedException("OIDC sign-in challenge expired")
    await lock_active_admin_set(db)
    link = await db.get(IdentityLink, UUID(saved["link"]), populate_existing=True, with_for_update=True)
    if (link is None or link.state not in ("pending", "approved") or link.version != int(saved["version"])
            or link.provider_key != identity.configured_provider()
            or link.installation_id != UUID((await identity.installation(db)).deployment_id)):
        raise UnauthorizedException("OIDC sign-in challenge expired")
    user = await db.get(User, link.user_id, populate_existing=True, with_for_update=True) if link.user_id else None
    if (user is None or not user.is_active or user.totp_enabled_at is None
            or user.access_version != int(saved["user_version"])
            or settings.DEMO_MODE and user.access_mode == AccessMode.MANAGED.value):
        raise UnauthorizedException("OIDC sign-in challenge expired")
    proof = identity.VerifiedProof(link.issuer, link.subject, link.provider_key,
        datetime.fromisoformat(saved["iat"]), datetime.fromisoformat(saved["verified_at"]),
        datetime.fromisoformat(saved["valid_until"]), identity.group_claim(json.loads(saved["groups"])),
        datetime.fromisoformat(saved["challenge_at"]) if saved.get("challenge_at") else None)
    if proof.valid_until <= datetime.now(timezone.utc):
        raise UnauthorizedException("OIDC sign-in challenge expired")
    await _verify_factor(db, user, body.totp_code.get_secret_value(), ip)
    return await _finish_oidc(
        db, response, user, link, proof, UserRole(saved["role"]), ip,
        record_assurance=hasattr(request.app.state, "access_queue"), verified_local_factor=True,
    )


async def _finish_oidc(db: AsyncSession, response: Response, user: User, link: IdentityLink,
                       proof: identity.VerifiedProof, resolved_role: UserRole, ip: str, *,
                       record_assurance: bool = False, verified_local_factor: bool = False,
                       provider_evidence: Evidence | None = None,
                       assurance_profile: ProviderAssuranceProfile | None = None) -> TokenResponse:
    now = datetime.now(timezone.utc)
    if proof.valid_until <= now or link.provider_key != identity.configured_provider():
        raise UnauthorizedException("OIDC authentication expired")
    if (legacy_subject(user).mode is AccessMode.LEGACY and (settings.OIDC_GROUP_ROLE_MAP or "").strip()
            and user.role != resolved_role):
        from app.services.admin_invariants import LastActiveAdminError, ensure_active_admin_remains

        try:
            await ensure_active_admin_remains(db, user, final_role=role_name(resolved_role))
            user.role = resolved_role
        except LastActiveAdminError:
            pass
    if user.access_mode == AccessMode.MANAGED.value:
        if verified_local_factor and link.state == "pending":
            from app.services.scim.evidence import confirm_individual

            await confirm_individual(db, link, user, proof, now)
        await identity.sync_memberships(db, link, proof)
    user.last_login_at = now
    evidence = Evidence(Factor.LOCAL_TOTP, now) if verified_local_factor else provider_evidence
    session, refresh_fid = await _issue_session(
        response, user, db, now, method="oidc", record_assurance=record_assurance, evidence=evidence,
        assurance_profile=assurance_profile if not verified_local_factor else None,
    )
    await identity.attach_session(db, link, UUID(refresh_fid))
    await AuditLogger.emit(
        db,
        action="auth.oidc_login",
        ip_address=ip,
        user_id=user.id,
        details={
            "identity_link_id": str(link.id),
            "role": role_name(user.role),
            "provider": settings.OIDC_PROVIDER_NAME,
            "refresh_family_id": refresh_fid,
        },
        verified={"method": "oidc", "access_version": user.access_version,
                  "factor": "totp" if verified_local_factor else "verified_idp" if evidence else "primary",
                  "profile_version": assurance_profile.version if assurance_profile and not verified_local_factor else None},
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    return session
