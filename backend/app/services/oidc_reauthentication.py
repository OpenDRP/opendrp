"""Closed same-identity OIDC continuations.

A verified continuation strengthens only its initiating family or enrols a new
local factor. It never calls the identity membership synchronization path.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import secrets

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import recovery_codes, totp
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.crypto import decrypt_value, encrypt_value
from app.core.exceptions import ForbiddenException
from app.core.mfa_policy import mfa_required_by_policy
from app.core.session_policy import Factor, PRIVILEGED_OPERATIONS, SessionStatus, utc
from app.models.access import AccessPolicy
from app.models.identity import IdentityLink, IdentitySession
from app.models.session_policy import FamilyAssurance, SessionProofReceipt
from app.models.user import User
from app.services import identity, oidc_service
from app.services.access_sessions import SessionBinding
from app.services.admin_invariants import lock_active_admin_set
from app.services.family_assurance import decode_limits, runtime_decision
from app.services.refresh_sessions import revoke_refresh_families
from app.services.session_policies import current_provider_profile, verified_idp_evidence


def _deny() -> ForbiddenException:
    return ForbiddenException("reauthentication_required")


async def store_continuation(namespace: str, token: str, data: dict, ttl: int) -> None:
    """No process-local fallback for stronger proof or enrolment."""
    import redis.asyncio as redis_async

    client = redis_async.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        key = "opendrp:oidc:enterprise:" + namespace + ":" + sha256(token.encode()).hexdigest()
        if not await client.set(key, json.dumps(data), ex=ttl, nx=True):
            raise _deny()
    except Exception:
        raise _deny() from None
    finally:
        await client.aclose()


async def consume_continuation(namespace: str, token: str) -> dict:
    import redis.asyncio as redis_async

    if len(token) != 43 or not token.isascii():
        raise _deny()
    client = redis_async.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        key = "opendrp:oidc:enterprise:" + namespace + ":" + sha256(token.encode()).hexdigest()
        raw = await client.getdel(key)
        result = json.loads(raw) if raw else None
        if not isinstance(result, dict):
            raise _deny()
        return result
    except Exception:
        raise _deny() from None
    finally:
        await client.aclose()


async def _context(db: AsyncSession, binding: SessionBinding, purpose: str):
    await lock_active_admin_set(db)
    instant = datetime.now(timezone.utc)
    user = await db.get(User, binding.user_id, populate_existing=True, with_for_update=True)
    if (binding.method != "oidc" or user is None or not user.is_active
            or user.access_version != binding.version or user.must_change_password
            or binding.expires <= instant.timestamp() or settings.DEMO_MODE
            or not await identity.oidc_session_active(db, binding.user_id, binding.family_id, lock=True)):
        raise _deny()
    link = await db.scalar(select(IdentityLink).join(IdentitySession, IdentitySession.link_id == IdentityLink.id)
                           .where(IdentitySession.family_id == binding.family_id).with_for_update())
    if link is None or (purpose != "enroll" and link.state != "approved"):
        raise _deny()
    result = await runtime_decision(db, user, binding.family_id, binding.method, instant)
    assurance = await db.get(FamilyAssurance, binding.family_id, populate_existing=True, with_for_update=True)
    if (assurance is None or assurance.installation_id != link.installation_id or assurance.method != "oidc"
            or assurance.access_version != user.access_version):
        raise _deny()
    if result is not None and result[0].status not in (SessionStatus.ACTIVE, SessionStatus.FACTOR_REQUIRED):
        raise _deny()
    profile = await current_provider_profile(db)
    policy = await db.get(AccessPolicy, 1, populate_existing=True)
    if policy is None:
        raise _deny()
    if purpose == "enroll":
        if user.totp_enabled_at is not None:
            raise _deny()
        if assurance.floor and Factor.LOCAL_TOTP not in decode_limits(assurance.floor).factors:
            raise _deny()
    elif user.must_enrol_mfa or mfa_required_by_policy(user.role, user.totp_enabled_at):
        raise _deny()
    snapshot = {
        "user": str(user.id), "family": str(binding.family_id), "credential": user.access_version,
        "assurance": assurance.version, "installation": str(link.installation_id),
        "link": str(link.id), "link_version": link.version, "issuer": link.issuer, "subject": link.subject,
        "provider": link.provider_key, "profile_version": profile.version if profile else None,
        "revision": policy.revision,
    }
    deadline = datetime.fromtimestamp(binding.expires, timezone.utc)
    if assurance.floor:
        limits = decode_limits(assurance.floor)
        deadline = min(deadline, utc(assurance.last_activity) + timedelta(minutes=limits.idle_minutes),
                       utc(assurance.absolute_until) if assurance.absolute_until else
                       utc(assurance.authenticated_at) + timedelta(hours=limits.absolute_hours))
    if deadline <= instant:
        raise _deny()
    return user, link, assurance, profile, snapshot, deadline


async def start(
    db: AsyncSession, binding: SessionBinding, purpose: str, target_hash: str | None, redirect_uri: str,
) -> dict:
    if purpose == "enroll":
        if target_hash is not None:
            raise _deny()
    elif purpose not in PRIVILEGED_OPERATIONS or target_hash is None or len(target_hash) != 64:
        raise _deny()
    _, _, _, profile, snapshot, deadline = await _context(db, binding, purpose)
    acr_values = " ".join(sorted(profile.accepted_acr)) if profile else None
    await db.rollback()
    instant = datetime.now(timezone.utc)
    expiry = min(deadline, instant + timedelta(minutes=5))
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, challenge = oidc_service.generate_pkce_pair()
    try:
        metadata = await oidc_service.discover_oidc_metadata()
        url = await oidc_service.build_oidc_authorization_url(
            metadata, state=state, nonce=nonce, code_challenge=challenge,
            redirect_uri=redirect_uri, max_age=0, acr_values=acr_values,
        )
    except Exception:
        raise _deny() from None
    ttl = int((expiry - datetime.now(timezone.utc)).total_seconds())
    if ttl <= 0:
        raise _deny()
    await store_continuation("state", state, {
        "snapshot": snapshot, "purpose": purpose, "target": target_hash,
        "nonce": nonce, "verifier": verifier, "context": oidc_service.oidc_context(redirect_uri),
        "start": int(instant.timestamp()), "expiry": expiry.isoformat(),
    }, ttl)
    return {"authorization_url": url, "state": state}


def fresh_primary(claims: dict, state: dict, at: datetime) -> None:
    snapshot = state["snapshot"]
    proof = identity.verified_proof(claims, at)
    auth_time, issued, expires = claims.get("auth_time"), claims.get("iat"), claims.get("exp")
    if (proof.issuer != snapshot["issuer"] or proof.subject != snapshot["subject"]
            or proof.provider != snapshot["provider"]
            or type(auth_time) is not int or type(issued) is not int or type(expires) is not int
            or not state["start"] <= auth_time <= issued <= at.timestamp() < expires
            or at >= datetime.fromisoformat(state["expiry"])):
        raise _deny()


async def complete(
    db: AsyncSession, binding: SessionBinding, state_token: str, code: str,
    local_code: str | None, redirect_uri: str,
) -> dict:
    from app.api.v1.routers.auth_oidc import _verify_factor

    saved = await consume_continuation("state", state_token)
    if (saved["snapshot"]["family"] != str(binding.family_id)
            or saved["snapshot"]["user"] != str(binding.user_id)
            or saved["context"] != oidc_service.oidc_context(redirect_uri)):
        raise _deny()
    await db.rollback()
    try:
        claims = await oidc_service.exchange_code_and_verify_id_token(
            code=code, code_verifier=saved["verifier"], expected_nonce=saved["nonce"],
            redirect_uri=redirect_uri,
        )
    except Exception:
        raise _deny() from None
    purpose = saved["purpose"]
    user, link, row, profile, snapshot, deadline = await _context(db, binding, purpose)
    now = datetime.now(timezone.utc)
    fresh_primary(claims, saved, now)
    if snapshot != saved["snapshot"]:
        raise _deny()
    expiry = min(deadline, datetime.fromisoformat(saved["expiry"]), now + timedelta(minutes=5))
    if purpose == "enroll":
        secret = totp.generate_secret()
        token = secrets.token_urlsafe(32)
        await AuditLogger.emit(db, action="auth.mfa.setup_started", user_id=user.id, ip_address=None,
                               details={"method": "oidc", "family_id": str(binding.family_id)},
                               require_persistence=True, commit=False)
        await db.commit()
        ttl = int((expiry - datetime.now(timezone.utc)).total_seconds())
        if ttl <= 0:
            raise _deny()
        await store_continuation("enroll", token, {"snapshot": snapshot, "secret": encrypt_value(secret),
                                                   "expiry": expiry.isoformat()}, ttl)
        return {"enrollment": token, "secret": secret,
                "otpauth_uri": totp.provisioning_uri(secret, account=user.email, issuer=settings.MFA_ISSUER),
                "expires_at": expiry}
    if user.totp_enabled_at is not None:
        if not local_code:
            raise _deny()
        await _verify_factor(db, user, local_code, "internal")
        factor, verified, valid_until = Factor.LOCAL_TOTP, now, None
        provider, provider_version = None, None
    else:
        if profile is None:
            raise _deny()
        evidence = verified_idp_evidence(claims, profile=profile, installation_id=link.installation_id,
                                         expected_issuer=link.issuer, expected_subject=link.subject, at=now)
        if evidence is None:
            raise _deny()
        factor, verified, valid_until = evidence.factor, evidence.verified_at, evidence.valid_until
        provider, provider_version = profile.provider_key, profile.version
    if row.floor:
        limits = decode_limits(row.floor)
        if factor not in limits.factors:
            raise _deny()
        expiry = min(expiry, utc(verified) + timedelta(minutes=limits.proof_minutes))
    if valid_until is not None:
        expiry = min(expiry, utc(valid_until))
    if expiry <= now:
        raise _deny()
    row.factor, row.verified_at, row.valid_until = factor.value, verified, valid_until
    row.provider_key, row.provider_version = provider, provider_version
    row.version += 1
    token = secrets.token_urlsafe(32)
    db.add(SessionProofReceipt(receipt_hash=sha256(token.encode("ascii")).hexdigest(), family_id=row.family_id,
                               installation_id=row.installation_id, user_id=user.id, purpose=purpose,
                               request_hash=saved["target"], policy_revision=snapshot["revision"],
                               access_version=user.access_version, assurance_version=row.version,
                               created_at=now, expires_at=expiry))
    await AuditLogger.emit(db, action="auth.reauthentication.success", user_id=user.id, ip_address=None,
                           details={"method": "oidc", "purpose": purpose, "family_id": str(row.family_id),
                                    "revision": snapshot["revision"]}, require_persistence=True, commit=False)
    await db.commit()
    return {"receipt": token, "expires_at": expiry}


async def finish_enrollment(db: AsyncSession, binding: SessionBinding, ticket: str, code: str) -> dict:
    from app.api.v1.routers.auth_common import _mfa_is_locked, _record_mfa_failure, _clear_mfa_failures

    saved = await consume_continuation("enroll", ticket)
    user, _, _, _, snapshot, _ = await _context(db, binding, "enroll")
    at = datetime.now(timezone.utc)
    if saved["snapshot"] != snapshot or at >= datetime.fromisoformat(saved["expiry"]) or _mfa_is_locked(user, at):
        raise _deny()
    secret = decrypt_value(saved["secret"])
    step = totp.verify(secret, code) if secret else None
    if step is None:
        await _record_mfa_failure(user, db)
        await AuditLogger.emit(db, action="auth.mfa.setup_failed", user_id=user.id, ip_address=None,
                               details={"method": "oidc", "reason": "invalid_code"})
        raise _deny()
    assert secret is not None
    user.totp_secret = encrypt_value(secret)
    user.totp_enabled_at = at
    user.totp_last_used_step = step
    user.must_enrol_mfa = False
    user.access_version += 1
    await _clear_mfa_failures(user, db)
    codes, hashed = recovery_codes.generate()
    user.mfa_recovery_codes = hashed
    revoked = await revoke_refresh_families(db, user.id, reason="oidc_mfa_enrolled")
    await AuditLogger.emit(db, action="auth.mfa.enrolled", user_id=user.id, ip_address=None,
                           details={"method": "oidc", "refresh_families_revoked": revoked},
                           require_persistence=True, commit=False)
    await db.commit()
    return {"recovery_codes": codes, "sign_in_required": True}
