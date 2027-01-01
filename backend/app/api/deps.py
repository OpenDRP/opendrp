import ipaddress
import uuid
from typing import AsyncGenerator, NoReturn

import structlog
from fastapi import Depends, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.authorization_audit import audit_denied_authorization
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.exceptions import ForbiddenException, RateLimitException, UnauthorizedException
from app.core.mfa_policy import mfa_required_by_policy
from app.services.access_sessions import binding_from_verified, live_session
from app.core.access import AccessMode, SubjectKind, Reason, decide_legacy, legacy_subject
from app.core.permissions import Capability, capability_error
from app.core.request_rate_limit import RequestRateLimiter
from app.core.security import decode_token
from app.models.user import User, role_name

log = structlog.get_logger()

reusable_oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

# The endpoints that put a credential in order, and the only ones reachable while
# one is out of order — whichever reason put the account there. `/auth/me` is how a
# client learns which step is pending, `/auth/password` performs the password step,
# and `GET /auth/mfa` reports whether a factor already exists. Sign-in, refresh and
# sign-out do not appear here: they never resolve this dependency in the first
# place, and a session that cannot be refreshed or ended would be a worse trap than
# the one this gate exists to close.
_ONBOARDING_ALWAYS_ALLOWED = frozenset(
    {
        "/api/v1/auth/me",
        "/api/v1/auth/password",
        "/api/v1/auth/mfa",
    }
)

# The second-factor step, reachable only once the password step is done. The
# ordering is enforced here rather than in the client because both enrolment calls
# re-check the password: if a temporary password were still in force, the new
# factor would be bound to the credential its owner is about to replace — and the
# administrator who chose that password would have been present at the enrolment.
#
# The QR belongs to the same step and not to a later one: it renders the pending
# secret `setup` has just written, which is the artefact the enrolment page shows
# beside the manual one. Leaving it out refused the image that the page requests
# immediately after `setup` answered 200 — an administrator forced into enrolment
# by the deployment policy could only ever type the secret by hand, and the
# refusal arrived as a 403 from the gate rather than from the endpoint.
_ONBOARDING_MFA_ALLOWED = frozenset(
    {
        "/api/v1/auth/mfa/setup",
        "/api/v1/auth/mfa/qr",
        "/api/v1/auth/mfa/enable",
        "/api/v1/access/reauth/oidc/start",
        "/api/v1/access/reauth/oidc/complete",
        "/api/v1/access/reauth/oidc/enroll",
    }
)


def pending_credential_steps(user: User) -> list[str]:
    """The credential steps this account owes on its own account, in order.

    Only the per-account facts: a password assigned *for* the holder, and a second
    factor removed *for* them. The deployment-wide policy
    (``REQUIRE_MFA_ROLES`` / ``REQUIRE_MFA_FOR_ADMINS``) produces a similar-looking
    step but is not one of
    these, and the difference is not cosmetic: this list is what gets *written* into
    audit details when an administrator creates the situation (``onboarding_required``
    on ``user.password_reset`` / ``user.mfa.reset``), and the policy writes nothing
    to the account at all. ``_enforce_credential_onboarding`` checks the policy
    separately, which is what lets the two keep different markers and different
    audit rows while sharing one gate.
    """
    steps: list[str] = []
    if getattr(user, "must_change_password", False):
        steps.append("password")
    if getattr(user, "must_enrol_mfa", False):
        steps.append("mfa")
    return steps


def _onboarding_detail(steps: list[str]) -> str:
    pending = " and ".join(
        "set a password of your own" if step == "password" else "enrol a second factor"
        for step in steps
    )
    return (
        f"Credential onboarding required (onboarding_required): this account must "
        f"{pending} before the rest of the platform is available. "
        f"Open the account onboarding page to continue."
    )


# The single answer for the deployment policy, shared by both places that refuse
# it (see `_audit_missing_policy_factor`). The marker stays: the client routes on
# the token rather than on the prose.
_MFA_POLICY_DETAIL = (
    "Second factor required (mfa_required): this deployment requires administrators "
    "to enable MFA. Enrol an authenticator app on the account onboarding page to "
    "continue."
)


async def _audit_missing_policy_factor(
    request: Request, user: User, db: AsyncSession
) -> None:
    """Record that an administrator account acted without its second factor.

    This is the security signal the deployment-wide policy exists to produce: an
    account that can create users, read the audit trail and change settings, in use
    without a second factor. It is written per refused request — unlike the
    credential-onboarding refusal, which is a state an administrator deliberately
    created and already audited when they created it — because the account cannot
    reach anything but the enrolment page, so anything that lands here is either a
    stale client or something that is not the application.

    Best-effort by design: a refusal must not turn into a 500 because the audit
    write failed.
    """
    try:
        await AuditLogger.emit(
            db,
            action="auth.mfa.required",
            ip_address=extract_ip(request),
            user_id=user.id,
            details={
                "path": str(request.url.path),
                "role": role_name(user.role),
                "reason": "require_mfa",
            },
        )
    except Exception:
        pass


async def _enforce_credential_onboarding(
    request: Request, user: User, db: AsyncSession
) -> None:
    """Refuse everything but the endpoints that put a credential in order.

    Placed next to the rate limiter inside ``get_current_user`` for the same
    reason it is there: this is the one dependency every authenticated route
    resolves, so an endpoint written later inherits the refusal instead of having
    to remember it. A credential that somebody else chose is a shared secret, and
    "shared" is not a property of one router.

    Three situations arrive here, and they share one gate because they share one
    answer — the account owes something before the rest of the platform opens:

    * a password assigned *for* the account (``must_change_password``);
    * a second factor cleared *for* it (``must_enrol_mfa``);
    * a second factor the *installation* requires and this account does not have
      (``REQUIRE_MFA_ROLES``, plus ``admin`` when ``REQUIRE_MFA_FOR_ADMINS`` is
      set — whichever way the deployment stated the policy).

    The third is why this gate is no longer only about flags. It used to be refused
    on admin routes by ``require_admin``, which left every other page open — so an
    administrator who turned the policy on was asked for a factor only when they
    happened to open an admin screen. It is the same obligation, so it is the same
    gate and the same page, and the answer arrives at sign-in rather than as a
    refusal on the way into a page.

    The two reasons keep different markers and different audit: the first two are
    already in the trail (``user.password_reset`` / ``user.mfa.reset`` carry
    ``onboarding_required`` in their details), so a row per refused request would
    only add noise from a client that is following instructions — they are a
    structured log line instead. The policy refusal is audited, because an
    administrator acting without a second factor is the fact that setting exists to
    make visible.
    """
    steps = pending_credential_steps(user)
    policy_factor = not steps and mfa_required_by_policy(user.role, user.totp_enabled_at)
    if not steps and not policy_factor:
        return

    path = str(request.url.path)
    allowed = _ONBOARDING_ALWAYS_ALLOWED
    if not steps or steps == ["mfa"]:
        # The password step is already done (or was never owed), so the enrolment
        # endpoints are the way out rather than a detour around the gate. With no
        # credential step pending, the password endpoint stays on the allowlist as
        # well: changing a password voluntarily is never what the gate is about.
        allowed = allowed | _ONBOARDING_MFA_ALLOWED
    if path in allowed:
        return

    if policy_factor:
        await _audit_missing_policy_factor(request, user, db)
        raise ForbiddenException(_MFA_POLICY_DETAIL)

    log.info(
        "credential_onboarding_required",
        user_id=str(user.id),
        ip_address=extract_ip(request),
        details={
            "path": path,
            "method": request.method,
            "steps": steps,
            "role": role_name(user.role),
        },
    )
    raise ForbiddenException(_onboarding_detail(steps))


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


async def get_current_user(
    request: Request,
    token: str | None = Depends(reusable_oauth2),
    db: AsyncSession = Depends(get_db),
) -> User:
    api_key_header = (request.headers.get("X-API-Key") or "").strip()
    raw_token = (token or "").strip() or api_key_header
    if not raw_token:
        raise UnauthorizedException("Not authenticated")

    from app.services.service_token_service import (
        SERVICE_TOKEN_PREFIX,
        authenticate_service_token,
    )

    if raw_token.startswith(SERVICE_TOKEN_PREFIX):
        ip_address = extract_ip(request)
        ip_verdict = await RequestRateLimiter.check(
            f"service-token-ip:{ip_address}",
            limit_per_minute=settings.AUTHENTICATED_RATE_LIMIT_PER_MINUTE,
        )
        if not ip_verdict.allowed:
            raise RateLimitException(
                detail=(
                    f"Too many API token requests from this address: the limit is "
                    f"{settings.AUTHENTICATED_RATE_LIMIT_PER_MINUTE} per minute. "
                    f"Retry in about {ip_verdict.retry_after} second(s)."
                ),
                retry_after=ip_verdict.retry_after,
            )
        auth_pair = await authenticate_service_token(db, raw_token)
        if auth_pair is None:
            raise UnauthorizedException("Invalid, expired, or revoked API token")
        _token_row, principal = auth_pair
        from app.core.audit_semantics import service_actor
        service_actor.set(principal.id)
        await _enforce_request_rate_limit(request, principal, db)
        return principal

    payload = decode_token(raw_token)
    if not payload:
        raise UnauthorizedException("Could not validate credentials")
    token_type = payload.get("type")
    if token_type != "access":
        raise UnauthorizedException("Invalid token type")
    user_id_str = payload.get("sub")
    if not user_id_str:
        raise UnauthorizedException("Invalid token payload")
    try:
        user_id = uuid.UUID(user_id_str)
    except (ValueError, TypeError):
        raise UnauthorizedException("Invalid token payload")
    if not user_id:
        raise UnauthorizedException("Invalid token payload")
    result = await db.execute(select(User).where(User.id == user_id).execution_options(populate_existing=True))
    user = result.scalar_one_or_none()
    if not user:
        raise UnauthorizedException("User not found")
    if not user.is_active:
        raise UnauthorizedException("User is inactive")
    method = payload.get("method")
    if isinstance(db, AsyncSession):
        db.info["sign_in"] = (user.id, method if method in ("password", "oidc") else "session")
    if method == "oidc" and getattr(user, "access_mode", None) != AccessMode.MANAGED.value:
        from app.services.identity import oidc_session_active

        try:
            oidc_family = uuid.UUID(str(payload.get("family_id")))
        except (ValueError, TypeError):
            raise UnauthorizedException("OIDC session requires sign-in") from None
        if not await oidc_session_active(db, user.id, oidc_family):
            raise UnauthorizedException("OIDC session requires sign-in")
    if getattr(user, "access_mode", None) == AccessMode.MANAGED.value:
        binding = binding_from_verified(user, payload)
        if not await live_session(db, user, binding):
            await _refuse_role(request, db, user, required="active_session", detail="access_session_inactive")
        request.state.access_session = binding
    elif getattr(user, "access_mode", None) == AccessMode.LEGACY.value:
        # Old JWTs have no version. This binding is only valid for a current
        # global session and cannot authorize a later conversion to managed.
        request.state.access_session = binding_from_verified(user, {**payload, "access_version": user.access_version})
    if hasattr(request.app.state, "access_queue"):
        from datetime import datetime, timezone
        from app.core.session_policy import SessionStatus
        from app.services.family_assurance import lock_policy_read, runtime_decision

        await lock_policy_read(db)
        # Reload both rows under the same policy fence before deciding.
        if (
            user.cx_only
            and method == "password"
            and hasattr(request.app.state, "mssp")
            and getattr(request.state, "access_session", None) is not None
        ):
            from app.models.token import RefreshTokenFamily

            family_id = request.state.access_session.family_id
            pair = (
                await db.execute(
                    select(User, RefreshTokenFamily)
                    .join(RefreshTokenFamily, RefreshTokenFamily.user_id == User.id)
                    .where(
                        User.id == user_id, RefreshTokenFamily.family_id == family_id
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).one_or_none()
            if not pair or not pair[0].is_active or pair[1].revoked:
                raise UnauthorizedException("Sign-in required")
            user, current_family = pair
        else:
            await db.refresh(user, with_for_update={"read": True})
            if not user.is_active:
                raise UnauthorizedException("User is inactive")
            try:
                family_id = uuid.UUID(str(payload.get("family_id")))
            except (ValueError, TypeError):
                family_id = None
            current_family = None
            if hasattr(request.app.state, "mssp"):
                # A local recovery admin may have no policy floor. After
                # quarantine the JWT alone must not reopen an old human family.
                from app.models.token import RefreshTokenFamily

                if family_id is None:
                    raise UnauthorizedException("Sign-in required")
                current_family = await db.scalar(
                    select(RefreshTokenFamily)
                    .where(
                        RefreshTokenFamily.user_id == user.id,
                        RefreshTokenFamily.family_id == family_id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if current_family is None or current_family.revoked:
                    raise UnauthorizedException("Sign-in required")
        assurance_result = await runtime_decision(
            db, user, family_id, method, datetime.now(timezone.utc), record_terminal=True,
            locked_family=current_family,
        )
        # Persist the floor/terminal state before the handler acquires policy
        # write locks. Nothing from the handler has been staged yet.
        await db.commit()
        if assurance_result is not None:
            decision, assurance = assurance_result
            # Only the existing, individually protected personal credential
            # entry points remain reachable during factor recovery.
            recovery = (request.method, request.url.path) in {
                ("GET", "/api/v1/auth/me"), ("GET", "/api/v1/auth/mfa"),
                ("POST", "/api/v1/auth/mfa/setup"), ("GET", "/api/v1/auth/mfa/qr"),
                ("POST", "/api/v1/auth/mfa/enable"), ("POST", "/api/v1/auth/password"),
                ("GET", "/api/v1/auth/sessions"), ("POST", "/api/v1/auth/sessions/revoke-others"),
                ("GET", "/api/v1/auth/security-activity"),
                ("POST", "/api/v1/access/reauth/oidc/start"),
                ("POST", "/api/v1/access/reauth/oidc/complete"),
                ("POST", "/api/v1/access/reauth/oidc/enroll"),
            } or (
                request.method == "DELETE" and "family_id" in request.path_params
                and request.url.path == f"/api/v1/auth/sessions/{request.path_params['family_id']}"
            )
            if not decision.allowed and not (
                assurance is not None and decision.status is SessionStatus.FACTOR_REQUIRED and recovery
            ):
                if decision.status in (SessionStatus.IDLE_EXPIRED, SessionStatus.ABSOLUTE_EXPIRED,
                                       SessionStatus.REVOKED):
                    raise UnauthorizedException(decision.status.value)
                raise ForbiddenException(decision.status.value)
            from app.services.session_policy_routes import classified, require_classified

            from app.services.legacy_effects import operation_key

            template = getattr(request.scope.get("route"), "path", "")
            route = template if classified(request.method, template) else operation_key(request)[1]
            if not classified(request.method, route):
                parts = request.url.path.split("/")
                for name, value in request.path_params.items():
                    if str(value) in parts:
                        parts[parts.index(str(value))] = "{" + name + "}"
                route = "/".join(parts)
            require_classified(assurance, request.method, route)
            if assurance is not None and assurance.floor and request.state.access_session is None:
                raise ForbiddenException("access_session_inactive")
    if user.mf_only or user.cx_only:
        endpoint = request.scope.get("endpoint")
        personal = (request.method, request.url.path) in {
            ("GET", "/api/v1/auth/me"), ("GET", "/api/v1/auth/mfa"),
            ("POST", "/api/v1/auth/mfa/setup"), ("GET", "/api/v1/auth/mfa/qr"),
            ("POST", "/api/v1/auth/mfa/enable"), ("POST", "/api/v1/auth/password"),
            ("POST", "/api/v1/auth/logout"), ("POST", "/api/v1/auth/sessions/revoke-others"),
            ("GET", "/api/v1/auth/sessions"), ("GET", "/api/v1/auth/security-activity"),
            ("POST", "/api/v1/access/reauth/oidc/start"), ("POST", "/api/v1/access/reauth/oidc/complete"),
            ("POST", "/api/v1/access/reauth/oidc/enroll"),
        }
        if (request.method, request.url.path) == ("GET", "/api/v1/access/me"):
            personal = not user.cx_only and hasattr(request.app.state, "mssp")
        allowed = getattr(request.app.state, "customer_endpoints" if user.cx_only else "mssp_endpoints", ())
        if not personal and endpoint not in allowed:
            await _refuse_role(request, db, user, required="restricted", detail="restricted_identity")
    await _enforce_request_rate_limit(request, user, db)
    await _enforce_credential_onboarding(request, user, db)
    return user


#: Requests per minute one source address may send to the connector protocol.
#: Sized against normal polling, not against a human: twelve connectors polling
#: every five seconds is 144 requests a minute, so 600 leaves more than four
#: times the headroom while still bounding a leaked or invented token, whose
#: every attempt costs a credential lookup and, for work, an index scan.
CONNECTOR_PROTOCOL_RATE_LIMIT_PER_MINUTE = 600


async def enforce_connector_protocol_rate_limit(request: Request) -> None:
    """Bound one address's request rate on the connector protocol.

    Keyed by the resolved client address, not by the connector: the check runs
    before the token is resolved, so a flood of made-up tokens is refused without
    a database lookup per request. The counter is the same fixed-window one
    authenticated traffic uses (``RequestRateLimiter``), so the state stays in
    Redis and the API stays stateless.

    A block is logged but not audited as a row: this is the one path a bad token
    reaches without an identity, and writing a database row per rejection would
    reproduce the amplification the bound exists to prevent. Every accepted call
    still carries its own audit row where it matters (registration, completion).
    """
    ip_address = extract_ip(request)
    verdict = await RequestRateLimiter.check(
        f"connector-ip:{ip_address}",
        limit_per_minute=CONNECTOR_PROTOCOL_RATE_LIMIT_PER_MINUTE,
    )
    if verdict.allowed:
        return
    log.warning(
        "connector_protocol_rate_limited",
        ip_address=ip_address,
        path=str(request.url.path),
        limit_per_minute=CONNECTOR_PROTOCOL_RATE_LIMIT_PER_MINUTE,
        retry_after_seconds=verdict.retry_after,
    )
    raise RateLimitException(
        detail=(
            "Too many connector protocol requests from this address: the limit "
            f"is {CONNECTOR_PROTOCOL_RATE_LIMIT_PER_MINUTE} per minute. "
            f"Retry in about {verdict.retry_after} second(s)."
        ),
        retry_after=verdict.retry_after,
    )


async def _enforce_request_rate_limit(request: Request, user: User, db: AsyncSession) -> None:
    """Bound one account's request rate, auditing the first block of a window.

    Applied here — the single dependency every authenticated route resolves —
    rather than per router, so a new endpoint cannot forget it. Unauthenticated
    traffic is unaffected: an invalid token is rejected above, before any Redis
    work, and login/refresh/connector routes never reach this function.
    """
    verdict = await RequestRateLimiter.check(
        user.id,
        limit_per_minute=settings.AUTHENTICATED_RATE_LIMIT_PER_MINUTE,
    )
    if verdict.allowed:
        return

    details = {
        "path": str(request.url.path),
        "method": request.method,
        "limit_per_minute": settings.AUTHENTICATED_RATE_LIMIT_PER_MINUTE,
        "retry_after_seconds": verdict.retry_after,
    }
    log.warning(
        "request_rate_limited",
        user_id=str(user.id),
        action="rate_limit.request_blocked",
        ip_address=extract_ip(request),
        details=details,
    )
    if verdict.first_block_in_window:
        # Once per window: auditing every rejected request would amplify the
        # very load this check exists to bound.
        await AuditLogger.emit(
            db,
            action="rate_limit.request_blocked",
            ip_address=extract_ip(request),
            user_id=user.id,
            details=details,
        )
    raise RateLimitException(
        detail=(
            f"Too many requests: this account is limited to "
            f"{settings.AUTHENTICATED_RATE_LIMIT_PER_MINUTE} requests per minute. "
            f"Retry in about {verdict.retry_after} second(s)."
        ),
        retry_after=verdict.retry_after,
    )


def _normalize_ip(value: str | None) -> str | None:
    """Parse a single forwarded-header entry into a bare IP address.

    Returns ``None`` for anything that is not an address, so a malformed hop is
    skipped instead of being recorded in the audit trail.
    """
    candidate = (value or "").strip().strip('"')
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        pass
    # Proxies sometimes append a source port: "198.51.100.7:41234", or wrap
    # IPv6 in brackets: "[2001:db8::1]:41234".
    if candidate.startswith("["):
        host, _sep, _port = candidate[1:].partition("]")
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return None
    host, sep, port = candidate.rpartition(":")
    if sep and port.isdigit():
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return None
    return None


def _forwarded_candidates(request: Request) -> list[str]:
    """Flatten ``X-Forwarded-For`` (left to right) plus ``X-Real-IP``."""
    candidates: list[str] = []
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        candidates.extend(forwarded.split(","))
    real = request.headers.get("x-real-ip")
    if real:
        candidates.append(real)
    return candidates


def extract_ip(request: Request | None) -> str:
    if request is None:
        return "unknown"
    try:
        client_host = request.client.host if request.client else None
    except Exception:
        client_host = None
    trusted: list[ipaddress.IPv4Network | ipaddress.IPv6Network | ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        from app.core.config import settings

        for item in settings.TRUSTED_PROXY_IPS.split(","):
            value = item.strip()
            if not value:
                continue
            try:
                trusted.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                try:
                    trusted.append(ipaddress.ip_address(value))
                except ValueError:
                    continue
    except Exception:
        trusted = []

    def _is_trusted_proxy(host: str | None) -> bool:
        if not host:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(
            (address in item if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else address == item)
            for item in trusted
        )

    if _is_trusted_proxy(client_host):
        # Walk the chain from the hop nearest to us. Every entry to the left of a
        # trusted proxy is client-supplied — nginx appends the peer address via
        # ``$proxy_add_x_forwarded_for``, so the *leftmost* value is attacker
        # controlled and can be forged to attribute an action to any address.
        # The first untrusted hop we reach is the closest one we can believe.
        for raw in reversed(_forwarded_candidates(request)):
            candidate = _normalize_ip(raw)
            if candidate is None or _is_trusted_proxy(candidate):
                continue
            return candidate
    try:
        client = request.client
        if client and client.host:
            return str(client.host)
    except Exception:
        pass
    return "unknown"


#: Path parameters that name the object a refused request was aimed at. Kept to
#: a fixed list rather than "whatever the route has": an audit detail is read by a
#: human and matched by a SIEM rule, and forwarding an arbitrary parameter would
#: let a future route put something that is not an identifier there.
_DENIED_TARGET_PARAMS = (
    "user_id",
    "asset_id",
    "threat_id",
    "breach_id",
    "report_id",
    "job_id",
    "family_id",
)


def _denied_target(request: Request) -> str | None:
    for name in _DENIED_TARGET_PARAMS:
        value = request.path_params.get(name)
        if value:
            return str(value)
    return None


async def _refuse_role(
    request: Request,
    db: AsyncSession,
    user: User,
    *,
    required: str,
    detail: str,
) -> NoReturn:
    """Record the refusal, then refuse.

    The row is written here rather than in the ``ForbiddenException`` handler
    because only the predicate knows *what* was required and who was refused; the
    handler sees an exception with no user on it. ``authz.denied`` is deduplicated
    per account, method and route inside a window by
    :mod:`app.core.authorization_audit`, so a client ignoring the 403 does not
    turn the trail into its own load.
    """
    await audit_denied_authorization(
        db,
        user=user,
        required=required,
        path=(getattr(request.scope.get("route"), "path", "unclassified")
              if getattr(user, "access_mode", None) == AccessMode.MANAGED.value else str(request.url.path)),
        method=request.method,
        ip_address=extract_ip(request),
        target_id=_denied_target(request),
    )
    raise ForbiddenException(detail)


async def _legacy_effect(
    request: Request, current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db),
) -> AsyncGenerator[None, None]:
    if not hasattr(request.app.state, "access_queue"):
        yield
        return
    from app.services.legacy_effects import authorize_legacy, operation_key
    from app.services.session_policy_routes import GLOBAL_OPERATIONS

    key = operation_key(request)
    rule = GLOBAL_OPERATIONS.get(key)
    binding = getattr(request.state, "access_session", None)
    # Unavailable capabilities are refused by the original audited dependency.
    if rule is None or binding is None or not decide_legacy(legacy_subject(current_user), rule.capability).allowed:
        yield
        return
    async with authorize_legacy(request, db, binding, key):
        yield


def require_capability(capability: Capability):
    """Build the dependency that enforces one capability.

    Returned as a factory rather than as three hand-written predicates, because
    the predicates were where the roles got listed twice: the guard reads the
    table in :mod:`app.core.permissions`, and the gate in
    ``tests/test_route_access_gate.py`` reads the marker this sets to prove a
    route declares *something*.
    """

    async def _guard(
        request: Request,
        current_user: User = Depends(get_current_user),
        db: AsyncSession = Depends(get_db),
        _effect: None = Depends(_legacy_effect, scope="function"),
    ) -> User:
        subject = legacy_subject(current_user)
        if (
            capability is Capability.SELF_SERVICE and subject.kind is SubjectKind.HUMAN
            and subject.mode is AccessMode.MANAGED and getattr(request.state, "access_session", None)
        ):
            return current_user
        decision = decide_legacy(subject, capability)
        if not decision.allowed:
            await _refuse_role(
                request,
                db,
                current_user,
                required=capability.value,
                detail=(
                    "Service API tokens cannot access account self-service endpoints"
                    if decision.reason is Reason.HUMAN_REQUIRED
                    else capability_error(capability)
                ),
            )
        return current_user

    _guard.__name__ = f"require_{capability.value}"
    _guard.__capability__ = capability  # type: ignore[attr-defined]
    _guard.__access_policy__ = "legacy"  # type: ignore[attr-defined]
    return _guard


#: Managing your own account (password, second factor, sessions). Every human
#: role holds it; service API tokens cannot access self-service routes.
require_self_service = require_capability(Capability.SELF_SERVICE)
#: Reading the platform: every active account, which is what the old
#: ``require_viewer_plus`` really meant (its name read like a boundary while it
#: accepted all three roles). The name now says so, and the roles come from the
#: table rather than from a literal beside the check.
require_active_account = require_capability(Capability.VIEW_PLATFORM)
#: Acting on findings (scans, triage, promotion, deletion).
require_analyse = require_capability(Capability.ANALYSE)


async def require_admin(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    _effect: None = Depends(_legacy_effect, scope="function"),
) -> User:
    """Admin-only gate (``Capability.ADMINISTER``), with the second factor on top.

    The second factor is optional by design — an installation must not be able to
    lock its own administrator out because a phone was lost — so a deployment that
    wants it enforced names the roles in ``REQUIRE_MFA_ROLES`` (or sets
    ``REQUIRE_MFA_FOR_ADMINS=true`` for administrators). Whichever an account's
    role falls under, an account that has not enrolled is refused.

    That refusal now normally happens one layer earlier: the credential gate in
    ``get_current_user`` refuses the account on *every* route but the enrolment
    page, so the policy is a step at sign-in rather than a surprise on the first
    admin screen, and the sign-in response says so (`mfa_required_by_policy` on the
    user payload). The check is kept here as the second line of defence, with the
    same audit and the same marker: a route that reaches this function has already
    been through the gate, and if that ever stops being true — a dependency wired
    differently, a policy that comes to depend on something the gate cannot see —
    the refusal and its trail must not be the thing that quietly went missing.
    """
    if not decide_legacy(legacy_subject(current_user), Capability.ADMINISTER).allowed:
        await _refuse_role(
            request,
            db,
            current_user,
            required=Capability.ADMINISTER.value,
            detail=capability_error(Capability.ADMINISTER),
        )

    if mfa_required_by_policy(current_user.role, current_user.totp_enabled_at):
        await _audit_missing_policy_factor(request, current_user, db)
        raise ForbiddenException(_MFA_POLICY_DETAIL)
    return current_user


#: The route gate reads this marker to map a route to the capability it declares.
require_admin.__capability__ = Capability.ADMINISTER  # type: ignore[attr-defined]
require_admin.__access_policy__ = "legacy"  # type: ignore[attr-defined]
