"""Read-only policy selection and verified evidence normalization.

This internal service has no router and cannot activate a policy. The closed
composition must establish an authenticated family and a trusted provider
assertion before using these helpers.
"""
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import and_, func, or_, select, update
from app.core.exceptions import ForbiddenException
from app.licensing.policy import SESSION_POLICY_FEATURE, allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessMode
from app.core.config import settings
from app.core.session_policy import Evidence, Factor, Limits, PRIVILEGED_OPERATIONS, effective_limits, utc
from app.models.access import AccessAssignment, AccessUserGroup, AccessUserGroupMember
from app.models.identity import IdentityMapping
from app.models.installation_license import InstallationLicense
from app.models.session_policy import ProviderAssuranceProfile, SessionPolicy
from app.models.user import User, role_name
from app.services.identity import configured_provider


def limits_from_policy(policy: SessionPolicy) -> Limits:
    operations = frozenset(policy.operations)
    if not operations <= PRIVILEGED_OPERATIONS:
        raise ValueError("unknown_session_policy_operation")
    return Limits(
        policy.idle_minutes, policy.absolute_hours, policy.proof_minutes,
        frozenset(Factor(value) for value in policy.factors), operations,
    )


def matching_selectors(user: User):
    """Selectors depend only on current local account and manual membership."""
    membership = (
        select(AccessUserGroupMember.group_id)
        .join(AccessUserGroup, AccessUserGroup.id == AccessUserGroupMember.group_id)
        .where(
            AccessUserGroupMember.user_id == user.id,
            AccessUserGroup.is_active.is_(True),
        )
    )
    selectors = [
        SessionPolicy.selector == "installation",
        and_(SessionPolicy.selector == "user", SessionPolicy.selector_id == user.id),
        and_(SessionPolicy.selector == "manual_group", SessionPolicy.selector_id.in_(membership)),
    ]
    if user.access_mode == AccessMode.MANAGED.value:
        selectors.append(SessionPolicy.selector == "managed")
    elif user.access_mode == AccessMode.LEGACY.value:
        selectors.append(and_(
            SessionPolicy.selector == "legacy_role", SessionPolicy.legacy_role == role_name(user.role),
        ))
    else:
        raise ValueError("unknown_access_mode")
    return or_(*selectors)


async def _latest_started_grant(
    db: AsyncSession, *, installation_id: UUID, user: User, at: datetime, earliest: datetime,
) -> datetime | None:
    """Find actual grants whose time boundary has passed inside a transition.

    A grant approved before a policy's effective date may become usable later
    without any writer or scheduler. Use the existing live source predicates,
    including complete delegated paths and independently valid IdP memberships.
    """
    from app.services import delegation_sources as sources
    from app.services.identity import active_memberships

    extra_groups = None
    if configured_provider() is not None:
        extra_groups = active_memberships(at, installation_id, user.id).with_only_columns(IdentityMapping.group_id)
    base = sources.base_rows(user.id, at, extra_groups=extra_groups)
    direct_start = await db.scalar(base.with_only_columns(func.max(AccessAssignment.starts_at)).where(
        AccessAssignment.starts_at >= earliest,
    ))
    starts = [utc(direct_start)] if direct_start is not None else []
    for issue, _, _, _ in await sources.resolved(db, installation_id, at, user.id):
        if utc(issue.starts_at) >= earliest:
            starts.append(utc(issue.starts_at))
    return max(starts, default=None)


async def applicable_limits(
    db: AsyncSession, *, installation_id: UUID, user: User, at: datetime,
    previous: Limits | None = None, family_started: datetime | None = None,
    license_service: LicenseService | None = None,
    locked_license: InstallationLicense | None = None,
) -> Limits | None:
    """Compute UTC boundaries without a scheduler or an authorization cache.

    An approved, due schedule is evaluated using the exact license version
    accepted at approval. Already enforced requirements are retained even
    after entitlement expiry, replacement or unavailability.
    """
    instant = utc(at)
    rows = (await db.scalars(select(SessionPolicy).where(
        SessionPolicy.installation_id == installation_id,
        SessionPolicy.phase.in_(("scheduled", "enforced")),
        SessionPolicy.effective_at <= instant, matching_selectors(user),
    ).execution_options(populate_existing=True))).all()
    # Only grandfathered managed families in a currently open transition need
    # this extra source lookup. Ordinary reads and already-enforced limits keep
    # their established query profile.
    transitions = [
        utc(row.effective_at) for row in rows
        if family_started is not None and utc(family_started) < utc(row.effective_at)
        and instant < utc(row.transition_end)
    ]
    grant_start = None
    if transitions and user.access_mode == AccessMode.MANAGED.value:
        grant_start = await _latest_started_grant(
            db, installation_id=installation_id, user=user, at=instant, earliest=min(transitions),
        )
    rules = []
    license_row = None
    claims = None
    for row in rows:
        effective = utc(row.effective_at)
        if family_started is None or utc(family_started) >= effective:
            boundary = effective
        elif grant_start is not None and effective <= grant_start < utc(row.transition_end):
            boundary = grant_start
        else:
            boundary = utc(row.transition_end)
        if instant < boundary:
            continue
        if row.phase == "scheduled":
            if license_row is None:
                service = license_service or LicenseService(db)
                try:
                    license_row = locked_license if locked_license is not None else await service.row()
                    claims = service.current(license_row)
                except LicenseError:
                    raise ForbiddenException("session_policy_reconciliation_required") from None
            if (row.approval_license_version != license_row.version or row.approval_grace_end is None
                    or utc(row.approval_grace_end) <= boundary or claims is None
                    or not allows_feature(claims, state_at(claims, boundary), SESSION_POLICY_FEATURE)):
                raise ForbiddenException("session_policy_reconciliation_required")
        rules.append(limits_from_policy(row))
    return effective_limits(rules, previous)


async def ensure_policy_recovery(
    db: AsyncSession, *, additional: SessionPolicy | None = None, excluded: frozenset[UUID] = frozenset(),
) -> None:
    """A prospective policy may never strand the last local recovery account."""
    from app.api.v1.routers.auth_common import _decrypted_totp_secret
    from app.core.mfa_policy import mfa_required_by_policy
    from app.services.admin_invariants import active_administrators
    from app.services.identity import installation

    installed = await installation(db)
    iid = UUID(installed.deployment_id)
    existing = (await db.scalars(select(SessionPolicy.id).where(
        SessionPolicy.installation_id == iid, SessionPolicy.phase.in_(("scheduled", "enforced")),
    ).limit(1))).first()
    if existing is None and additional is None:
        return
    for candidate in await db.scalars(active_administrators().where(
        User.local_recovery_ready.is_(True), User.id.not_in(excluded),
    )):
        if (candidate.must_change_password or candidate.must_enrol_mfa
                or mfa_required_by_policy(candidate.role, candidate.totp_enabled_at)):
            continue
        relevant = list(await db.scalars(select(SessionPolicy).where(
            SessionPolicy.installation_id == iid, matching_selectors(candidate),
            SessionPolicy.phase.in_(("scheduled", "enforced")),
        )))
        if additional is not None:
            matches = await db.scalar(select(SessionPolicy.id).where(
                SessionPolicy.id == additional.id, matching_selectors(candidate),
            ))
            if matches is not None and additional not in relevant:
                relevant.append(additional)
        limits = effective_limits(limits_from_policy(rule) for rule in relevant)
        if candidate.totp_enabled_at is not None and not _decrypted_totp_secret(candidate):
            continue
        if limits is None or (Factor.LOCAL_TOTP in limits.factors and candidate.totp_enabled_at is not None):
            return
    raise ForbiddenException("access_local_recovery_required")


def distinct_amr_factors(methods: list[str]) -> bool:
    """Recognize factor categories only when the approved profile names them."""
    categories = (
        {"pwd", "pin"},
        {"otp", "hwk", "swk", "sms"},
        {"face", "fpt", "iris", "retina", "vbm"},
    )
    if not all(isinstance(method, str) for method in methods):
        return False
    return sum(bool(set(methods) & category) for category in categories) >= 2


async def current_provider_profile(db: AsyncSession) -> ProviderAssuranceProfile | None:
    from app.services.identity import installation

    key = configured_provider()
    if key is None:
        return None
    installed = await installation(db)
    profile = await db.get(ProviderAssuranceProfile, (UUID(installed.deployment_id), key),
                           populate_existing=True)
    if (profile is None or not profile.enabled
            or profile.issuer != (settings.OIDC_ISSUER_URL or "").strip()
            or profile.client_id != (settings.OIDC_CLIENT_ID or "").strip()
            or not distinct_amr_factors(profile.required_amr)):
        return None
    return profile


def verified_idp_evidence(
    claims: dict,
    *,
    profile: ProviderAssuranceProfile,
    installation_id: UUID,
    expected_issuer: str,
    expected_subject: str,
    at: datetime,
) -> Evidence | None:
    """Normalize an already verified ID-token assertion; never call on raw input.

    The normal OIDC verifier remains responsible for signature, audience, nonce,
    PKCE, provider context and token lifetime. This additionally requires an
    explicit local profile and a fresh authentication event, rather than treating
    token issuance or an arbitrary AMR label as multifactor authentication.
    """
    if (
        not profile.enabled
        or profile.installation_id != installation_id
        or profile.provider_key != configured_provider()
        or profile.issuer != expected_issuer
        or profile.client_id != settings.OIDC_CLIENT_ID.strip()
        or claims.get("iss") != expected_issuer
        or claims.get("sub") != expected_subject
        or not 1 <= profile.max_age_seconds <= 900
    ):
        return None
    acr = claims.get("acr")
    amr = claims.get("amr")
    auth_time = claims.get("auth_time")
    issued_at = claims.get("iat")
    expires = claims.get("exp")
    if (
        not isinstance(acr, str)
        or acr not in profile.accepted_acr
        or not isinstance(amr, list)
        or any(not isinstance(value, str) for value in amr)
        or not distinct_amr_factors(profile.required_amr)
        or not set(profile.required_amr) <= set(amr)
        or type(auth_time) is not int
        or type(issued_at) is not int
        or type(expires) is not int
    ):
        return None
    try:
        authenticated = datetime.fromtimestamp(auth_time, timezone.utc)
        issued = datetime.fromtimestamp(issued_at, timezone.utc)
        expiry = datetime.fromtimestamp(expires, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    instant = utc(at)
    deadline = min(authenticated + timedelta(seconds=profile.max_age_seconds), expiry)
    if not authenticated <= issued <= instant < deadline or issued < utc(profile.changed_at):
        return None
    return Evidence(Factor.VERIFIED_IDP, authenticated, deadline)

async def enforce_transition_expansion(
    db: AsyncSession, subject_ids: set[UUID], *, actor_id: UUID, at: datetime,
) -> int:
    """End grandfathered families when a grant is widened during a transition.

    Called by policy writers under the common administrator lock. The next
    full sign-in is subject to all effective requirements immediately. Revoke,
    widened grant and mandatory audit are one transaction.
    """
    from app.core.audit import AuditLogger
    from app.models.token import RefreshTokenFamily
    from app.services.identity import installation

    if not subject_ids:
        return 0
    installed = await installation(db)
    iid = UUID(installed.deployment_id)
    count = 0
    for account in await db.scalars(select(User).where(User.id.in_(subject_ids), User.is_active.is_(True))):
        boundary = await db.scalar(select(SessionPolicy.effective_at).where(
            SessionPolicy.installation_id == iid,
            SessionPolicy.phase.in_(("scheduled", "enforced")),
            SessionPolicy.effective_at <= at, SessionPolicy.transition_end > at,
            matching_selectors(account),
        ).order_by(SessionPolicy.effective_at.desc()).limit(1))
        if boundary is None:
            continue
        families = (await db.scalars(update(RefreshTokenFamily).where(
            RefreshTokenFamily.user_id == account.id,
            RefreshTokenFamily.revoked.is_(False), RefreshTokenFamily.created_at < boundary,
        ).values(revoked=True, revoked_at=at, revoked_reason="session_policy_grant_expansion")
            .returning(RefreshTokenFamily.family_id))).all()
        if not families:
            continue
        count += len(families)
        await AuditLogger.emit(
            db, action="auth.session_policy.revoked", user_id=actor_id, ip_address=None,
            details={"subject_id": str(account.id), "family_count": len(families),
                     "reason": "grant_expansion", "installation_id": str(iid)},
            require_persistence=True, commit=False,
        )
    return count
