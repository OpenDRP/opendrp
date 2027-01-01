"""Server-side family evidence and deadline state (internal, no HTTP activation).

The caller owns authentication, the transaction and the audit event. This module
does not issue credentials, trust client assertions, or authorize data access.
"""
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select, text, bindparam
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.exceptions import ForbiddenException
from app.core.session_policy import Decision, Evidence, Factor, Limits, SessionStatus, decide_session, utc
from app.licensing.service import LicenseService
from app.models.installation_license import InstallationLicense
from app.models.session_policy import FamilyAssurance, SessionPolicy, ProviderAssuranceProfile
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.session_policies import applicable_limits
from app.services.identity import configured_provider, installation
from app.services.admin_invariants import ACTIVE_ADMIN_LOCK_KEY, lock_active_admin_set
from app.services.access_sessions import SessionBinding


def encode_limits(limits: Limits) -> dict:
    return {
        "idle_minutes": limits.idle_minutes,
        "absolute_hours": limits.absolute_hours,
        "proof_minutes": limits.proof_minutes,
        "factors": sorted(factor.value for factor in limits.factors),
        "operations": sorted(limits.operations),
    }


def decode_limits(value: dict) -> Limits:
    return Limits(
        value["idle_minutes"], value["absolute_hours"], value["proof_minutes"],
        frozenset(Factor(item) for item in value["factors"]),
        frozenset(value["operations"]),
    )


async def _family(db: AsyncSession, user: User, family_id: UUID) -> RefreshTokenFamily | None:
    return await db.scalar(
        select(RefreshTokenFamily).where(
            RefreshTokenFamily.user_id == user.id,
            RefreshTokenFamily.family_id == family_id,
        ).with_for_update().execution_options(populate_existing=True)
    )


async def stage_new_family(
    db: AsyncSession, *, user: User, family_id: UUID, installation_id: UUID,
    method: str, authenticated_at: datetime, evidence: Evidence | None,
    profile: ProviderAssuranceProfile | None = None,
) -> FamilyAssurance:
    """Stage an observed authentication event for a newly created family.

    The verifier and mandatory login audit must participate in the same commit.
    Existing families may not be silently upgraded through this function.
    """
    family = await _family(db, user, family_id)
    if (
        family is None or family.revoked or not user.is_active
        or method not in ("password", "oidc")
        or family.last_issued_at is None
        or utc(authenticated_at) != utc(family.last_issued_at)
        or utc(family.created_at) - utc(authenticated_at) > timedelta(minutes=1)
        or await db.get(FamilyAssurance, family_id) is not None
    ):
        raise ValueError("invalid_new_family_evidence")
    if evidence is not None:
        if utc(evidence.verified_at) > utc(authenticated_at):
            raise ValueError("invalid_new_family_evidence")
        if evidence.factor is Factor.LOCAL_TOTP and (
            user.totp_enabled_at is None
            or utc(evidence.verified_at) < utc(user.totp_enabled_at)
        ):
            raise ValueError("local_factor_not_current")
        if evidence.factor is Factor.VERIFIED_IDP and (
            method != "oidc" or profile is None or not profile.enabled
            or profile.installation_id != installation_id or profile.provider_key != configured_provider()
            or evidence.valid_until is None or utc(evidence.valid_until) <= utc(authenticated_at)
        ):
            raise ValueError("invalid_provider_evidence")
    limits = await applicable_limits(db, installation_id=installation_id, user=user, at=authenticated_at,
                                     family_started=authenticated_at)
    row = FamilyAssurance(
        family_id=family_id, installation_id=installation_id, method=method, version=1,
        factor=evidence.factor.value if evidence else None,
        verified_at=evidence.verified_at if evidence else None,
        valid_until=evidence.valid_until if evidence else None,
        authenticated_at=authenticated_at, last_activity=authenticated_at,
        absolute_until=authenticated_at + timedelta(hours=limits.absolute_hours) if limits else None,
        floor=encode_limits(limits) if limits else None,
        access_version=user.access_version,
        provider_key=profile.provider_key if profile is not None else None,
        provider_version=profile.version if profile is not None else None,
    )
    db.add(row)
    return row


_CUSTOMER_ASSURANCE = (
    select(
        FamilyAssurance,
        select(SessionPolicy.id)
        .where(SessionPolicy.phase.in_(("scheduled", "enforced")))
        .exists(),
    )
    .where(FamilyAssurance.family_id == bindparam("fid"))
    .with_for_update(of=FamilyAssurance)
    .execution_options(populate_existing=True)
)


async def decide_family(
    db: AsyncSession,
    *,
    user: User,
    family_id: UUID,
    installation_id: UUID,
    at: datetime,
    operation: str | frozenset[str] | None = None,
    locked_family: RefreshTokenFamily | None = None,
    license_service: LicenseService | None = None,
    locked_license: InstallationLicense | None = None,
) -> tuple[Decision, FamilyAssurance | None] | None:
    """Read current facts and stage a monotone floor, without committing.

    A pre-migration family in a new policy scope has unknown authentication
    evidence. Never derive it from token issue time or the user's enrolment flag.
    """
    family = (
        locked_family
        if locked_family is not None
        else await _family(db, user, family_id)
    )
    if family is not None and (
        family.user_id != user.id or family.family_id != family_id
    ):
        raise ValueError("session_family_mismatch")
    # Re-read both facts under the policy and account locks. A single
    # scheduled rule anywhere, or a retained floor, requires full evaluation.
    if getattr(user, "cx_only", False):
        observed = (
            await db.execute(_CUSTOMER_ASSURANCE, dict(fid=family_id))
        ).one_or_none()
        row, possible = observed if observed else (None, True)
        if (
            row
            and not possible
            and not row.floor
            and row.installation_id == installation_id
        ):
            return None
    else:
        row = await db.get(FamilyAssurance, family_id, populate_existing=True, with_for_update=True)
    if row is not None and row.installation_id != installation_id:
        raise ValueError("session_installation_mismatch")
    previous = decode_limits(row.floor) if row is not None and row.floor else None
    limits = await applicable_limits(db, installation_id=installation_id, user=user, at=at, previous=previous,
                                     family_started=row.authenticated_at if row else family.created_at if family else None,
                                     license_service=license_service, locked_license=locked_license)
    if limits is None:
        return None
    if family is None:
        return decide_session(
            at=at, created_at=at, last_activity=at, limits=limits, evidence=None, revoked=True,
        ), None
    if row is None:
        return decide_session(
            at=at, created_at=family.created_at, last_activity=family.created_at,
            limits=limits, evidence=None, revoked=family.revoked or not user.is_active,
            operation=operation,
        ), None
    evidence = None
    if row.factor is not None and row.verified_at is not None and row.access_version == user.access_version:
        factor = Factor(row.factor)
        if factor is Factor.LOCAL_TOTP:
            if user.totp_enabled_at is not None and utc(row.verified_at) >= utc(user.totp_enabled_at):
                evidence = Evidence(factor, row.verified_at, row.valid_until)
        elif (row.provider_key == configured_provider() and row.provider_key is not None
              and user.totp_enabled_at is None):
            from app.core.mfa_policy import mfa_required_by_policy

            profile = await db.get(
                ProviderAssuranceProfile, (installation_id, row.provider_key), populate_existing=True,
            )
            if (profile is not None and profile.enabled and row.provider_version == profile.version
                    and not mfa_required_by_policy(user.role, user.totp_enabled_at)):
                evidence = Evidence(factor, row.verified_at, row.valid_until)
    decision = decide_session(
        at=at, created_at=row.authenticated_at, last_activity=row.last_activity, limits=limits,
        evidence=evidence, revoked=family.revoked or not user.is_active,
        operation=operation, absolute_floor=row.absolute_until,
    )
    # Record tighter limits even when the current proof cannot satisfy them.
    # The caller must commit this state on the request/refresh boundary.
    floor = encode_limits(limits)
    if row.floor != floor or row.absolute_until is None or utc(row.absolute_until) != decision.absolute_until:
        row.floor = floor
        row.absolute_until = decision.absolute_until
        row.version += 1
    return decision, row


async def lock_policy_read(db: AsyncSession) -> None:
    """Serialize with policy and administrator writers before locking an account."""
    if db.get_bind().dialect.name == "postgresql":
        await db.execute(text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": ACTIVE_ADMIN_LOCK_KEY})


async def runtime_decision(
    db: AsyncSession, user: User, family_id: UUID | None, method: str | None, at: datetime,
    *, operation: str | frozenset[str] | None = None, record_terminal: bool = False,
    locked_family: RefreshTokenFamily | None = None,
    license_service: LicenseService | None = None,
    locked_license: InstallationLicense | None = None,
) -> tuple[Decision, FamilyAssurance | None] | None:
    """Evaluate a verified human at an entry or effect boundary.

    At HTTP entry/refresh the caller may persist a terminal refusal and the
    stricter floor. Effect transactions can recheck without committing.
    """
    installed = locked_license if locked_license is not None else await installation(db)
    if family_id is None:
        limits = await applicable_limits(db, installation_id=UUID(installed.deployment_id), user=user, at=at,
                                         license_service=license_service, locked_license=locked_license)
        if limits is None:
            return None
        return decide_session(at=at, created_at=at, last_activity=at, limits=limits,
                              evidence=None, revoked=True), None
    result = await decide_family(
        db, user=user, family_id=family_id, installation_id=UUID(installed.deployment_id),
        at=at, operation=operation, locked_family=locked_family, license_service=license_service,
        locked_license=locked_license,
    )
    if result is None:
        return None
    decision, row = result
    if row is not None and (
        row.method != method or row.access_version != user.access_version
    ):
        decision = Decision(SessionStatus.REVOKED, decision.idle_until, decision.absolute_until)
    terminal = decision.status in (
        SessionStatus.IDLE_EXPIRED, SessionStatus.ABSOLUTE_EXPIRED, SessionStatus.REVOKED,
    ) or row is None
    if record_terminal and terminal:
        family = await _family(db, user, family_id)
        if family is not None and not family.revoked:
            family.revoked = True
            family.revoked_at = at
            family.revoked_reason = "session_policy_" + decision.status.value
            await AuditLogger.emit(
                db, action="auth.session_policy.revoked", ip_address=None, user_id=user.id,
                details={"family_id": str(family_id), "reason": decision.status.value},
                require_persistence=True, commit=False,
            )
    return decision, row


async def require_runtime(
    db: AsyncSession, user: User, family_id: UUID, method: str, at: datetime,
    *, operation: str | frozenset[str] | None = None,
    locked_family: RefreshTokenFamily | None = None,
    license_service: LicenseService | None = None,
    locked_license: InstallationLicense | None = None,
) -> tuple[Decision, FamilyAssurance | None] | None:
    """Recheck policy in a transaction already holding the account/family locks.

    Scoped effects may pass only rows read and locked in that transaction;
    the assurance row, current selectors and time boundaries are still reread.
    """
    result = await runtime_decision(db, user, family_id, method, at, operation=operation,
                                    locked_family=locked_family, license_service=license_service,
                                    locked_license=locked_license)
    if result is not None and not result[0].allowed:
        raise ForbiddenException(result[0].status.value)
    return result



async def lock_credential_session(
    db: AsyncSession, user: User, binding: SessionBinding | None, *, allow_factor_required: bool = False,
) -> FamilyAssurance | None:
    """Lock the current account under the administrator writer order for credential changes."""
    await lock_active_admin_set(db)
    await db.refresh(user, with_for_update=True)
    at = datetime.now(timezone.utc)
    if not user.is_active or (binding is not None and (
        binding.user_id != user.id or binding.version != user.access_version
        or binding.expires <= at.timestamp()
    )):
        raise ForbiddenException("access_session_inactive")
    result = await runtime_decision(
        db, user, binding.family_id if binding else None, binding.method if binding else None, at,
    )
    if result is None:
        return None
    decision, row = result
    if row is None or not (decision.allowed or (
        allow_factor_required and decision.status is SessionStatus.FACTOR_REQUIRED
    )):
        raise ForbiddenException(decision.status.value)
    return row


def record_local_factor(row: FamilyAssurance, at: datetime) -> None:
    """Record a factor actually verified by the credential writer, without extending deadlines."""
    row.factor = Factor.LOCAL_TOTP.value
    row.verified_at = at
    row.valid_until = None
    row.provider_key = None
    row.provider_version = None
    row.version += 1
