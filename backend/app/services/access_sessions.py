"""Bindings for authenticated humans. Session claims never convey grants."""
from dataclasses import dataclass
from functools import lru_cache
from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select, bindparam
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessMode, legacy_subject
from app.core.exceptions import ForbiddenException
from app.models.access import AccessPolicy
from app.models.token import RefreshTokenFamily
from app.models.user import User, UserRole
from app.services.admin_invariants import lock_active_admin_set


@dataclass(frozen=True)
class SessionBinding:
    user_id: UUID
    family_id: UUID
    version: int
    method: str
    expires: int


def session_data(user: User, method: str) -> dict:
    data: dict = {"sub": str(user.id), "role": str(user.role), "method": method}
    if legacy_subject(user).mode is AccessMode.MANAGED:
        data["access_version"] = user.access_version
    return data


def binding_from_verified(user: User, payload: dict) -> SessionBinding | None:
    """Called only after JWT verification. Old sessions cannot acquire a new mode."""
    try:
        family = UUID(str(payload["family_id"]))
        method = payload["method"]
        version = payload["access_version"]
        expires = payload["exp"]
    except (ValueError, KeyError):
        return None
    if method not in ("password", "oidc") or type(version) is not int or type(expires) is not int:
        return None
    return SessionBinding(user.id, family, version, method, expires)


async def live_session(
    db: AsyncSession, user: User, binding: SessionBinding | None, *, lock: bool = False,
) -> bool:
    return await live_family(db, user, binding, lock=lock) is not None


async def live_family(
    db: AsyncSession, user: User, binding: SessionBinding | None, *, lock: bool = False,
) -> RefreshTokenFamily | None:
    """Return the verified, current family so a scoped transaction may reuse it."""
    if (
        binding is None or binding.user_id != user.id or binding.version != user.access_version
        or binding.expires <= datetime.now(timezone.utc).timestamp()
        or not user.is_active or user.role == UserRole.admin
        or legacy_subject(user).mode is not AccessMode.MANAGED
    ):
        return None
    if binding.method == "oidc":
        from app.services.identity import oidc_session_family

        return await oidc_session_family(db, user.id, binding.family_id, lock=lock)
    query = select(RefreshTokenFamily).where(
        RefreshTokenFamily.family_id == binding.family_id,
        RefreshTokenFamily.user_id == user.id,
        RefreshTokenFamily.revoked.is_(False),
    ).execution_options(populate_existing=True)
    return await db.scalar(query.with_for_update() if lock else query)


async def prepare_new_account(db: AsyncSession, user: User, *, oidc: bool = False) -> None:
    """Serialize first enrollment with policy writers. No activation switch here."""
    await lock_active_admin_set(db)
    try:
        policy = await db.get(AccessPolicy, 1, populate_existing=True)
    except SQLAlchemyError:
        raise HTTPException(503, "access_policy_unavailable") from None
    if policy is None:
        raise HTTPException(503, "access_policy_unavailable")
    if policy.protected_enrollment:
        if user.role == UserRole.admin and not oidc:
            raise ForbiddenException("access_admin_enrollment_requires_confirmation")
        # Never retain an IdP-selected role as the stored fallback.
        if oidc:
            user.role = UserRole.viewer
        user.access_mode = AccessMode.MANAGED.value


async def lock_effect_family(
    db: AsyncSession, user: User, binding: SessionBinding, *, managed_only: bool,
) -> tuple[RefreshTokenFamily, bool]:
    """Check under the common policy lock, including pre-migration families.

    A password family with neither a sidecar nor any pending/active rule
    needs no additional policy reads. Never infer this from an earlier
    request. Even a retired rule can have left a sticky floor.
    """
    require_effect_subject(user, binding, managed_only=managed_only)
    if binding.method == "oidc":
        from app.services.identity import oidc_session_family

        family = await oidc_session_family(db, user.id, binding.family_id, lock=True)
        if family is None:
            raise ForbiddenException("access_session_inactive")
        return family, True
    if binding.method != "password":
        raise ForbiddenException("access_session_inactive")
    observed = (
        await db.execute(_password_effect(), dict(fid=binding.family_id, uid=user.id))
    ).one_or_none()
    if observed is None or binding.expires <= datetime.now(timezone.utc).timestamp():
        raise ForbiddenException("access_session_inactive")
    if not observed[1]:
        raise ForbiddenException("access_policy_unavailable")
    UUID(observed[1])
    return observed[0], bool(observed[2] or observed[3])


@lru_cache(maxsize=1)
def _password_effect():
    """Only the parameterized SQL shape is reusable, never a row or decision."""
    from app.models.installation_license import InstallationLicense
    from app.models.session_policy import FamilyAssurance, SessionPolicy

    return (
        select(
            RefreshTokenFamily,
            select(InstallationLicense.deployment_id)
            .where(InstallationLicense.id == 1)
            .scalar_subquery(),
            select(FamilyAssurance.family_id)
            .where(FamilyAssurance.family_id == bindparam("fid"))
            .exists(),
            select(SessionPolicy.id)
            .where(SessionPolicy.phase.in_(("scheduled", "enforced")))
            .exists(),
        )
        .where(
            RefreshTokenFamily.family_id == bindparam("fid"),
            RefreshTokenFamily.user_id == bindparam("uid"),
            RefreshTokenFamily.revoked.is_(False),
        )
        .with_for_update(of=RefreshTokenFamily)
        .execution_options(populate_existing=True)
    )


def require_effect_subject(
    user: User, binding: SessionBinding, *, managed_only: bool
) -> None:
    mode = legacy_subject(user).mode
    if (
        user.id != binding.user_id
        or not user.is_active
        or user.access_version != binding.version
        or binding.expires <= datetime.now(timezone.utc).timestamp()
        or (mode is AccessMode.MANAGED and user.role == UserRole.admin)
        or (mode is not AccessMode.MANAGED and (managed_only or mode is not AccessMode.LEGACY))):
        raise ForbiddenException("access_session_inactive")
