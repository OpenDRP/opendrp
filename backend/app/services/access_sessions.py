"""Bindings for authenticated humans. Session claims never convey grants."""
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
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
    if (
        binding is None or binding.user_id != user.id or binding.version != user.access_version
        or binding.expires <= datetime.now(timezone.utc).timestamp()
        or not user.is_active or user.role == UserRole.admin
        or legacy_subject(user).mode is not AccessMode.MANAGED
    ):
        return False
    if binding.method == "oidc":
        from app.services.identity import oidc_session_active

        return await oidc_session_active(db, user.id, binding.family_id, lock=lock)
    query = select(RefreshTokenFamily.id).where(
        RefreshTokenFamily.family_id == binding.family_id,
        RefreshTokenFamily.user_id == user.id,
        RefreshTokenFamily.revoked.is_(False),
    )
    return await db.scalar(query.with_for_update() if lock else query) is not None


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
