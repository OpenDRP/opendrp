"""One-time, transaction-bound confirmation for regulated human operations."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import totp
from app.core.audit import AuditLogger
from app.core.exceptions import ForbiddenException
from app.core.security import verify_password_async
from app.core.session_policy import Factor, PRIVILEGED_OPERATIONS, utc
from app.models.access import AccessPolicy
from app.models.session_policy import FamilyAssurance, SessionProofReceipt
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.identity import installation
from app.core.access import decide_legacy, legacy_subject
from app.core.permissions import Capability
from app.services.access_sessions import SessionBinding
from app.services.family_assurance import decode_limits, lock_policy_read, require_runtime


def request_digest(operation: str, payload: dict) -> str:
    """The effect owner computes this from its typed, normalized request."""
    return hashlib.sha256(json.dumps([operation, payload], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def selected_operations(row: FamilyAssurance | None, operations: frozenset[str]) -> bool:
    return bool(row and row.floor and decode_limits(row.floor).operations.intersection(operations))


async def issue_local_receipt(
    db: AsyncSession, binding: SessionBinding, purpose: str, target_hash: str,
    password: str, code: str,
) -> tuple[str, datetime]:
    """Verify both local factors, then bind a single confirmation to the live family.

    This service is deliberately local-password only. OIDC identities require a
    verified same-identity flow before a receipt can be issued for them.
    """
    from app.api.v1.routers.auth_common import (
        _clear_mfa_failures, _decrypted_totp_secret, _mfa_is_locked, _record_mfa_failure,
    )

    if binding.method != "password" or purpose not in PRIVILEGED_OPERATIONS or len(target_hash) != 64:
        raise ForbiddenException("reauthentication_required")
    try:
        int(target_hash, 16)
    except ValueError:
        raise ForbiddenException("invalid_reauthentication_target") from None
    user = await db.get(User, binding.user_id, populate_existing=True)
    if user is None:
        raise ForbiddenException("reauthentication_required")
    observed_hash = user.password_hash
    password_ok = await verify_password_async(password, observed_hash)
    await lock_policy_read(db)
    await db.refresh(user, with_for_update=True)
    now = datetime.now(timezone.utc)
    if (not user.is_active or user.access_version != binding.version
            or observed_hash != user.password_hash or binding.expires <= now.timestamp()
            or user.must_change_password or user.must_enrol_mfa or _mfa_is_locked(user, now)):
        raise ForbiddenException("reauthentication_required")
    result = await require_runtime(db, user, binding.family_id, binding.method, now)
    row = result[1] if result is not None else None
    if result is None and purpose in {"policy", "identity"}:
        # Before the first policy is configured, the local recovery Admin can
        # obtain a purpose-bound configuration confirmation without activating
        # policy or expanding access for the otherwise ordinary family.
        if not user.local_recovery_ready or not decide_legacy(legacy_subject(user), Capability.ADMINISTER).allowed:
            raise ForbiddenException("reauthentication_required")
        live = await db.scalar(select(RefreshTokenFamily.family_id).where(
            RefreshTokenFamily.family_id == binding.family_id, RefreshTokenFamily.user_id == user.id,
            RefreshTokenFamily.revoked.is_(False),
        ).with_for_update())
        installed = await installation(db)
        row = await db.get(FamilyAssurance, binding.family_id, populate_existing=True, with_for_update=True)
        if (live is None or row is None or row.method != "password" or row.access_version != user.access_version
                or row.installation_id != UUID(installed.deployment_id)):
            raise ForbiddenException("reauthentication_required")
    if row is None or (row.floor and Factor.LOCAL_TOTP not in decode_limits(row.floor).factors):
        raise ForbiddenException("reauthentication_required")
    secret = _decrypted_totp_secret(user) if user.totp_enabled_at is not None else None
    step = totp.verify(secret, code) if secret and password_ok else None
    if step is None or (user.totp_last_used_step is not None and step <= user.totp_last_used_step):
        await _record_mfa_failure(user, db)
        await AuditLogger.emit(db, action="auth.reauthentication.failure", user_id=user.id,
                               ip_address=None, details={"purpose": purpose})
        raise ForbiddenException("reauthentication_required")
    policy = await db.get(AccessPolicy, 1, populate_existing=True)
    if policy is None:
        raise ForbiddenException("access_policy_unavailable")
    user.totp_last_used_step = step
    await _clear_mfa_failures(user, db)
    limits = decode_limits(row.floor) if row.floor else None
    row.factor = Factor.LOCAL_TOTP.value
    row.verified_at = now
    row.valid_until = None
    row.provider_key = None
    row.provider_version = None
    row.version += 1
    expiry = min(now + timedelta(minutes=5), datetime.fromtimestamp(binding.expires, timezone.utc))
    if limits is not None:
        idle_until = utc(row.last_activity) + timedelta(minutes=limits.idle_minutes)
        absolute_until = (utc(row.absolute_until) if row.absolute_until else
                          utc(row.authenticated_at) + timedelta(hours=limits.absolute_hours))
        expiry = min(expiry, now + timedelta(minutes=limits.proof_minutes), idle_until, absolute_until)
    if expiry <= now:
        raise ForbiddenException("reauthentication_required")
    token = secrets.token_urlsafe(32)
    db.add(SessionProofReceipt(
        receipt_hash=_hash(token), family_id=binding.family_id, installation_id=row.installation_id,
        user_id=user.id, purpose=purpose, request_hash=target_hash, policy_revision=policy.revision,
        access_version=user.access_version, assurance_version=row.version, created_at=now, expires_at=expiry,
    ))
    await AuditLogger.emit(
        db, action="auth.reauthentication.success", user_id=user.id, ip_address=None,
        details={"purpose": purpose, "family_id": str(binding.family_id), "revision": policy.revision},
        verified={"access_version": user.access_version, "assurance_version": row.version,
                  "proof_until": expiry.isoformat(), "method": binding.method},
        require_persistence=True, commit=False,
    )
    await db.commit()
    return token, expiry


async def consumed_receipt_for_work(
    db: AsyncSession, *, row: FamilyAssurance, user_id: UUID, purpose: str, target_hash: str,
    revision: int, receipt_hash: str, at: datetime,
) -> SessionProofReceipt:
    """Only an internal sealed work record may refer to a consumed confirmation."""
    receipt = await db.get(SessionProofReceipt, receipt_hash, with_for_update=True, populate_existing=True)
    if (receipt is None or receipt.consumed_at is None
            or receipt.user_id != user_id or receipt.family_id != row.family_id
            or receipt.installation_id != row.installation_id or receipt.purpose != purpose
            or receipt.request_hash != target_hash or receipt.policy_revision != revision
            or receipt.access_version != row.access_version or receipt.assurance_version != row.version
            or not utc(receipt.created_at) <= utc(receipt.consumed_at) <= at < utc(receipt.expires_at)):
        raise ForbiddenException("reauthentication_required")
    return receipt


async def consume_receipt(
    db: AsyncSession, *, row: FamilyAssurance, user_id: UUID, purpose: str, target_hash: str,
    revision: int, token: str | None, at: datetime,
) -> SessionProofReceipt:
    """Reserve confirmation in the same transaction as the authorized effect."""
    if not token or len(token) != 43 or not token.isascii():
        raise ForbiddenException("reauthentication_required")
    receipt = await db.get(SessionProofReceipt, _hash(token), with_for_update=True, populate_existing=True)
    if (receipt is None or receipt.consumed_at is not None
            or receipt.user_id != user_id or receipt.family_id != row.family_id
            or receipt.installation_id != row.installation_id or receipt.purpose != purpose
            or receipt.request_hash != target_hash or receipt.policy_revision != revision
            or receipt.access_version != row.access_version or receipt.assurance_version != row.version
            or not utc(receipt.created_at) <= at < utc(receipt.expires_at)):
        raise ForbiddenException("reauthentication_required")
    receipt.consumed_at = at
    return receipt


def receipt_still_current(receipt: SessionProofReceipt, row: FamilyAssurance, at: datetime) -> bool:
    return bool(receipt.consumed_at is not None and receipt.assurance_version == row.version
                and receipt.access_version == row.access_version and at < utc(receipt.expires_at))

# Each operation has one server-chosen receipt purpose and a conservative
# union of policy classes. A proof is never an authorization to the target.
ADMINISTRATIVE_PURPOSES = {
    "enrollment": ("policy", frozenset({"policy", "grant"})),
    "access": ("grant", frozenset({"policy", "grant"})),
    "delegation-limit": ("delegation", frozenset({"delegation"})),
    "delegation-grant": ("delegation", frozenset({"delegation", "grant"})),
    "review": ("review", frozenset({"review", "grant"})),
    "scim": ("identity", frozenset({"identity","grant"})),
    "identity": ("identity", frozenset({"identity", "grant"})),
}


def administrative_target(operation: str, command: BaseModel) -> str:
    if operation not in ADMINISTRATIVE_PURPOSES:
        raise ValueError("unknown administrative confirmation")
    return request_digest("administrative." + operation, command.model_dump(mode="json"))


@dataclass(frozen=True)
class AdministrativeEffect:
    binding: SessionBinding
    operation: str
    command: BaseModel
    receipt_token: str | None

    async def authorize(self, db: AsyncSession, actor: User, revision: int) -> tuple[SessionProofReceipt, FamilyAssurance] | None:
        """Called under the effect's existing writer lock, before the effect.

        Receipt reservation and the mandatory effect audit share its commit.
        An unregulated family follows the existing administrative contract.
        """
        from app.services.access_portal import validate_family

        await validate_family(db, actor, self.binding)
        purpose, classes = ADMINISTRATIVE_PURPOSES[self.operation]
        result = await require_runtime(
            db, actor, self.binding.family_id, self.binding.method, datetime.now(timezone.utc),
        )
        row = result[1] if result is not None else None
        if not selected_operations(row, classes):
            return None
        assert row is not None
        receipt = await consume_receipt(
            db, row=row, user_id=actor.id, purpose=purpose,
            target_hash=administrative_target(self.operation, self.command),
            revision=revision, token=self.receipt_token, at=datetime.now(timezone.utc),
        )
        return receipt, row


def require_confirmation_current(confirmed: tuple[SessionProofReceipt, FamilyAssurance] | None) -> None:
    if confirmed is not None and not receipt_still_current(*confirmed, datetime.now(timezone.utc)):
        raise ForbiddenException("reauthentication_required")
