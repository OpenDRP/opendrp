"""Generation, hashing, and verification of Service API tokens (Plan 048 / batch-13)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import configured_keys
from app.models.service_token import ServiceApiToken
from app.models.user import User, UserRole

SERVICE_TOKEN_PREFIX = "odrp_"
ALLOWED_SERVICE_ROLES = frozenset({"viewer", "analyst"})
_DERIVATION_LABEL = b"opendrp-service-token-v1"
_PBKDF2_ITERATIONS = 100_000


def _digest_keys() -> list[bytes]:
    """Keyed PBKDF2 salts derived from ``ENCRYPTION_KEY`` + previous keys, newest first."""
    return [
        hmac.new(value.encode("utf-8"), _DERIVATION_LABEL, hashlib.sha256).digest()
        for value in configured_keys()
        if value
    ]


def hash_service_token(raw_token: str) -> str:
    """Derive a deterministic 64-hex keyed PBKDF2-HMAC-SHA256 digest using the current key."""
    keys = _digest_keys()
    return hashlib.pbkdf2_hmac(
        "sha256", raw_token.encode("utf-8"), keys[0], _PBKDF2_ITERATIONS
    ).hex()


def service_token_digests(raw_token: str) -> list[str]:
    """Candidate digests across active and previous encryption keys (for rotation)."""
    encoded = raw_token.encode("utf-8")
    return [
        hashlib.pbkdf2_hmac("sha256", encoded, key, _PBKDF2_ITERATIONS).hex()
        for key in _digest_keys()
    ]


def generate_service_token() -> tuple[str, str, str]:
    """Return ``(plaintext_token, display_prefix, pbkdf2_sha256_hex)``."""
    raw = f"{SERVICE_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    return raw, raw[:14], hash_service_token(raw)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


async def authenticate_service_token(
    db: AsyncSession,
    raw_token: str,
) -> tuple[ServiceApiToken, User] | None:
    """Validate a raw ``odrp_...`` API token and return ``(token_row, scoped_principal)``."""
    if not raw_token or not raw_token.startswith(SERVICE_TOKEN_PREFIX):
        return None

    digests = await asyncio.to_thread(service_token_digests, raw_token.strip())
    token_row = (
        await db.execute(
            select(ServiceApiToken).where(ServiceApiToken.token_hash.in_(digests)).execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if token_row is None:
        return None

    now = datetime.now(timezone.utc)
    if token_row.revoked_at is not None:
        return None
    expires_at = _as_utc(token_row.expires_at)
    if expires_at is not None and expires_at <= now:
        return None

    role_val = token_row.role if token_row.role in ALLOWED_SERVICE_ROLES else "viewer"
    token_row.last_used_at = now
    await db.commit()

    # Synthetic in-memory User principal scoped to the token's least-privilege role.
    # Not added to the session; carries token.id so rate-limiting & audit logs track
    # the specific service token.
    principal = User(
        id=token_row.id,
        email=f"api-token:{token_row.token_prefix}@opendrp.local",
        full_name=f"API Token ({token_row.name})",
        password_hash="",
        role=UserRole(role_val),
        is_active=True,
        must_change_password=False,
        must_enrol_mfa=False,
        totp_enabled_at=now,
    )
    setattr(principal, "is_service_token", True)
    return token_row, principal
