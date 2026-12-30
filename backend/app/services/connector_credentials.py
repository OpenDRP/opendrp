"""Per-connector credentials.

A connector used to authenticate with one platform-wide shared secret, so any
container that learned it could claim *any* connector's work, read another
connector's configuration and submit findings under another connector's name.
A leaked secret was uncontainable and unrevocable without re-keying every
connector at once.

Now each connector owns a credential:

* the token is a high-entropy random string, issued by an operator (CLI or
  admin API) and stored by the core as a SHA-256 digest — the plaintext is
  shown exactly once and never persisted;
* identity comes from the credential itself, so a token cannot be used to act
  as a different connector (the optional ``X-Connector-Name`` header is only
  checked for agreement);
* rotation and revocation are per connector, so one leaked token is contained
  and can be re-keyed without touching the others.

SHA-256 (not bcrypt) is deliberate: the secret is machine-generated with ~256
bits of entropy, so it is not brute-forceable, and verification happens on every
work-poll — a deliberately slow KDF would tax the platform for no security gain.
Comparisons are constant-time anyway.
"""

from __future__ import annotations

import hashlib
import secrets
import string
from datetime import datetime, timedelta, timezone

import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundException
from app.models import Connector

log = structlog.get_logger()

TOKEN_PREFIX = "opendrp"
#: Entropy of the random part: 32 bytes -> 43 url-safe characters.
_TOKEN_BYTES = 32
#: The stored public label's budget (``Connector.token_prefix`` is ``String(16)``).
TOKEN_PREFIX_LEN = 16
#: The label's shape: a short name and the head of this issuance's random part.
#: Eight random characters distinguish one rotation from the next; six name
#: characters keep the label readable. Together with the separator that is 15.
_PREFIX_NAME_LEN = 6
_PREFIX_RANDOM_LEN = 8
#: ``token_last_used_at`` is bookkeeping, not a request counter: connectors poll
#: every few seconds, so one write per minute per connector is plenty.
_LAST_USED_WRITE_INTERVAL = timedelta(minutes=1)


def hash_token(token: str) -> str:
    """Digest a connector token for storage and lookup."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def _safe_name(connector_name: str) -> str:
    return "".join(ch for ch in str(connector_name).lower() if ch.isalnum() or ch in "-_")


def generate_token_and_prefix(connector_name: str) -> tuple[str, str]:
    """Create a token and the public label that identifies *this issuance*.

    The label used to be `token[:16]`: eight constant characters of `opendrp_`
    and eight of the connector's name, so rotating a credential left it
    unchanged and two connectors whose names share a start showed the same
    label. The field exists so an operator can tell which credential is in use
    — including whether a rotation took — and it could not answer either
    question. The name still appears, shortened, and the head of the random
    part makes the label change with the token while staying far too short to
    be used as one.
    """
    safe_name = _safe_name(connector_name)
    random_part = secrets.token_urlsafe(_TOKEN_BYTES)
    token = f"{TOKEN_PREFIX}_{safe_name[:24]}_{random_part}"
    label_name = safe_name[:_PREFIX_NAME_LEN] or "conn"
    prefix = f"{label_name}_{random_part[:_PREFIX_RANDOM_LEN]}"
    return token, prefix


def generate_token(connector_name: str) -> str:
    """Create a fresh token that identifies the connector it belongs to.

    The name inside the token is a convenience for operators reading logs or a
    secrets manager; authority still comes from the stored digest.
    """
    return generate_token_and_prefix(connector_name)[0]


#: The hint's budget. A generated label is at most 24 characters
#: (``_safe_name(connector_name)[:24]``), so anything longer than this was not
#: written by this core.
_NAME_HINT_MAX = 40
#: The hint's alphabet: the characters a generated connector name is made of.
#: Anything else — a control character, a bidirectional override, an ANSI escape,
#: another script — is dropped, because the value is read from a credential the
#: *caller* wrote and then printed where an operator reads it.
_NAME_HINT_ALPHABET = frozenset(string.ascii_lowercase + string.digits + "._-")


def _name_hint(raw: str) -> str | None:
    """A bounded, printable label from whatever a token's name segment holds."""
    cleaned = "".join(ch for ch in raw.lower() if ch in _NAME_HINT_ALPHABET)
    return cleaned[:_NAME_HINT_MAX] or None


def connector_name_from_token(token: str | None) -> str | None:
    """Return the connector name a token *claims*, or ``None``.

    Read by the rejection path, so that a rejected credential can be attributed
    in the platform's log instead of only in the connector's own crash loop. The
    value is a **hint and never an identity**: it is text inside a value the
    caller chose, so nothing is authorized by it, and the only thing that ever
    names a connector is a digest that resolves (:meth:`ConnectorCredentials.resolve`).

    For that reason the label is filtered and bounded before it is returned
    (AUD-018): a rejected credential is presented by an unauthenticated caller, and
    without this it could put up to a header's worth of chosen text — control
    characters and bidirectional overrides included — into a warning line.
    """
    parts = (token or "").strip().split("_", 2)
    if len(parts) < 3 or parts[0] != TOKEN_PREFIX:
        return None
    return _name_hint(parts[1].strip())


class ConnectorCredentials:
    """Issue, resolve and revoke per-connector tokens."""

    def __init__(self, db: AsyncSession):
        self.db = db

    # ------------------------------------------------------------------
    # Operator side
    # ------------------------------------------------------------------

    async def issue(self, connector: Connector, *, commit: bool = True) -> tuple[str, bool]:
        """Issue (or rotate) a connector's token; returns (plaintext, rotated).

        The plaintext is returned to the caller exactly once. Rotating replaces
        the digest, so the previous token stops authenticating immediately.
        """
        rotated = bool(connector.token_hash)
        token, prefix = generate_token_and_prefix(connector.name)
        connector.token_hash = hash_token(token)
        connector.token_prefix = prefix
        connector.token_created_at = datetime.now(timezone.utc)
        connector.token_last_used_at = None
        if commit:
            from app.core.audit import AuditLogger
            await AuditLogger.emit(self.db, action=("connector.token.revoked" if not connector.token_hash
                                   else "connector.token.rotated" if rotated else "connector.token.issued"),
                                   ip_address=None,details={"source":"cli","connector_id":str(connector.id)},
                                   require_persistence=True,commit=False)
            await self.db.commit()
            await self.db.refresh(connector)
        else:
            await self.db.flush()
        log.info(
            "connector_token_issued",
            connector=connector.name,
            rotated=rotated,
            token_prefix=connector.token_prefix,
        )
        return token, rotated

    async def revoke(self, connector: Connector, *, commit: bool = True) -> None:
        """Drop the connector's credential; it can no longer authenticate."""
        connector.token_hash = None
        connector.token_prefix = None
        connector.token_created_at = None
        connector.token_last_used_at = None
        if commit:
            from app.core.audit import AuditLogger
            await AuditLogger.emit(self.db, action="connector.token.revoked",
                                   ip_address=None,details={"source":"cli","connector_id":str(connector.id)},
                                   require_persistence=True,commit=False)
            await self.db.commit()
        else:
            await self.db.flush()
        log.warning("connector_token_revoked", connector=connector.name)

    async def get(self, connector_id) -> Connector:
        connector = await self.db.get(Connector, connector_id)
        if connector is None:
            raise NotFoundException("Connector not found")
        return connector

    # ------------------------------------------------------------------
    # Connector side
    # ------------------------------------------------------------------

    async def resolve(self, token: str) -> Connector | None:
        """Return the connector this token belongs to, or ``None``.

        A digest that matches more than one connector means the same secret was
        provisioned twice. That is refused rather than guessed at, because
        picking one would let a connector act as another.
        """
        raw = (token or "").strip()
        if not raw:
            return None
        digest = hash_token(raw)
        rows = list(
            (
                await self.db.execute(select(Connector).where(Connector.token_hash == digest))
            )
            .scalars()
            .all()
        )
        if not rows:
            return None
        if len(rows) > 1:
            log.error(
                "connector_token_ambiguous",
                connectors=sorted(row.name for row in rows),
            )
            return None
        connector = rows[0]
        # Constant-time comparison of the digest we looked up, so a timing signal
        # cannot be used to probe stored digests byte by byte.
        if not secrets.compare_digest(connector.token_hash or "", digest):
            return None
        return connector

    async def touch_last_used(self, connector: Connector) -> None:
        """Record credential use, throttled to one write per minute."""
        now = datetime.now(timezone.utc)
        last = connector.token_last_used_at
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if last is not None and now - last < _LAST_USED_WRITE_INTERVAL:
            return
        await self.db.execute(
            update(Connector)
            .where(Connector.id == connector.id)
            .values(token_last_used_at=now)
        )
        await self.db.commit()
        connector.token_last_used_at = now
