"""Shared invariants for inbound provisioning and the isolated control plane."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import AuditLogger
from app.core.config import settings
from app.licensing.policy import SCIM_FEATURE, allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.access import AccessPolicy
from app.models.scim import Change, Credential, Impact, Incident, Outbox, Source
from app.services.admin_invariants import lock_active_admin_set
from app.services.identity import installation, utc
from app.services.scim.protocol import Doc, Error


# Outbox command, distinct from the public audit event name.
CONFIRM_REDUCTION = "confirm_reduction"


def now() -> datetime:
    return datetime.now(timezone.utc)


def wire(data: Any) -> bytes:
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(data: Any) -> str:
    return hashlib.sha256(wire(data)).hexdigest()


def endpoint() -> str:
    url = settings.SCIM_BASE_URL
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.path != "/scim/v2"
        or parsed.query
        or parsed.fragment
        or len(settings.SCIM_PEPPER) < 32
    ):
        raise Error(503)
    return url


def mac(data: Any) -> str:
    return hmac.new(settings.SCIM_PEPPER.encode(), wire(data), hashlib.sha256).hexdigest()


def verifier(source: Source, token: str, epoch: int) -> str:
    return mac(
        [
            endpoint(),
            str(source.installation_id),
            str(source.id),
            str(source.generation),
            source.trust_version,
            epoch,
            token,
        ]
    )


def fields(source: Source, at: datetime) -> Doc:
    return dict(
        installation_id=source.installation_id,
        source_id=source.id,
        id=uuid4(),
        version=1,
        created_at=at,
        updated_at=at,
    )


def touch(row: Any, at: datetime) -> None:
    row.updated_at = at
    row.version += 1


async def locked(db: AsyncSession) -> AccessPolicy:
    await lock_active_admin_set(db)
    policy = await db.get(AccessPolicy, 1, populate_existing=True, with_for_update=True)
    if policy is None:
        raise Error(503)
    return policy


async def licensed(db: AsyncSession, iid: UUID, service: LicenseService | None = None) -> bool:
    row = await installation(db)
    if UUID(row.deployment_id) != iid:
        raise Error(403)
    current = service or LicenseService(db)
    try:
        claims = current.current(row)
    except LicenseError:
        return False
    return bool(claims and allows_feature(claims, state_at(claims, current.clock()), SCIM_FEATURE))


async def authenticate(
    db: AsyncSession, token: str, *, preliminary: bool = False
) -> tuple[Source, Credential]:
    lookup = (
        select(Source, Credential)
        .join(Credential, Credential.source_id == Source.id)
        .where(Credential.key_id == token.split(".")[1])
        .execution_options(populate_existing=True)
    )
    result = (await db.execute(lookup if preliminary else lookup.with_for_update())).one_or_none()
    if result is None:
        raise Error(401)
    source, cred = result
    if (
        not hmac.compare_digest(cred.digest, verifier(source, token, cred.epoch))
        or cred.revoked_at
        or not utc(cred.starts_at) <= now() < utc(cred.ends_at)
        or source.state not in ("active", "incident")
        or (cred.generation, cred.installation_id, cred.trust_version)
        != (source.generation, source.installation_id, source.trust_version)
    ):
        raise Error(401)
    return source, cred


async def audit(
    db: AsyncSession,
    operation: str,
    correlation: str,
    outcome: str,
    actor: UUID | None = None,
    **details: Any,
) -> None:
    await AuditLogger.emit(
        db,
        action="scim.directory",
        user_id=actor,
        ip_address=None,
        details=dict(operation=operation, correlation=correlation, outcome=outcome, **details),
        require_persistence=True,
        commit=False,
    )


async def record(
    db: AsyncSession,
    policy: AccessPolicy,
    source: Source,
    operation: str,
    target: UUID | None,
    fingerprint: str,
    correlation: str,
    outcome: str,
    effect: Doc,
    *,
    key_id: str | None = None,
    actor: UUID | None = None,
    op_id: str | None = None,
    losses: frozenset[UUID] = frozenset(),
    incident: tuple[int, int] | None = None,
) -> Change:
    at = now()
    source.sequence += 1
    if outcome in ("changed", "incident"):
        touch(source, at)
        policy.revision += 1
        policy.updated_at = at
    event = Change(
        **fields(source, at),
        sequence=source.sequence,
        actor_kind="human" if actor else "credential",
        actor_id=actor,
        key_id=key_id,
        generation=source.generation,
        operation=operation,
        target_id=target,
        digest=fingerprint,
        operation_id=op_id,
        revision=policy.revision,
        outcome=outcome,
        correlation=correlation,
        effect=effect,
    )
    db.add(event)
    await db.flush()
    if incident:
        db.add(
            Incident(
                **fields(source, at),
                change_id=event.id,
                reason="mass_loss",
                state="open",
                baseline=incident[0],
                threshold=incident[1],
                targets=sorted(map(str, losses)),
            )
        )
    else:
        db.add_all(
            [
                Impact(
                    **fields(source, at),
                    change_id=event.id,
                    target_id=subject,
                    kind="withdrawal",
                    prior=policy.revision - 1,
                    current=policy.revision,
                )
                for subject in losses
            ]
        )
        db.add_all(
            [
                Outbox(
                    **fields(source, at),
                    change_id=event.id,
                    subject_id=subject,
                    generation=source.generation,
                    action=CONFIRM_REDUCTION,
                    effect_version=policy.revision,
                    state="pending",
                    attempts=0,
                    next_at=at,
                )
                for subject in losses
            ]
        )
    await audit(
        db,
        operation,
        correlation,
        outcome,
        actor,
        source_id=str(source.id),
        revision=policy.revision,
        installation_id=str(source.installation_id),
        target_id=str(target) if target else None,
        actor_kind="human" if actor else "scim",
        credential_id=key_id,
        generation=str(source.generation),
        source_version=source.version,
        event_id=str(event.id),
        sequence=event.sequence,
        affected=effect.get("affected", len(losses)),
    )
    return event
