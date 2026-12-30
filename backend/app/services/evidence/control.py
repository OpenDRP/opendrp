"""Explicitly installed evidence service. The operator owns keys and endpoint pins."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select, func, insert, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.core.audit import AuditLogger, AUDIT_ALLOWED_ACTIONS
from app.core.audit_semantics import classify, result_expression
from app.core.session_policy import utc
from app.licensing.service import LicenseService
from app.licensing.policy import allows_feature, state_at
from app.licensing.verifier import LicenseError
from app.models.access import AccessPolicy
from app.models.audit import AuditLog
from app.models.evidence import Scope, Operation, Item, Bundle, Hold, Approval, now
from app.models.session_policy import FamilyAssurance
from app.services.access_policy import require_policy_admin
from app.services.access_sessions import SessionBinding
from app.services.access_portal import validate_family
from app.services.admin_invariants import lock_active_admin_set
from app.services.identity import installation
from app.services.legacy_effects import legacy_target
from app.services.session_receipts import (
    consume_receipt,
    consumed_receipt_for_work,
    receipt_still_current,
)


@dataclass(frozen=True)
class Destination:
    host: str
    address: str
    port: int
    ca_file: str
    ca: str = field(init=False, repr=False)

    def __post_init__(self):
        from pathlib import Path

        object.__setattr__(self, "ca", Path(self.ca_file).read_text(encoding="ascii"))

    def pin(self, alias: str, license_version: int) -> str:
        return digest(
            [alias, self.host, self.address, self.port, self.ca, license_version]
        )


@dataclass(frozen=True)
class Runtime:
    installation: UUID
    epoch: UUID
    signing_key: Ed25519PrivateKey = field(repr=False)
    custodian: Ed25519PublicKey
    destinations: dict[str, Destination] = field(default_factory=dict)
    previous_keys: tuple[Ed25519PublicKey, ...] = ()

    def __post_init__(self):
        if self.custodian.public_bytes_raw() in [
            k.public_bytes_raw() for k in self.trusted
        ]:
            raise ValueError("independent custodian required")

    def channel(self, pin: str | None, version: int) -> str | None:
        return next(
            (
                alias
                for alias, dest in self.destinations.items()
                if dest.pin(alias, version) == pin
            ),
            None,
        )

    @property
    def trusted(self) -> tuple[Ed25519PublicKey, ...]:
        return (self.signing_key.public_key(), *self.previous_keys)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Selector(Strict):
    start: AwareDatetime
    end: AwareDatetime
    category: str | None = Field(None, pattern=r"^[a-z_]{1,48}$")
    action: str | None = Field(None, max_length=120)
    outcome: (
        Literal[
            "success", "failed", "denied", "pending", "unknown", "cancelled", "conflict"
        ]
        | None
    ) = None
    actor: Literal["human", "system", "host", "service", "provisioning"] | None = None
    stage: (
        Literal[
            "authorized",
            "observed",
            "committed",
            "requested",
            "rejected",
            "proposed",
            "queued",
            "rendered",
            "published",
            "terminal",
            "response_started",
            "transport_written",
        ]
        | None
    ) = None
    operation: UUID | None = None
    user_id: UUID | None = None

    @model_validator(mode="after")
    def valid(self):
        if not timedelta(0) < self.end - self.start <= timedelta(days=31):
            raise ValueError("invalid interval")
        if self.action and self.action not in AUDIT_ALLOWED_ACTIONS:
            raise ValueError("invalid action")
        return self


class Command(Strict):
    kind: Literal[
        "case",
        "query",
        "download",
        "revoke",
        "hold",
        "release",
        "retention",
        "archive",
        "destination",
        "pause",
        "resume",
        "replay",
        "checkpoint",
        "reconcile",
        "segment",
    ]
    selector: Selector | None = None
    target: UUID | None = None
    destination: str | None = Field(None, pattern="^[a-z0-9_-]{1,48}$")
    category: str | None = Field(None, pattern="^[a-z_]{1,48}$")
    days: int | None = Field(None, strict=True, ge=0, le=3650)
    statement: str | None = Field(None, max_length=16384)

    @model_validator(mode="after")
    def check_shape(self):
        shape = {
            "case": ["selector"],
            "query": ["selector"],
            "hold": ["selector"],
            "release": ["target"],
            "revoke": ["target"],
            "download": ["target"],
            "segment": ["target"],
            "destination": ["destination"],
            "retention": ["category", "days"],
            "checkpoint": ["statement"],
            "reconcile": ["statement"],
            "replay": ["target"],
        }
        if set(self.model_dump(exclude_none=True)) != {
            "kind",
            *shape.get(self.kind, []),
        }:
            raise ValueError("unexpected command parameters")
        if (
            self.kind == "hold"
            and self.selector
            and any(
                (
                    self.selector.outcome,
                    self.selector.operation,
                    self.selector.user_id,
                    self.selector.action,
                    self.selector.actor,
                    self.selector.stage,
                )
            )
        ):
            raise ValueError("holds cover a full class in the specified period")
        return self


class Apply(Strict):
    preview_ref: UUID
    digest: str = Field(pattern="^[0-9a-f]{64}$")


def canonical(doc: object) -> bytes:
    return json.dumps(
        doc, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(doc: object) -> str:
    return sha256(canonical(doc)).hexdigest()


def check(condition: object, status: int = 409) -> None:
    if not condition:
        raise HTTPException(
            status,
            {
                403: "evidence_forbidden",
                404: "evidence_unavailable",
                503: "evidence_unavailable",
                422: "invalid_selection",
                429: "evidence_capacity",
            }.get(status, "preview_stale"),
        )


async def event(
    db: AsyncSession, kind: str, actor: UUID | None, ref: UUID, **fields
) -> None:
    action = {
        "preview": "evidence.preview",
        "applied": "evidence.applied",
        "view": "evidence.view",
        "download": "evidence.download",
        "sealed": "evidence.sealed",
        "reconciled": "evidence.reconciled",
        "quarantine": "evidence.quarantine",
        "failed": "evidence.failed",
    }[kind]
    await AuditLogger.emit(
        db,
        action=action,
        user_id=actor,
        ip_address=None,
        details={"target_id": str(ref), **fields},
        commit=False,
        require_persistence=True,
    )


async def locked(db: AsyncSession, rt: Runtime) -> Scope:
    s = await db.get(Scope, 1, with_for_update=True, populate_existing=True)
    if not s:
        check(UUID((await installation(db)).deployment_id) == rt.installation, 403)
        s = Scope(id=1, installation=rt.installation, epoch=rt.epoch)
        db.add(s)
        await db.flush()
    check(s.installation == rt.installation and s.epoch == rt.epoch, 503)
    return s


async def feature(db: AsyncSession, s: Scope, kind: str) -> int:
    row = await installation(db)
    return check_entitlement(db, s, kind, row)


def check_entitlement(db: AsyncSession, s: Scope, kind: str, row) -> int:
    check(UUID(row.deployment_id) == s.installation, 403)
    if kind in {"pause", "revoke", "release", "reconcile", "status", "checkpoint"}:
        return row.version
    service = LicenseService(db)
    try:
        claims = service.current(row)
    except LicenseError:
        claims = None
    names = {
        "case": ["advanced", "integrity"],
        "query": ["advanced"],
        "download": ["advanced", "integrity"],
        "segment": ["integrity", "archiving"],
        "archive": ["integrity", "archiving"],
        "hold": ["archiving"],
        "retention": ["archiving"],
    }
    check(
        claims
        and all(
            allows_feature(claims, state_at(claims, service.clock()), "audit." + k)
            for k in names.get(kind, ["siem_delivery"])
        ),
        403,
    )
    return row.version


async def authorize(db: AsyncSession, b: SessionBinding, rt: Runtime, kind: str):
    await lock_active_admin_set(db)
    policy = await db.get(AccessPolicy, 1, with_for_update=True, populate_existing=True)
    if not policy:
        raise HTTPException(503, "evidence_unavailable")
    check(b.method == "password", 403)
    user = await require_policy_admin(db, b.user_id)
    await validate_family(db, user, b)
    s = await locked(db, rt)
    check(not s.frozen or kind in {"status", "pause", "reconcile", "revoke"}, 503)
    version = await feature(db, s, kind)
    return s, policy.revision, version


def selection(query: Selector):
    stmt = select(AuditLog).where(
        AuditLog.timestamp >= query.start.astimezone(timezone.utc),
        AuditLog.timestamp < query.end.astimezone(timezone.utc),
    )
    for column, value in (
        (AuditLog.action, query.action),
        (AuditLog.operation_id, query.operation),
        (AuditLog.user_id, query.user_id),
        (AuditLog.stage, query.stage),
        (AuditLog.actor_kind, query.actor),
    ):
        if value is not None:
            stmt = stmt.where(column == value)
    if query.user_id is not None:
        stmt = stmt.where(AuditLog.actor_kind == "human")
    if query.category:
        stmt = stmt.where(AuditLog.event_class == query.category)
    if query.outcome:
        stmt = stmt.where(result_expression() == query.outcome)
    return stmt.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(10001)


def public_row(row: AuditLog, alias) -> dict:
    fields = row.context if isinstance(row.context, dict) else {}
    from app.core.audit_semantics import BASIS, KNOWN_RESULTS, KNOWN_STAGES
    from app.core.audit import AUDIT_ALLOWED_ACTIONS

    references = {}
    for key in (
        "target_id",
        "job_id",
        "grant_id",
        "subject_id",
        "report_id",
        "source_id",
        "period_id",
        "assignment_id",
        "event_id",
        "family_id",
        "credential_id",
        "review_id",
        "user_id",
        "session_id",
        "attempt",
        "identity_link_id",
        "link_id",
        "refresh_family_id",
        "recipient_id",
        "generation",
        "reviewer",
        "decision",
    ):
        if isinstance(fields.get(key), str):
            try:
                references[key] = alias(UUID(str(fields[key])))
            except ValueError:
                continue
    boundaries = {}
    for stamp in ("proof_until", "effective_at", "transition_end"):
        if isinstance(fields.get(stamp), str):
            try:
                at = datetime.fromisoformat(fields[stamp])
                if at.tzinfo:
                    boundaries[stamp] = at.astimezone(timezone.utc).isoformat()
            except (ValueError, OverflowError):
                continue
    return dict(
        event=alias(row.id),
        boundaries=boundaries,
        occurred_at=utc(row.timestamp).isoformat(),
        recorded_at=utc(row.recorded_at).isoformat() if row.recorded_at else None,
        actor_kind=row.actor_kind
        if row.actor_kind in {"human", "host", "service", "system", "provisioning"}
        else "unknown",
        actor=alias(row.user_id),
        operation=alias(row.operation_id),
        cause=alias(row.cause_id),
        action=row.action if row.action in AUDIT_ALLOWED_ACTIONS else "unknown",
        stage=row.stage if row.stage in KNOWN_STAGES else "unattributed",
        outcome=row.outcome
        if row.outcome in KNOWN_RESULTS
        else classify(row.action, row.details or {}),
        references=references,
        basis={
            k: v
            for k, v in fields.items()
            if k in BASIS and isinstance(v, str) and v in BASIS[k]
        },
        revisions={
            k: v
            for k, v in fields.items()
            if type(v) is int
            and k
            in {
                "revision",
                "previous_revision",
                "sequence",
                "generation",
                "credential_epoch",
                "source_version",
                "profile_version",
                "version",
                "previous_version",
                "family_count",
                "families_revoked",
                "transition_families_revoked",
                "affected",
                "policy_revision",
                "access_version",
                "assurance_version",
            }
        },
        coverage="unattributed"
        if not row.envelope_version
        else "mandatory"
        if fields.get("mandatory")
        else "sampled" if row.action == "authz.denied" else "optional",
    )


async def snapshot(db: AsyncSession, cmd: Command) -> tuple[list, dict]:
    if cmd.kind == "hold" and cmd.selector:
        from app.models.evidence import Disposal

        stmt = (
            select(func.count())
            .select_from(AuditLog)
            .where(
                held(
                    Hold(
                        start=cmd.selector.start,
                        end=cmd.selector.end,
                        category=cmd.selector.category,
                    )
                )
            )
        )
        previous = await db.scalar(
            select(func.count())
            .select_from(Disposal)
            .where(Disposal.cutoff > cmd.selector.start)
        )
        return [], {"count": await db.scalar(stmt), "prior_purges": previous}
    if cmd.selector:
        rows = list(await db.scalars(selection(cmd.selector)))
        check(len(rows) <= 10000, 422)
        return rows, {
            "count": len(rows),
            "content": digest([public_row(row, str) for row in rows]),
        }
    if cmd.kind == "release":
        hold = await db.get(
            Hold, cmd.target, populate_existing=True, with_for_update=True
        )
        if not hold or hold.released:
            raise HTTPException(404, "evidence_unavailable")
        count = await db.scalar(
            select(func.count()).select_from(AuditLog).where(held(hold))
        )
        return [], {"version": hold.version, "count": count}
    return [], {}


def held(h: Hold):
    from sqlalchemy import and_, or_

    period = and_(AuditLog.timestamp >= h.start, AuditLog.timestamp < h.end)
    if h.category:
        return and_(
            period,
            or_(AuditLog.event_class == h.category, AuditLog.event_class.is_(None)),
        )
    return period


async def register_items(db: AsyncSession, ref: UUID, ids: list[UUID]) -> None:
    # Bind a single typed array rather than one command per snapshot member.
    await db.execute(
        text(
            "INSERT INTO audit_case_items (operation,event,ordinal) "
            "SELECT :op,id,n-1 FROM unnest(CAST(:ids AS uuid[])) WITH ORDINALITY AS t(id,n)"
        ),
        {"op": ref, "ids": ids},
    )


async def preview(
    db: AsyncSession, b: SessionBinding, rt: Runtime, cmd: Command
) -> dict:
    s, rev, ver = await authorize(db, b, rt, cmd.kind)
    if cmd.selector and cmd.kind in {"case", "query", "hold"}:
        check(cmd.selector.end <= now(), 422)
    rows, impact = await snapshot(db, cmd)
    if cmd.kind == "destination":
        check(cmd.destination in rt.destinations, 422)
        name = cmd.destination or ""
        impact["pin"] = rt.destinations[name].pin(name, ver)
    if cmd.kind in {"download", "revoke", "segment"}:
        item = await db.get(Bundle, cmd.target)
        check(
            item
            and item.epoch == s.epoch
            and (
                (cmd.kind == "segment" and item.number is not None)
                or (
                    cmd.kind != "segment"
                    and item.number is None
                    and item.owner == b.user_id
                )
            ),
            404,
        )
    ref = uuid4()
    body = cmd.model_dump(mode="json", exclude_none=True)
    challenge = digest(
        [
            "evidence.v1",
            ref.hex,
            s.epoch.hex,
            s.revision,
            rev,
            ver,
            b.family_id.hex,
            body,
            impact,
        ]
    )
    expires = min(
        now() + timedelta(minutes=5), datetime.fromtimestamp(b.expires, timezone.utc)
    )
    check(expires > now(), 403)
    intent = Operation(
        id=ref,
        epoch=s.epoch,
        actor=b.user_id,
        family=b.family_id,
        policy=rev,
        license_version=ver,
        access_version=b.version,
        revision=s.revision,
        digest=challenge,
        command=body,
        state="preview",
        expires=expires,
        result=impact,
    )
    db.add(intent)
    await db.flush()
    if (
        rows
        and cmd.kind in {"query", "case"}
        and db.get_bind().dialect.name == "postgresql"
    ):
        await register_items(db, ref, [row.id for row in rows])
    elif rows and cmd.kind in {"query", "case"}:
        await db.execute(
            insert(Item),
            [
                dict(operation=ref, event=row.id, ordinal=i)
                for i, row in enumerate(rows)
            ],
        )
    await validate_family(db, await require_policy_admin(db, b.user_id), b)
    check(await feature(db, s, cmd.kind) == ver and expires > now(), 403)
    await event(db, "preview", b.user_id, ref, operation=cmd.kind, revision=s.revision)
    await db.commit()
    return dict(
        preview_ref=ref,
        digest=challenge,
        count=impact.get("count", 0),
        prior_purges=impact.get("prior_purges"),
        revision=rev,
        expires_at=expires,
    )


async def live_proof(db: AsyncSession, op: Operation, rt: Runtime) -> FamilyAssurance:
    row = await db.get(
        FamilyAssurance, op.family, populate_existing=True, with_for_update=True
    )
    t = now()
    if not row or not row.verified_at:
        raise HTTPException(403, "reauthentication_required")
    check(
        row.installation_id == rt.installation
        and row.access_version == op.access_version
        and row.factor in {"local_totp", "verified_idp"}
        and utc(row.verified_at) <= t < utc(row.verified_at) + timedelta(minutes=5)
        and (not row.valid_until or t < utc(row.valid_until)),
        403,
    )
    return row


async def confirm_previous(db: AsyncSession, op: Operation, rt: Runtime) -> None:
    row = await live_proof(db, op, rt)
    await consumed_receipt_for_work(
        db,
        row=row,
        user_id=op.actor,
        purpose="policy",
        target_hash=legacy_target(op.digest),
        revision=op.policy,
        receipt_hash=op.proof_ref or "",
        at=now(),
    )
    check(now() < utc(op.expires), 403)


async def change_control(
    db: AsyncSession, s: Scope, rt: Runtime, cmd: Command, op: Operation
) -> str:
    from app.models.evidence import Delivery
    from app.core.config import settings

    kind = cmd.kind
    if kind == "hold" and cmd.selector:
        db.add(
            Hold(
                id=op.id,
                category=cmd.selector.category,
                start=cmd.selector.start,
                end=cmd.selector.end,
            )
        )
    elif kind == "release":
        hold = await db.get(Hold, cmd.target, with_for_update=True)
        if not hold or hold.released:
            raise HTTPException(409, "hold_changed")
        first = await db.scalar(
            select(Operation)
            .join(Approval, Approval.intent == Operation.id)
            .where(Approval.hold_id == hold.id, Approval.version == hold.version)
        )
        if first and utc(first.expires) <= now():
            hold.version += 1
            first = None
        if first:
            check(
                first.actor != op.actor
                and first.epoch == s.epoch
                and first.policy == op.policy
                and first.license_version == op.license_version
                and first.result == op.result
            )
            user = await require_policy_admin(db, first.actor)
            assurance = await live_proof(db, first, rt)
            await validate_family(
                db,
                user,
                SessionBinding(
                    first.actor,
                    first.family,
                    first.access_version,
                    assurance.method,
                    int(utc(first.expires).timestamp()),
                ),
            )
            await confirm_previous(db, first, rt)
            hold.released = True
        db.add(
            Approval(
                hold_id=hold.id, version=hold.version, actor=op.actor, intent=op.id
            )
        )
        if not first:
            return "second_admin_required"
    elif kind == "retention" and cmd.category and cmd.days is not None:
        floor = s.periods.get(cmd.category, settings.AUDIT_RETENTION_DAYS)
        check(
            cmd.days == 0
            or (
                floor > 0
                and settings.AUDIT_RETENTION_DAYS > 0
                and cmd.days >= max(floor, settings.AUDIT_RETENTION_DAYS)
            ),
            422,
        )
        s.periods = {**s.periods, cmd.category: cmd.days}
    elif kind == "revoke":
        bundle = await db.get(Bundle, cmd.target, with_for_update=True)
        if not bundle or bundle.owner != op.actor or bundle.epoch != op.epoch:
            raise HTTPException(404, "evidence_unavailable")
        bundle.state = "revoked"
    elif kind == "archive":
        s.archive = True
    elif kind == "pause":
        s.paused = True
    elif kind == "destination":
        check(cmd.destination in rt.destinations, 422)
        if s.destination:
            from app.services.evidence.delivery import usage, LIMIT, BYTES

            n, size = await usage(db)
            check(max(n / LIMIT, size / BYTES) < 0.90, 429)
            if n:
                s.gap = s.gap or s.since or now()
        s.destination = op.result["pin"]
        s.paused = True
        s.generation += 1
        s.since = now()
    elif kind == "resume":
        version = await feature(db, s, "resume")
        check(rt.channel(s.destination, version) and not s.frozen)
        s.paused = False
    elif kind == "replay":
        from app.services.evidence.delivery import usage, LIMIT, BYTES

        n, total = await usage(db)
        check(max(n / LIMIT, total / BYTES) < 0.9, 429)
        row = await db.get(
            Delivery, (s.epoch, s.generation, cmd.target), with_for_update=True
        )
        if not row or row.state != "dead" or s.paused:
            raise HTTPException(409, "not_replayable")
        row.state = "pending"
        row.available = now()
        row.tries = 0
    elif kind in {"checkpoint", "reconcile"}:
        from app.services.evidence.archive import accept

        await accept(db, s, rt, cmd)
    else:
        raise HTTPException(422, "invalid_command")
    s.revision += 1
    return "applied"


async def apply(
    db: AsyncSession,
    b: SessionBinding,
    rt: Runtime,
    body: Apply,
    token: str | None,
    *,
    expected: str,
) -> dict | bytes:
    from app.services.evidence.packages import verify

    await lock_active_admin_set(db)
    op = await db.get(
        Operation, body.preview_ref, with_for_update=True, populate_existing=True
    )
    if not op or op.actor != b.user_id or op.family != b.family_id:
        raise HTTPException(404, "evidence_unavailable")
    cmd = Command.model_validate(op.command)
    kind = cmd.kind
    route = (
        kind
        if kind in {"case", "query", "revoke", "download", "segment", "reconcile"}
        else "control"
    )
    check(route == expected and op.digest == body.digest, 409)
    s, rev, ver = await authorize(db, b, rt, kind)
    check(
        op.epoch == s.epoch
        and op.access_version == b.version
        and op.policy == rev
        and op.license_version == ver
    )
    if op.state != "preview":
        check(kind not in {"download", "segment"})
        return {"id": op.id, "state": op.state, "replay": True}
    check(s.revision == op.revision and utc(op.expires) > now())
    rows, impact = await snapshot(db, cmd)
    if kind == "destination":
        name = cmd.destination or ""
        check(name in rt.destinations)
        impact["pin"] = rt.destinations[name].pin(name, ver)
    check(
        impact == op.result
        and digest(
            [
                "evidence.v1",
                op.id.hex,
                s.epoch.hex,
                s.revision,
                rev,
                ver,
                b.family_id.hex,
                op.command,
                impact,
            ]
        )
        == op.digest
    )
    proof = await live_proof(db, op, rt)
    receipt = await consume_receipt(
        db,
        row=proof,
        user_id=b.user_id,
        purpose="policy",
        target_hash=legacy_target(op.digest),
        revision=rev,
        token=token,
        at=now(),
    )
    op.proof_ref = receipt.receipt_hash
    op.expires = min(utc(op.expires), utc(receipt.expires_at))
    payload = None
    if kind in {"case", "query"}:
        op.state = "queued" if kind == "case" else "ready"
    elif kind in {"download", "segment"}:
        bundle = await db.get(
            Bundle, cmd.target, with_for_update=True, populate_existing=True
        )
        is_segment = kind == "segment"
        if (
            not bundle
            or not bundle.content
            or bundle.epoch != s.epoch
            or bundle.state not in {"ready", "sealed"}
        ):
            raise HTTPException(404, "evidence_unavailable")
        check(
            (is_segment and bundle.number is not None)
            or (
                not is_segment
                and bundle.number is None
                and bundle.owner == b.user_id
                and bundle.expires
                and utc(bundle.expires) > now()
            ),
            403,
        )
        manifest = verify(bundle.content, rt.trusted)
        check(
            manifest["bundle"] == str(bundle.id)
            and manifest["epoch"] == str(s.epoch)
            and manifest["installation"] == str(rt.installation)
            and sha256(bundle.content).hexdigest() == bundle.digest
        )
        payload = bundle.content
        op.state = "response_authorized"
    else:
        op.state = await change_control(db, s, rt, cmd, op)
    await event(
        db,
        "download" if payload else "applied",
        op.actor,
        op.id,
        operation=kind,
        result=op.state,
        revision=s.revision,
        policy_revision=rev,
    )
    await validate_family(db, await require_policy_admin(db, op.actor), b)
    check(
        await feature(db, s, kind) == ver
        and receipt_still_current(receipt, proof, now())
        and utc(op.expires) > now(),
        403,
    )
    result = {"id": op.id, "state": op.state}
    await db.commit()
    return payload if payload else result


async def page(
    db: AsyncSession, b: SessionBinding, rt: Runtime, ref: UUID, cursor: UUID | None
) -> dict:
    s, rev, ver = await authorize(db, b, rt, "query")
    op = await db.get(Operation, ref)
    if not op or (op.epoch, op.actor, op.family) != (s.epoch, b.user_id, b.family_id):
        raise HTTPException(404, "evidence_unavailable")
    check(
        op.command["kind"] == "query"
        and op.state == "ready"
        and op.policy == rev
        and s.revision == op.revision
        and op.license_version == ver
    )
    await confirm_previous(db, op, rt)
    start = 0
    if cursor:
        item = await db.get(Item, (ref, cursor))
        if not item:
            raise HTTPException(404, "evidence_unavailable")
        start = item.ordinal
    rows = list(
        await db.scalars(
            select(AuditLog)
            .join(Item, Item.event == AuditLog.id)
            .where(Item.operation == ref, Item.ordinal >= start)
            .order_by(Item.ordinal)
            .limit(101)
        )
    )
    check(len(rows) == min(101, op.result["count"] - start))
    await validate_family(db, await require_policy_admin(db, b.user_id), b)
    check(await feature(db, s, "query") == ver, 403)
    await confirm_previous(db, op, rt)
    await event(db, "view", op.actor, op.id, count=min(len(rows), 100))
    await db.commit()
    return {
        "rows": [
            public_row(i, lambda val: str(val) if val else None) for i in rows[:100]
        ],
        "next": rows[100].id if len(rows) > 100 else None,
    }


async def status(db: AsyncSession, b: SessionBinding, rt: Runtime) -> dict:
    from app.models.evidence import Delivery

    s, rev, current_ver = await authorize(db, b, rt, "status")
    last_external = await db.scalar(
        select(func.max(Bundle.created)).where(
            Bundle.epoch == s.epoch, Bundle.state == "verified_external"
        )
    )
    holds = list(
        await db.scalars(select(Hold).where(Hold.released.is_(False)).limit(101))
    )
    bundles = list(
        await db.scalars(
            select(Bundle)
            .options(defer(Bundle.content))
            .where(
                Bundle.epoch == s.epoch,
                (Bundle.owner == b.user_id) | (Bundle.number.is_not(None)),
            )
            .order_by(Bundle.created.desc())
            .limit(50)
        )
    )
    queue = (
        await db.execute(
            select(Delivery.state, func.count(), func.min(Delivery.available))
            .where(Delivery.generation == s.generation, Delivery.epoch == s.epoch)
            .group_by(Delivery.state)
        )
    ).all()
    from app.services.evidence.delivery import usage, LIMIT, BYTES

    count, size = await usage(db)
    ratio = max(count / LIMIT, size / BYTES)
    actions = (
        ["status", "revoke", "pause", "reconcile"]
        if s.frozen
        else ["status", "revoke", "pause", "release", "checkpoint"]
    )
    if not s.frozen:
        license_row = await installation(db)
        for action in (
            "query",
            "case",
            "download",
            "archive",
            "segment",
            "retention",
            "hold",
            "destination",
            "resume",
            "replay",
        ):
            try:
                check_entitlement(db, s, action, license_row)
                actions.append(action)
            except HTTPException as exc:
                if exc.status_code != 403:
                    raise
    failed = await db.scalars(
        select(Delivery)
        .where(
            Delivery.epoch == s.epoch,
            Delivery.generation == s.generation,
            Delivery.reason.is_not(None),
        )
        .order_by(Delivery.available)
        .limit(25)
    )
    from app.core.authorization_audit import sampling_status

    data = dict(
        sampling_this_process=sampling_status(),
        actions=actions,
        usage={
            "bytes": size,
            "count": count,
            "warning": ratio >= 0.7,
            "restricted": ratio >= 0.9,
        },
        failures=[
            dict(id=i.event, reason=i.reason, tries=i.tries, state=i.state)
            for i in failed
        ],
        revision=s.revision,
        policy_revision=rev,
        frozen=s.frozen,
        archiving=s.archive,
        holds=[
            dict(
                id=h.id,
                category=h.category,
                start=h.start,
                end=h.end,
                version=h.version,
            )
            for h in holds[:100]
        ],
        more_holds=len(holds) > 100,
        periods=s.periods,
        checkpoint=s.checkpoint,
        last_external_segment_created=last_external,
        number=s.number,
        bundles=[
            dict(id=v.id, state=v.state, number=v.number, expires=v.expires)
            for v in bundles
        ],
        destinations=sorted(rt.destinations),
        destination=rt.channel(s.destination, current_ver),
        paused=s.paused,
        gap=s.gap,
        queue=[dict(state=a, count=c, since=d) for a, c, d in queue],
        generation=s.generation,
    )
    await event(db, "view", b.user_id, s.epoch)
    await db.commit()
    return data
