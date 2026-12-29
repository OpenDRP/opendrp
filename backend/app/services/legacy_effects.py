"""Closed-composition boundaries for global human accounts.

Route metadata never grants access. The existing capability, feature and
object checks still run. Only a server-generated opaque challenge crosses
the HTTP boundary; neither the request nor its credentials enter the audit.
"""
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from typing import AsyncIterator
from uuid import UUID

from fastapi import HTTPException, Request
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import decide_legacy, legacy_subject
from app.core.audit import AuditLogger
from app.core.config import settings
from app.core.exceptions import ForbiddenException
from app.core.mfa_policy import mfa_required_by_policy
from app.core.session_policy import utc
from app.models.access import AccessPolicy
from app.models.session_policy import SessionPolicy
from app.models.user import User
from app.services.access_sessions import SessionBinding, lock_effect_family
from app.services.admin_invariants import lock_active_admin_set
from app.services.family_assurance import lock_policy_read, require_runtime
from app.services.session_policies import matching_selectors
from app.services.session_policy_routes import GLOBAL_OPERATIONS, LegacyRule
from app.services.session_receipts import (
    consume_receipt, consumed_receipt_for_work, request_digest, selected_operations,
)


def legacy_target(challenge: str) -> str:
    # Separate namespace from typed managed confirmations, even for identical purposes.
    return request_digest("global.http.v1", {"challenge": challenge})


def operation_key(request: Request) -> tuple[str, str]:
    path = request.url.path.removeprefix("/api/v1")
    # FastAPI lazy routers may expose only the last part of a template.
    # Match all server-parsed parameters, including aliases and repeated values.
    for method, template in GLOBAL_OPERATIONS:
        if (method == request.method and set(re.findall(r"{(\w+)}", template)) == set(request.path_params)
                and template.format_map(request.path_params) == path):
            return method, template
    return request.method, path


async def _body(request: Request) -> bytes:
    # The license and branding endpoints consume a bounded stream themselves.
    # Preserve the limit and replay the same bytes through Starlette's body cache.
    if request.url.path in {"/api/v1/license", "/api/v1/license/preview", "/api/v1/reports/branding"}:
        from app.schemas.report_branding import MAX_BRANDING_BODY
        from app.api.v1.routers.licensing import MAX_BODY_BYTES

        maximum = MAX_BRANDING_BODY if request.url.path.endswith("/branding") else MAX_BODY_BYTES
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > maximum:
                raise HTTPException(413, "request_too_large")
            data.extend(chunk)
        request._body = bytes(data)
    return await request.body()


async def _challenge(request: Request, binding: SessionBinding, revision: int, purpose: str) -> str:
    parts = ["global.http.v1", str(binding.family_id), binding.version, revision, purpose,
             request.method, request.url.path, request.scope["query_string"].hex(),
             request.headers.get("content-type", ""), request.headers.get("if-match", ""),
             hashlib.sha256(await _body(request)).hexdigest()]
    return hmac.new(settings.JWT_SECRET_KEY.encode(), json.dumps(parts).encode(), "sha256").hexdigest()


async def _locked(db: AsyncSession, binding: SessionBinding, rule: LegacyRule, *, write: bool):
    if write:
        await lock_active_admin_set(db)
    else:
        await lock_policy_read(db)
    actor = await db.get(User, binding.user_id, populate_existing=True, with_for_update=True)
    if (actor is None or not decide_legacy(legacy_subject(actor), rule.capability).allowed
            or actor.must_enrol_mfa or actor.must_change_password
            or mfa_required_by_policy(actor.role, actor.totp_enabled_at)):
        raise ForbiddenException("access_session_inactive")
    family, _ = await lock_effect_family(db, actor, binding, managed_only=False)
    policy = await db.get(AccessPolicy, 1, populate_existing=True)
    if policy is None:
        raise ForbiddenException("access_policy_unavailable")
    now = datetime.now(timezone.utc)
    result = await require_runtime(db, actor, family.family_id, binding.method, now, locked_family=family)
    return actor, policy.revision, result


@asynccontextmanager
async def authorize_legacy(
    request: Request, db: AsyncSession, binding: SessionBinding, key: tuple[str, str],
) -> AsyncIterator[None]:
    rule = GLOBAL_OPERATIONS[key]
    write = rule.kind in ("interactive", "dispatch")
    actor, revision, result = await _locked(db, binding, rule, write=write)
    if result is None:
        # A request admitted during transition can block past its hard cutoff.
        # No evidence may be inferred for that family from the prior admission.
        deadline = datetime.fromtimestamp(binding.expires, timezone.utc)
        for end in await db.scalars(select(SessionPolicy.transition_end).where(
            matching_selectors(actor), SessionPolicy.phase.in_(("scheduled", "enforced")),
        )):
            deadline = min(deadline, utc(end))

        def check_transition(*args) -> None:
            if datetime.now(timezone.utc) >= deadline:
                raise ForbiddenException("session_policy_transition_required")

        event.listen(db.sync_session, "before_commit", check_transition)
        event.listen(db.sync_session, "after_flush_postexec", check_transition)
        try:
            check_transition()
            yield
            check_transition()
        finally:
            event.remove(db.sync_session, "before_commit", check_transition)
            event.remove(db.sync_session, "after_flush_postexec", check_transition)
        return
    decision, row = result
    if row is None:
        raise ForbiddenException("access_session_inactive")
    purpose = next((p for p in rule.purposes if selected_operations(row, frozenset({p}))), None)
    operation = " ".join(key)
    deadline = min(decision.idle_until, decision.absolute_until,
                   datetime.fromtimestamp(binding.expires, timezone.utc))
    if row.valid_until is not None:
        deadline = min(deadline, utc(row.valid_until))
    # A transaction lock does not stop time. Abort at a scheduled tightening,
    # even if the background scheduler never ran.
    now = datetime.now(timezone.utc)
    for start, end in await db.execute(select(SessionPolicy.effective_at, SessionPolicy.transition_end).where(
        SessionPolicy.installation_id == row.installation_id, matching_selectors(actor),
        SessionPolicy.phase.in_(("scheduled", "enforced")), SessionPolicy.transition_end > now,
    )):
        deadline = min(deadline, utc(start) if utc(start) > now else utc(end))
    target = None
    receipt = None
    if purpose:
        challenge = await _challenge(request, binding, revision, purpose)
        token = request.headers.get("X-Reauthentication-Receipt")
        if not token:
            raise ForbiddenException({"code": "reauthentication_required", "operation": operation,
                                      "purpose": purpose, "challenge": challenge})
        target = legacy_target(challenge)
        receipt = await consume_receipt(db, row=row, user_id=actor.id, purpose=purpose,
                                        target_hash=target, revision=revision, token=token,
                                        at=datetime.now(timezone.utc))
        deadline = min(deadline, utc(receipt.expires_at))
    if write:
        db.info["legacy_authority"] = {
            "user": str(actor.id), "family": str(binding.family_id), "version": binding.version,
            "method": binding.method, "expires": binding.expires, "installation": str(row.installation_id),
            "revision": revision, "operation": operation, "deadline": deadline.isoformat(),
            "purpose": purpose, "target": target, "receipt": receipt.receipt_hash if receipt else None,
        }
    if rule.kind != "passive":
        await AuditLogger.emit(db, action="access.use", user_id=actor.id, ip_address=None,
                               details={"operation": operation, "revision": revision, "purpose": purpose,
                                        "installation_id": str(row.installation_id), "result": "authorized"},
                               require_persistence=True, commit=False)
    if rule.kind == "interactive":
        row.last_activity = datetime.now(timezone.utc)
    transaction = db.sync_session.get_transaction()

    invalidated = False

    def after_rollback(session, previous) -> None:
        # An endpoint may catch a database error and try to commit again.
        # A root rollback also rolled back its receipt and mandatory audit.
        nonlocal invalidated
        if previous is transaction:
            invalidated = True

    def before_commit(session, *args) -> None:
        if invalidated:
            raise ForbiddenException("session_effect_rolled_back")
        if datetime.now(timezone.utc) >= deadline:
            raise ForbiddenException("session_effect_expired")

    # Several global handlers own the effect commit. Keep their writes, the
    # audit and the reservation together; also check time after waiting for SQL.
    event.listen(db.sync_session, "after_soft_rollback", after_rollback)
    event.listen(db.sync_session, "before_commit", before_commit)
    event.listen(db.sync_session, "after_flush_postexec", before_commit)
    try:
        before_commit(db.sync_session)
        if rule.kind == "dispatch":
            # Sending is irreversible. Persist admission before making an external call.
            await db.commit()
        yield
        before_commit(db.sync_session)
        if db.sync_session.get_transaction() is transaction:
            await db.commit()
        if not write or rule.kind == "dispatch":
            _, actual_revision, current = await _locked(db, binding, rule, write=False)
            if (revision != actual_revision or current is None or current[1] is None
                    or (receipt is not None and receipt.assurance_version != current[1].version)):
                raise ForbiddenException("access_session_inactive")
            before_commit(db.sync_session)
    finally:
        event.remove(db.sync_session, "after_soft_rollback", after_rollback)
        event.remove(db.sync_session, "before_commit", before_commit)
        event.remove(db.sync_session, "after_flush_postexec", before_commit)
        db.info.pop("legacy_authority", None)


async def verify_work(db: AsyncSession, authority: dict | None, owner: UUID | None) -> None:
    """Never reconstruct a human authorization from a broker payload."""
    if authority is None:
        return
    key = tuple(authority["operation"].split(" ", 1))
    rule = GLOBAL_OPERATIONS.get((key[0], key[1]))
    if rule is None or owner is None or str(owner) != authority["user"]:
        raise ForbiddenException("job_authority_invalid")
    binding = SessionBinding(owner, UUID(authority["family"]), authority["version"],
                             authority["method"], authority["expires"])
    _, revision, result = await _locked(db, binding, rule, write=False)
    row = result[1] if result else None
    if (row is None or revision != authority["revision"] or str(row.installation_id) != authority["installation"]
            or datetime.now(timezone.utc) >= datetime.fromisoformat(authority["deadline"])):
        raise ForbiddenException("job_authority_expired")
    if selected_operations(row, frozenset(rule.purposes)) or authority["purpose"]:
        if not authority["purpose"] or not authority["receipt"]:
            raise ForbiddenException("job_authority_invalid")
        await consumed_receipt_for_work(
            db, row=row, user_id=owner, purpose=authority["purpose"], target_hash=authority["target"],
            revision=revision, receipt_hash=authority["receipt"], at=datetime.now(timezone.utc),
        )
