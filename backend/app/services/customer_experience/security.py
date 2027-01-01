"""One local transaction for authorization, audit and the resulting effect."""

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID
from typing import Callable, Literal

from sqlalchemy import select, update, bindparam
from app.models.access import AccessPolicy
from app.models.evidence import Scope
from app.models.installation_license import InstallationLicense
from app.models.operations import State as OpsState
from app.services.access_sessions import lock_effect_family, require_effect_subject
from app.services.family_assurance import lock_policy_read, require_runtime
from app.licensing.policy import ACCESS_FEATURES
from app.core.audit import AuditLogger, AUDIT_ALLOWED_ACTIONS
from app.core.config import settings
from app.core.session_policy import utc
from app.licensing.policy import allows_feature, state_at, MF_FEATURES
from app.models import customer as c, mssp as m
from app.models.evidence import now
from app.models.session_policy import (
    FamilyAssurance,
    SessionProofReceipt,
    SessionPolicy,
)
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.mssp import security as mf
from app.services.mssp.dto import Host, require
from app.services.operations.security import open_gate, Gate
from app.services.session_receipts import request_digest
from app.services.session_policies import ensure_policy_recovery


@dataclass(frozen=True)
class Observation:
    installation: UUID
    link: UUID
    epoch: int
    state: Literal["active", "grace", "invalid", "expired", "unavailable"]
    as_of: datetime
    expires: datetime
    connected: bool


@dataclass(frozen=True)
class Workspace:
    host: Host
    # Trusted local inventory. Never perform network I/O inside a transaction.
    observe: Callable[[], Observation]
    witness: Callable | None = None

    def check(self):
        require(
            settings.APP_ENV in ("test", "integration")
            and not settings.DEMO_MODE
            and self.host.mode == "customer",
            503,
        )
        mf.fence(self.host)
        p = self.host.peers[0]
        x = self.observe()
        require(
            x.installation == p.installation
            and x.link == p.link
            and x.epoch == p.epoch
            and utc(x.as_of) <= now() < utc(x.expires)
            and x.state in ("active", "grace"),
            403,
        )
        return x


def eligibility(local, peer, online, expansion=False, history=False):
    if local not in ("active", "grace") or peer not in ("active", "grace"):
        return False
    if expansion:
        return online and local == peer == "active"
    return online or history


async def audit(db, kind, actor, ref, op, revision=None):
    operation = {
        "control": "customer.control",
        "view": "customer.view",
        "denied": "customer.denied",
        "support": "customer.support",
        "delivery": "customer.delivery",
        "recovery": "customer.recovery",
    }.get(kind)
    require(operation and operation in AUDIT_ALLOWED_ACTIONS, 503)
    await AuditLogger.emit(
        db,
        action=operation,
        user_id=actor,
        ip_address=None,
        details={
            "operation": op,
            "target_id": str(ref),
            "revision": revision,
            "result": "denied" if kind == "denied" else "allowed",
        },
        require_persistence=True,
        commit=False,
    )


def valid_member(m, u, at):
    return bool(
        m
        and u
        and m.person == u.id
        and u.is_active
        and not u.mf_only
        and (m.kind == "member") == u.cx_only
        and m.employment == u.access_version
        and not m.revoked
        and utc(m.starts) <= at < utc(m.ends)
        and not u.must_change_password
        and not u.must_enrol_mfa
    )


@dataclass
class Context:
    g: Gate
    workspace: Workspace
    state: c.State
    period: c.Period | None
    observation: Observation | None
    member: c.Member | None
    package: c.Package | None
    safety: bool

    @property
    def db(self):
        return self.g.db

    @property
    def actor(self):
        return self.g.actor

    def target(self, op, body):
        return request_digest(
            "cx." + op,
            dict(
                context=self.g.context(),
                epoch=self.state.epoch,
                revision=self.state.revision,
                period=str(self.period.id if self.period else None),
                body=body,
            ),
        )

    async def finish(self, kind, ref, op):
        if not self.safety:
            require(self.workspace.check() == self.observation, 409)
        await audit(self.db, kind, self.actor.id, ref, op, self.state.revision)
        if not self.safety:
            require(self.workspace.check() == self.observation, 409)
        await self.g.finish()


async def enter(
    db,
    b,
    workspace,
    *,
    admin=False,
    safety=False,
    expansion=False,
    history=False,
    setup=False,
):
    host = workspace.host
    require(
        host.mode == "customer"
        and settings.APP_ENV in ("test", "integration")
        and (admin or not (safety or setup)),
        403,
    )
    g = await open_gate(
        db,
        b,
        host.evidence,
        control=admin,
        safety=safety,
        load_teams=False,
        actions=(),
        customer=not admin,
    )
    require(not g.actor.mf_only and not (admin and g.actor.cx_only), 403)
    proof = await mf.mfa(db, b, host)
    for deadline in (proof.absolute_until, proof.valid_until):
        if deadline:
            g.deadlines.add(utc(deadline))
    _, _, end = await mf.license_state(
        db, host, expansion=expansion, safety=safety, locked_row=g.locked_license
    )
    runtime = await mf.runtime(db, host, safety=safety)
    observation = None
    if not safety:
        observation = workspace.check()
        svc = mf.LicenseService(db)
        claims = svc.current(g.locked_license)
        state = state_at(claims, svc.clock())
        require(
            allows_feature(claims, state, "mssp.customer_portal", MF_FEATURES)
            and eligibility(
                state, observation.state, observation.connected, expansion, history
            ),
            403,
        )
        # The MF runtime is locked before the active link and its pin. Both
        # are local to X. Provider slot accounting remains on P.
        record = (
            await db.execute(
                select(m.Link, m.Peer)
                .join(m.Peer, m.Peer.link == m.Link.id)
                .where(
                    m.Link.id == observation.link,
                    m.Link.status == "connected",
                    m.Link.installation == runtime.deployment,
                    m.Link.epoch == observation.epoch,
                    m.Peer.epoch == m.Link.epoch,
                    m.Peer.status == "active",
                    m.Peer.pin == host.peer(observation.link).pin,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).one_or_none()
        require(record, 403)
        link, active = record
        peer = mf.check_peer(host, link)
        require(now() < utc(active.until), 403)
        g.deadlines.update(
            [utc(end), utc(observation.expires), utc(active.until), utc(peer.until)]
        )
        if expansion:
            g.deadlines.add(utc(claims.end))
    st = await db.get(c.State, 1, populate_existing=True, with_for_update=True)
    if st is None and setup and not safety:
        st = c.State(
            singleton=1,
            installation=runtime.deployment,
            incarnation=runtime.incarnation,
            epoch=runtime.epoch,
            revision=1,
            frozen=False,
            journal_high=0,
        )
        db.add(st)
        await db.flush()
    if st is None and setup and safety:
        st = c.State(
            singleton=1,
            installation=runtime.deployment,
            incarnation=runtime.incarnation,
            epoch=runtime.epoch,
            revision=1,
            frozen=True,
            journal_high=0,
        )
    require(
        st
        and st.installation == runtime.deployment
        and (
            safety
            or (
                not st.frozen
                and st.epoch == runtime.epoch
                and st.incarnation == runtime.incarnation
            )
        ),
        403,
    )
    if not admin:
        return await _audience(g, workspace, st, observation)
    period = await db.scalar(
        select(c.Period)
        .where(c.Period.ended.is_(None))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    ctx = Context(g, workspace, st, period, observation, None, None, safety)
    if not setup:
        require(period, 403)
    if period and not safety:
        require(
            period.link_id == observation.link and period.epoch == observation.epoch,
            403,
        )
        if period.package_version:
            ctx.package = await db.scalar(
                select(c.Package).where(
                    c.Package.period == period.id,
                    c.Package.version == period.package_version,
                )
            )
    return ctx


async def close_member(db, m, at):
    m.revoked = at
    m.version += 1
    await db.execute(
        update(c.Recipient)
        .where(c.Recipient.member == m.id, c.Recipient.ended.is_(None))
        .values(ended=at)
    )
    await db.execute(
        update(c.Intent)
        .where(c.Intent.recipient == m.id, c.Intent.status.in_(["pending", "leased"]))
        .values(status="cancelled")
    )
    await db.execute(
        update(c.Ticket)
        .where(c.Ticket.coordinator == m.id, c.Ticket.state != "accepted")
        .values(coordinator=None, version=c.Ticket.version + 1)
    )
    if m.kind == "member":
        user = await mf.locked(db, User, m.person)
        require(user.cx_only and user.access_mode == "managed", 409)
        user.invitation_token_hash = user.invitation_expires_at = None
        user.access_version += 1
        user.is_active = False
        await db.execute(
            update(RefreshTokenFamily)
            .where(RefreshTokenFamily.user_id == user.id, ~RefreshTokenFamily.revoked)
            .values(revoked=True, revoked_at=at, revoked_reason="customer_closed")
        )
        await db.execute(
            update(FamilyAssurance)
            .where(
                FamilyAssurance.family_id.in_(
                    select(RefreshTokenFamily.family_id).where(
                        RefreshTokenFamily.user_id == user.id
                    )
                )
            )
            .values(version=FamilyAssurance.version + 1)
        )
        await db.execute(
            update(SessionProofReceipt)
            .where(
                SessionProofReceipt.user_id == user.id,
                SessionProofReceipt.consumed_at.is_(None),
            )
            .values(consumed_at=at)
        )


async def bump(ctx):
    ctx.state.revision += 1
    ctx.state.journal_high += 1
    ctx.g.policy.revision += 1
    await ctx.db.flush()
    await ensure_policy_recovery(ctx.db)


# Reuse statement shapes, never results. Bind all caller, host and time
# values afresh in the transaction that owns the disclosure.
_AUDIENCE = (
    select(c.Period, c.Package, c.Member, c.Mandate.valid_until)
    .select_from(c.Period)
    .join(
        c.Package,
        (c.Package.period == c.Period.id)
        & (c.Package.version == c.Period.package_version),
    )
    .join(c.Member, c.Member.period == c.Period.id)
    .join(c.Mandate, c.Mandate.period == c.Period.id)
    .where(
        c.Period.ended.is_(None),
        c.Period.link_id == bindparam("observed_link"),
        c.Period.epoch == bindparam("observed_epoch"),
        c.Member.person == bindparam("actor_id"),
        c.Member.revoked.is_(None),
        c.Mandate.category == "service",
        c.Mandate.revoked_at.is_(None),
        c.Mandate.valid_from <= bindparam("at"),
        c.Mandate.valid_until > bindparam("at"),
    )
    .order_by(c.Mandate.valid_until.desc())
    .limit(1)
    .with_for_update()
    .execution_options(populate_existing=True)
)
_ACCOUNT = (
    select(AccessPolicy, User)
    .select_from(AccessPolicy)
    .join(User, User.id == bindparam("actor_id"))
    .where(AccessPolicy.id == 1, AccessPolicy.protected_enrollment)
    .with_for_update(read=True)
    .execution_options(populate_existing=True)
)
_PASSWORD = (
    select(
        RefreshTokenFamily,
        FamilyAssurance,
        select(SessionPolicy.id)
        .where(SessionPolicy.phase.in_(("scheduled", "enforced")))
        .exists(),
    )
    .join(FamilyAssurance, FamilyAssurance.family_id == RefreshTokenFamily.family_id)
    .where(
        RefreshTokenFamily.family_id == bindparam("fid"),
        RefreshTokenFamily.user_id == bindparam("uid"),
        RefreshTokenFamily.revoked.is_(False),
    )
    .with_for_update()
    .execution_options(populate_existing=True)
)
_SCOPE = (
    select(InstallationLicense, Scope, OpsState, m.Runtime, m.Link, m.Peer, c.State)
    .select_from(InstallationLicense)
    .join(Scope, Scope.id == 1)
    .join(OpsState, OpsState.id == 1)
    .join(m.Runtime, m.Runtime.singleton == 1)
    .join(m.Link, m.Link.id == bindparam("observed_link"))
    .join(m.Peer, m.Peer.link == m.Link.id)
    .join(c.State, c.State.singleton == 1)
    .where(
        InstallationLicense.id == 1,
        m.Peer.epoch == m.Link.epoch,
        m.Link.epoch == bindparam("observed_epoch"),
        m.Link.status == "connected",
        m.Peer.pin == bindparam("peer_pin"),
        m.Peer.status == "active",
    )
    .with_for_update(read=True)
    .execution_options(populate_existing=True)
)


async def _audience(g, workspace, st, observation):
    # Read after locking the CX state, including on the standard write path.
    facts = (
        await g.db.execute(
            _AUDIENCE,
            dict(
                observed_link=observation.link,
                observed_epoch=observation.epoch,
                actor_id=g.binding.user_id,
                at=now(),
            ),
        )
    ).first()
    require(facts, 403)
    period, package, member, horizon = facts
    require(valid_member(member, g.actor, now()), 403)
    g.deadlines.update([utc(horizon), utc(member.ends)])
    return Context(g, workspace, st, period, observation, member, package, False)


async def read_context(db, b, workspace, *, history):
    """Acquire a read scope only for the two local support summaries.

    Follow the writer order: policy, account, family, installation and
    service state, then audience. Shared locks protect immutable inputs
    through audit and commit. Family writes stay exclusive. Gate.finish
    checks the complete live session again before disclosure.
    """
    host = workspace.host
    obs = workspace.check()
    rt = host.evidence
    await lock_policy_read(db)
    pair = (await db.execute(_ACCOUNT, dict(actor_id=b.user_id))).one_or_none()
    require(pair, 403)
    policy, actor = pair
    require(not actor.mf_only, 403)
    # Only an unregulated password family can avoid a selector query.
    if b.method == "password" and actor.cx_only and actor.access_mode == "managed":
        require_effect_subject(actor, b, managed_only=True)
        locked = (
            await db.execute(_PASSWORD, dict(fid=b.family_id, uid=actor.id))
        ).one_or_none()
        require(locked, 403)
        family, proof, policies = locked
        if policies or proof.floor:
            await require_runtime(
                db, actor, b.family_id, b.method, now(), locked_family=family
            )
        mf.check_assurance(proof, b, host)
    else:
        family, _ = await lock_effect_family(db, actor, b, managed_only=False)
        await require_runtime(
            db, actor, b.family_id, b.method, now(), locked_family=family
        )
        proof = await mf.mfa(db, b, host)
    rows = (
        await db.execute(
            _SCOPE,
            dict(
                observed_link=obs.link,
                observed_epoch=obs.epoch,
                peer_pin=host.peer(obs.link).pin,
            ),
        )
    ).one_or_none()
    require(rows, 403)
    row, evidence, operations, runtime, link, pin, state = rows
    require(
        rt.installation.version == 4
        and row.deployment_id == str(rt.installation)
        and rt.installation
        == evidence.installation
        == operations.installation
        == runtime.deployment
        == link.installation
        == state.installation
        and rt.epoch == evidence.epoch == operations.epoch
        and (runtime.mode, runtime.provider) == (host.mode, host.provider)
        and state.epoch == runtime.epoch == host.epoch
        and state.incarnation == runtime.incarnation == host.incarnation
        and not (
            evidence.frozen or operations.frozen or runtime.quarantine or state.frozen
        ),
        503,
    )
    peer = mf.check_peer(host, link)
    service = mf.LicenseService(db)
    from app.licensing.verifier import LicenseError

    try:
        claims = service.current(row)
    except LicenseError:
        require(False, 403)
        raise
    status = state_at(claims, service.clock()) if claims else "community"
    require(
        claims
        and eligibility(status, obs.state, obs.connected, False, history)
        and allows_feature(claims, status, "incidents.case_management")
        and allows_feature(claims, status, "mssp.customer_portal", MF_FEATURES)
        and allows_feature(claims, status, "mssp.service_access", MF_FEATURES)
        and claims.limits.get("max_tenants", 0) == 1,
        403,
    )
    if actor.access_mode == "managed":
        require(all(allows_feature(claims, status, k) for k in ACCESS_FEATURES), 403)
    deadlines = {
        utc(claims.grace_end),
        utc(obs.expires),
        utc(peer.until),
        utc(pin.until),
        datetime.fromtimestamp(b.expires, timezone.utc),
    }
    deadlines.update(utc(x) for x in (proof.absolute_until, proof.valid_until) if x)
    require(now() < min(deadlines), 403)
    g = Gate(
        db,
        b,
        rt,
        actor,
        operations,
        policy,
        row.version,
        True,
        allows_feature(claims, status, "incidents.sla"),
        deadlines,
        locked_license=row,
    )
    return await _audience(g, workspace, state, obs)
