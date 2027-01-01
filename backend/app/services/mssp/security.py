"""Local transaction boundary. No network calls are made while holding locks."""

from uuid import UUID
import hashlib
import secrets
from sqlalchemy import select, update
from app.core.audit import AUDIT_ALLOWED_ACTIONS, AuditLogger
from app.core.session_policy import utc
from app.licensing.policy import state_at, allows_feature, MF_FEATURES
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models import mssp as m
from app.models.evidence import now
from app.models.token import RefreshTokenFamily
from app.models.session_policy import FamilyAssurance
from app.models.user import User
from app.services.operations import security
from app.services.session_receipts import request_digest
from .dto import require


def token_hash(value):
    require(isinstance(value, str) and len(value) == 43 and value.isascii(), 403)
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def one_time():
    return secrets.token_urlsafe(32)


async def event(db, kind, ref, actor=None, op=None, result="allowed", revision=None):
    action = {
        "access": "mssp.access",
        "control": "mssp.control",
        "denied": "mssp.denied",
        "recovery": "mssp.recovery",
        "sync": "mssp.sync",
    }.get(kind)
    require(action and action in AUDIT_ALLOWED_ACTIONS, 503)
    await AuditLogger.emit(
        db,
        action=action,
        user_id=actor,
        ip_address=None,
        details={
            "target_id": str(ref),
            "operation": op,
            "revision": revision,
            "result": result,
        },
        require_persistence=True,
        commit=False,
    )


async def locked(db, entity, key):
    row = await db.get(entity, key, with_for_update=True, populate_existing=True)
    require(row is not None, 404)
    return row


def fence(host):
    require(
        host.inventory(host.evidence.installation, host.incarnation, host.epoch)
        is True,
        503,
    )


async def runtime(db, host, safety=False):
    r = await locked(db, m.Runtime, 1)
    require(
        (r.mode, r.deployment, r.provider)
        == (host.mode, host.evidence.installation, host.provider),
        503,
    )
    if not safety:
        fence(host)
        require(
            not r.quarantine
            and r.incarnation == host.incarnation
            and r.epoch == host.epoch,
            503,
        )
    return r


async def license_state(db, host, *, expansion=False, safety=False, locked_row=None):
    svc = LicenseService(db)
    row = locked_row if locked_row is not None else await svc.row(lock=True)
    require(UUID(row.deployment_id) == host.evidence.installation, 503)
    try:
        claims = svc.current(row)
    except LicenseError:
        claims = None
    state = state_at(claims, svc.clock()) if claims else "invalid"
    ok = allows_feature(
        claims,
        state,
        "mssp.registry" if host.mode == "provider" else "mssp.service_access",
        MF_FEATURES,
    )
    cap = claims.limits.get("max_tenants", 0) if claims else 0
    if not safety:
        require(
            ok
            and (state == "active" or not expansion)
            and (cap > 0 if host.mode == "provider" else cap == 1),
            403,
        )
    return cap, row.version, claims.grace_end if claims and ok else now()


async def require_fresh_peer(db, host, link):
    """A larger epoch alone must never re-enable a known certificate."""
    p = host.peer(link.id)
    require(
        p.profile == 1
        and p.epoch > link.epoch
        and p.installation == link.installation
        and p.customer == link.customer
        and host.provider == link.provider
        and now() < utc(p.until)
        and not link.closed,
        403,
    )
    require(not await db.scalar(select(m.Peer.id).where(m.Peer.pin == p.pin)), 403)


def check_peer(host, link):
    p = host.peer(link.id)
    require(
        (
            link.customer,
            link.installation,
            link.incarnation,
            link.provider,
            link.epoch,
            link.profile,
        )
        == (
            p.customer,
            p.installation,
            p.incarnation,
            host.provider,
            p.epoch,
            p.profile,
        )
        and p.profile == 1
        and now() < utc(p.until)
        and not link.closed,
        403,
    )
    return p


async def connected(db, host, link):
    peer = check_peer(host, link)
    require(link.status == "connected", 403)
    active = await db.scalar(
        select(m.Peer).where(
            m.Peer.link == link.id,
            m.Peer.pin == peer.pin,
            m.Peer.epoch == link.epoch,
            m.Peer.status == "active",
        )
    )
    require(active and now() < utc(active.until), 403)
    if host.mode == "provider":
        require(
            await db.scalar(
                select(m.Slot.id).where(
                    m.Slot.link == link.id, m.Slot.released.is_(None)
                )
            ),
            403,
        )
    return min(utc(peer.until), utc(active.until))


async def mfa(db, b, host):
    a = await locked(db, FamilyAssurance, b.family_id)
    return check_assurance(a, b, host)


def check_assurance(a, b, host):
    require(
        a.installation_id == host.evidence.installation
        and a.access_version == b.version
        and a.factor in {"local_totp", "verified_idp"}
        and a.method == b.method
        and a.verified_at
        and utc(a.verified_at) <= now()
        and (a.valid_until is None or now() < utc(a.valid_until))
        and (a.absolute_until is None or now() < utc(a.absolute_until)),
        403,
    )
    return a


async def local_status_admin(db, b, host):
    """Read-only emergency status. Never grants case access or authorizes mutations.

    Lock current installation facts together. Only the current user's family
    may need to ratchet its floor. No network or cross-transaction reuse.
    """
    from datetime import datetime, timezone
    from app.core.config import settings
    from app.models.access import AccessPolicy
    from app.models.evidence import Scope
    from app.models.installation_license import InstallationLicense
    from app.models.operations import State
    from app.services.access_policy import require_policy_admin
    from app.services.family_assurance import lock_policy_read, require_runtime

    require(b.method == "password" and not settings.DEMO_MODE, 403)
    await lock_policy_read(db)
    stmt = (
        select(
            User, RefreshTokenFamily, FamilyAssurance, AccessPolicy,
            InstallationLicense, Scope, State, m.Runtime,
        )
        .select_from(User)
        .join(RefreshTokenFamily, RefreshTokenFamily.user_id == User.id)
        .join(FamilyAssurance, FamilyAssurance.family_id == RefreshTokenFamily.family_id)
        .join(AccessPolicy, AccessPolicy.id == 1)
        .join(InstallationLicense, InstallationLicense.id == 1)
        .join(Scope, Scope.id == 1)
        .join(State, State.id == 1)
        .join(m.Runtime, m.Runtime.singleton == 1)
        .where(
            User.id == b.user_id,
            RefreshTokenFamily.family_id == b.family_id,
            RefreshTokenFamily.revoked.is_(False),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    # Serialize family changes and logout at the aggregate read.
    # The policy read lock serializes this decision with changes of role.
    data = (await db.execute(stmt)).one_or_none()
    require(data, 403)
    user, family, assurance, policy, license_row, audit, operations, r = data
    require(policy.protected_enrollment and not user.mf_only, 403)
    require(user.access_version == b.version and now().timestamp() < b.expires, 403)
    require(
        host.evidence.installation == UUID(license_row.deployment_id)
        == audit.installation == operations.installation == r.deployment
        and host.evidence.epoch == audit.epoch == operations.epoch
        and (r.mode, r.provider) == (host.mode, host.provider),
        503,
    )
    await require_policy_admin(db, user.id)
    await require_runtime(
        db, user, b.family_id, b.method, datetime.now(timezone.utc),
        locked_family=family, locked_license=license_row,
    )
    check_assurance(assurance, b, host)
    await license_state(db, host, safety=True, locked_row=license_row)
    require(now().timestamp() < b.expires and not family.revoked, 403)
    return user, policy, r


async def human(db, b, host, *, admin=False, safety=False, expansion=False):
    g = await security.open_gate(
        db,
        b,
        host.evidence,
        control=admin,
        safety=safety,
        load_teams=False,
        actions=(),
    )
    require(not g.actor.cx_only, 403)
    a = await mfa(db, b, host)
    if a.valid_until:
        g.deadlines.add(utc(a.valid_until))
    if a.absolute_until:
        g.deadlines.add(utc(a.absolute_until))
    cap, version, end = await license_state(
        db, host, expansion=expansion, safety=safety, locked_row=g.locked_license
    )
    if not safety:
        g.deadlines.add(utc(end))
    return g, await runtime(db, host, safety), cap


async def assignment(db, link, person, permission):
    row = await db.scalar(
        select(m.Assignment)
        .where(
            m.Assignment.link == link.id,
            m.Assignment.person == person.id,
            m.Assignment.employment == person.access_version,
            m.Assignment.permission == permission,
            m.Assignment.revoked.is_(None),
        )
        .with_for_update()
    )
    require(
        row
        and utc(row.starts) <= now() < utc(row.ends)
        and person.is_active
        and not person.mf_only and not person.cx_only,
        403,
    )
    from app.models.access import AccessUserGroupMember, AccessUserGroup

    require(
        await db.scalar(
            select(AccessUserGroupMember.user_id)
            .join(AccessUserGroup, AccessUserGroup.id == AccessUserGroupMember.group_id)
            .where(
                AccessUserGroupMember.group_id == row.team,
                AccessUserGroupMember.user_id == person.id,
                AccessUserGroup.is_active,
            )
        ),
        403,
    )
    return row


async def representative(db, link, operator):
    a = await db.scalar(
        select(m.Actor).where(
            m.Actor.link == link.id,
            m.Actor.operator == operator,
            m.Actor.revoked.is_(None),
        )
    )
    require(a, 404)
    user = await locked(db, User, a.person)
    require(
        user.mf_only
        and user.access_mode == "managed"
        and user.role == "viewer"
        and user.is_active
        and user.access_version == a.employment
        and not user.local_recovery_ready,
        403,
    )
    return user


async def close_access(db, link, reason, operator=None, terminal=False):
    where = [m.Grant.link == link.id, m.Grant.status.not_in(["expired", "revoked"])]
    if operator:
        where.append(m.Grant.operator == operator)
    people = list(
        await db.scalars(
            select(m.Actor.person).where(
                m.Actor.link == link.id,
                *([m.Actor.operator == operator] if operator else []),
            )
        )
    )
    await db.execute(
        update(m.Grant)
        .where(*where)
        .values(status="revoked", version=m.Grant.version + 1, reason=reason, peer_session=None)
    )
    await db.execute(
        update(m.Request)
        .where(
            m.Request.link == link.id,
            *([m.Request.operator == operator] if operator else []),
        )
        .values(state="revoked")
    )
    if people:
        await db.execute(
            update(RefreshTokenFamily)
            .where(RefreshTokenFamily.user_id.in_(people), ~RefreshTokenFamily.revoked)
            .values(revoked=True, revoked_at=now(), revoked_reason="mssp_closed")
        )
    if terminal:
        for model in (m.Actor, m.Assignment):
            await db.execute(
                update(model)
                .where(
                    model.link == link.id,
                    model.revoked.is_(None),
                    *([model.operator == operator] if operator else []),
                )
                .values(revoked=now())
            )
        if operator is None:
            await db.execute(
                update(m.Peer).where(m.Peer.link == link.id).values(status="revoked")
            )


async def project(g, incident, user):
    from app.models.operations import Incident, Cycle, Link, Scope
    from app.services.operations.signals import visible, current
    from app.services.operations.workflow import OPEN

    g.rights = await security.rights(
        g, user, manual_only=True, incident=incident, actions=("read",)
    )
    i = await g.db.scalar(
        select(Incident)
        .where(
            Incident.id == incident,
            visible(g),
            ~Incident.archived,
            Incident.phase.in_(OPEN),
        )
        .with_for_update()
    )
    require(i is not None, 404)
    links = list(
        await g.db.scalars(
            select(Link).where(Link.incident == incident).order_by(Link.id)
        )
    )
    assets = sorted(
        str(x)
        for x in await g.db.scalars(
            select(Scope.asset).where(Scope.incident == incident)
        )
    )
    require(assets and links and not await current(g, i, links), 404)
    shape = request_digest(
        "mf.scope",
        [assets, [[str(x.id), str(x.source), x.kind, x.keys] for x in links]],
    )
    due = await g.db.scalar(
        select(Cycle.next_due).where(Cycle.incident == incident, Cycle.ended.is_(None))
    )
    return shape, dict(
        state=i.phase, priority=i.priority, due=utc(due).isoformat() if due else None
    )

async def suspend_if_unlicensed(db, host):
    """Persist a confirmed local loss of entitlement even if the worker is offline."""
    from fastapi import HTTPException

    try:
        await license_state(db, host)
    except HTTPException as error:
        if error.status_code != 403:
            raise
        r = await runtime(db, host)
        for link in await db.scalars(
            select(m.Link)
            .where(m.Link.status.in_(["connected", "reserved", "unreachable"]))
            .order_by(m.Link.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            await close_access(db, link, "license")
            link.status = "suspended"
            link.confirmed = link.accepted = None
            link.version += 1
            r.revision += 1
            await event(db, "control", link.id, op="license", revision=r.revision)
        await db.commit()
        return True
    return False
