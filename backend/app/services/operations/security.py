"""All scopes are derived under the same locks as EAM. No implicit operator rights."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import UUID
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import AccessContext, decide_legacy, legacy_subject
from app.core.permissions import Capability
from app.core.audit import AUDIT_ALLOWED_ACTIONS, AuditLogger
from app.core.session_policy import utc
from app.licensing.policy import allows_feature, state_at
from app.licensing.service import LicenseService
from app.licensing.verifier import LicenseError
from app.models.access import (
    AccessPolicy,
    AccessAssignment,
    AccessUserGroupMember as Member,
    AccessUserGroup as Group,
)
from app.models.asset import Asset
from app.models.evidence import Scope as Evidence, now
from app.models.operations import State, Permit
from app.models.session_policy import FamilyAssurance
from app.models.user import User
from app.services.access_lifecycle import _grants
from app.services.access_management import _entitled
from app.services.access_portal import validate_family
from app.services.access_policy import require_policy_admin
from app.services.access_sessions import SessionBinding
from app.services.admin_invariants import ACTIVE_ADMIN_LOCK_KEY, lock_active_admin_set
from app.services.evidence.control import Runtime
from app.services.legacy_effects import legacy_target
from app.services.session_receipts import consume_receipt, receipt_still_current
from app.services import delegation_sources as sources
from .dto import require


@dataclass
class Gate:
    db: AsyncSession
    binding: SessionBinding
    rt: Runtime
    actor: User
    state: State
    policy: AccessPolicy
    license_version: int
    core: bool
    sla: bool
    deadlines: set[datetime]
    rights: dict[str, set[UUID]] = field(default_factory=dict)
    teams: set[UUID] = field(default_factory=set)
    verified: tuple | None = None
    batch: dict = field(default_factory=dict)
    locked_license: object | None = field(default=None, repr=False)

    def assets(self, permission="read"):
        return self.rights.get("read", set()) & self.rights.get(permission, set())

    def demand(self, scope, action):
        require(scope and scope <= self.assets(action), 404)

    def context(self):
        return [
            str(self.rt.installation),
            str(self.rt.epoch),
            self.policy.revision,
            self.state.revision,
            self.license_version,
            str(self.actor.id),
            self.actor.access_version,
            str(self.binding.family_id),
            {k: sorted(map(str, v)) for k, v in self.rights.items()},
        ]

    async def confirm(self, purpose, digest, token):
        proof = await self.db.get(
            FamilyAssurance,
            self.binding.family_id,
            with_for_update=True,
            populate_existing=True,
        )
        require(proof and proof.installation_id == self.rt.installation, 403)
        receipt = await consume_receipt(
            self.db,
            row=proof,
            user_id=self.actor.id,
            purpose=purpose,
            target_hash=legacy_target(digest),
            revision=self.policy.revision,
            token=token,
            at=now(),
        )
        self.verified = (receipt, proof)

    async def finish(self):
        await self.db.flush()
        await validate_family(self.db, self.actor, self.binding)
        at = now()
        require(at < min(self.deadlines), 403)
        if self.verified:
            require(receipt_still_current(*self.verified, at), 403)
        await self.db.commit()


async def event(db, kind, actor, ref, **extra):
    require(f"operation.{kind}" in AUDIT_ALLOWED_ACTIONS, 503)
    await AuditLogger.emit(
        db,
        action=f"operation.{kind}",
        user_id=actor,
        ip_address=None,
        details={"target_id": str(ref), **extra},
        require_persistence=True,
        commit=False,
    )


async def rights(g, user, manual_only=False, *, incident=None, actions=None):
    """The closed incidents.* catalogue is an explicit supplement to existing asset grants."""
    db = g.db
    if (
        not user
        or not user.is_active
        or user.must_enrol_mfa
        or user.must_change_password
    ):
        return {}
    role_access = decide_legacy(legacy_subject(user), Capability.SELF_SERVICE).allowed
    if user.access_mode != "managed" and not role_access:
        return {}
    by = defaultdict(set)
    permits = (
        select(Permit.action, Permit.asset)
        .join(Asset, Asset.id == Permit.asset)
        .where(
            Permit.person == user.id,
            Permit.employment == user.access_version,
            Permit.mode == user.access_mode,
            ~Permit.revoked,
            Asset.is_active,
        )
    )
    if incident is not None:
        # Restrict the permit lookup, never the scope required for disclosure.
        # The authoritative query checks all historical keys again.
        from app.models.operations import Scope

        permits = permits.where(
            Permit.asset.in_(select(Scope.asset).where(Scope.incident == incident))
        )
    if actions is not None:
        permits = permits.where(
            Permit.action.in_(["incidents." + name for name in actions])
        )
    grouped = db.get_bind().dialect.name == "postgresql"
    if grouped:
        permits = permits.with_only_columns(
            Permit.action, func.array_agg(Permit.asset)
        ).group_by(Permit.action)
    for name, assets in await db.execute(permits):
        if not name.startswith("incidents."):
            continue
        key = name[10:]
        if role_access:
            if user.role == "viewer" and key != "read":
                continue
            if key in ("risk", "verify") and user.role != "admin":
                continue
        by[key].update(assets if grouped else (assets,))
    if role_access:
        return dict(by)
    if not sources.ready(user, projection=manual_only and actions == ("read",)) or not g.core:
        return {}
    at = now()
    manual = defaultdict(set)
    for action, asset, end in await db.execute(
        sources.base_rows(user.id, at).add_columns(AccessAssignment.ends_at)
    ):
        manual[action].add(asset)
        if end:
            g.deadlines.add(utc(end))
    available = defaultdict(set)
    if not manual_only:
        for grant in await _grants(
            db,
            user.id,
            AccessContext(g.rt.installation, g.policy.revision, True),
            at=at,
            deadlines=g.deadlines,
        ):
            if not grant.delegated:
                available[grant.action.value].update(grant.asset_ids)
    for key, assets in by.items():
        grants = available if not manual_only and key in ("read", "work") else manual
        assets.intersection_update(grants["assets.read"], grants["findings.read"])
        prerequisite = {
            "sensitive": "sensitive.read",
            "metrics": "dashboard.read",
            "export": "exports.create",
        }.get(key)
        if prerequisite:
            assets.intersection_update(grants[prerequisite])
    return dict(by)


async def open_gate(db, b, rt, *, control=False, safety=False, read=False, load_teams=True, incident=None, actions=None, customer=False):
    if control:
        await lock_active_admin_set(db)
    elif db.get_bind().dialect.name == "postgresql":
        await db.execute(
            text(
                "SELECT pg_advisory_xact_lock_shared(:key), "
                "set_config('jit', 'off', true)"
                if read
                else "SELECT pg_advisory_xact_lock_shared(:key)"
            ),
            {"key": ACTIVE_ADMIN_LOCK_KEY},
        )
    policy = await db.get(
        AccessPolicy,
        1,
        populate_existing=True,
        with_for_update=True if control else {"read": True},
    )
    require(policy and policy.protected_enrollment, 403)
    user = await db.get(User, b.user_id, with_for_update=True, populate_existing=True)
    require(user and (not user.cx_only or (customer and actions == () and not control)), 403)
    await validate_family(db, user, b)
    if control:
        require(b.method == "password", 403)
        await require_policy_admin(db, user.id)
    service = LicenseService(db)
    row = await service.row(lock=True)
    require(UUID(row.deployment_id) == rt.installation, 503)
    audit = await db.get(
        Evidence, 1, with_for_update={"read": True}, populate_existing=True
    )
    require(
        audit
        and audit.installation == rt.installation
        and audit.epoch == rt.epoch
        and (not audit.frozen or safety),
        503,
    )
    s = await db.get(
        State,
        1,
        populate_existing=True,
        with_for_update=True if control else {"read": True},
    )
    require(
        s
        and s.installation == rt.installation
        and s.epoch == rt.epoch
        and (not s.frozen or safety),
        503,
    )
    deadlines = {datetime.fromtimestamp(b.expires, timezone.utc)}
    core = sla = False
    state = None
    try:
        claims = service.current(row)
    except LicenseError:
        claims = None
    if claims:
        state = state_at(claims, service.clock())
        core = allows_feature(claims, state, "incidents.case_management")
        sla = core and allows_feature(claims, state, "incidents.sla")
        if core:
            deadlines.add(utc(claims.grace_end))
    # The read-only historical exception starts after grace. A correctly
    # signed document outside its start boundary does not authorize history.
    history = (
        claims is not None
        and state == "expired"
        and decide_legacy(legacy_subject(user), Capability.SELF_SERVICE).allowed
    )
    require(core or safety or (read and history), 403)
    if user.access_mode == "managed":
        require(await _entitled(service, locked_row=row), 403)
    g = Gate(db, b, rt, user, s, policy, row.version, core, sla, deadlines)
    # Only the current transaction owns this row. A new gate is required
    # after any network exchange, commit, rollback or change of authority.
    if actions == ():
        g.locked_license = row
    # A gate opened with no actions cannot read EO data. A service
    # projection subsequently derives only its independent manual scope.
    if not control and (core or history) and actions != ():
        g.rights = await rights(g, user, incident=incident, actions=actions)
        if not load_teams:
            return g
        g.teams = set(
            await db.scalars(
                select(Member.group_id)
                .join(Group, Group.id == Member.group_id)
                .where(Member.user_id == user.id, Group.is_active)
            )
        )
    return g
