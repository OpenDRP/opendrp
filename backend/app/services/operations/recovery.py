"""Local recovery. Independent manifests must match the complete frozen domain."""

from uuid import uuid4
from datetime import datetime, timezone
from sqlalchemy import func, select, update
from app.core.database import Base
from app.models.evidence import Scope
from app.models.operations import State, Reconciliation, Intent, Permit
from app.services.evidence.control import canonical, digest
from .dto import require
from .security import event


async def inventory(db, rt):
    """Stable domain and authority digest. A digest cannot replace missing data."""
    import json
    from app.models.access import AccessPolicy
    from app.models.operations import Incident, Fact
    from sqlalchemy import func, or_

    s = await db.get(State, 1, populate_existing=True)
    evidence = await db.get(Scope, 1, populate_existing=True)
    access = await db.get(AccessPolicy, 1, populate_existing=True)
    require(
        s
        and s.frozen
        and s.freeze
        and s.epoch == rt.epoch
        and s.installation == rt.installation
    )
    require(
        access
        and access.protected_enrollment
        and evidence
        and not evidence.frozen
        and evidence.epoch == rt.epoch
        and evidence.installation == rt.installation
    )
    broken = (
        select(Incident.id)
        .outerjoin(Fact, Fact.incident == Incident.id)
        .group_by(Incident.id, Incident.version)
        .having(
            or_(
                func.min(Fact.seq) != 1,
                func.max(Fact.seq) != Incident.version,
                func.count(Fact.id) != Incident.version,
            )
        )
    )
    require(not await db.scalar(broken.limit(1)))
    summary = {"access_revision": access.revision}
    for name, table in sorted(Base.metadata.tables.items()):
        if not (
            name.startswith("ops_")
            or name in {"audit_scope_state", "audit_holds", "audit_consents"}
        ):
            continue
        if name in {"ops_reconciliation", "ops_command"}:
            continue
        chain, count = digest([name, str(rt.epoch)]), 0
        stream = await db.stream(select(table).order_by(*table.primary_key.columns))
        async for row in stream:
            count += 1
            chain = digest(
                [chain, count, json.loads(json.dumps(dict(row._mapping), default=str))]
            )
        summary[name] = [count, chain]
    return digest(summary)


async def compare_checkpoint(db, rt, checkpoint, signature):
    """Host-only. The independent custodian supplies the complete post-backup boundary."""
    from app.models.operations import Fact

    s = await db.get(State, 1, with_for_update=True, populate_existing=True)
    require(s and s.frozen and s.freeze)
    rt.custodian.verify(signature, canonical(["operations-checkpoint-v1", checkpoint]))
    require(
        set(checkpoint)
        == {
            "installation",
            "epoch",
            "freeze",
            "revision",
            "domain",
            "records",
            "from",
            "through",
            "complete",
        }
    )
    require(
        checkpoint["complete"] is True
        and checkpoint["epoch"] == str(rt.epoch)
        and checkpoint["installation"] == str(rt.installation)
        and checkpoint["freeze"] == str(s.freeze)
        and checkpoint["revision"] == s.revision
        and checkpoint["domain"] == await inventory(db, rt)
    )
    records = checkpoint["records"]
    start, stop = checkpoint["from"], checkpoint["through"]
    require(
        type(start) is int
        and type(stop) is int
        and start == 0
        and isinstance(records, list)
        and len(records) == stop
        and stop == await db.scalar(select(func.count()).select_from(Fact))
    )
    seen = set()
    versions = {}
    for offset in range(0, len(records), 500):
        from uuid import UUID

        chunk = records[offset : offset + 500]
        ids = [UUID(item["fact"]) for item in chunk]
        found = {
            str(f.id): f for f in await db.scalars(select(Fact).where(Fact.id.in_(ids)))
        }
        for seq, row in enumerate(chunk, start + offset + 1):
            f = found.get(row["fact"])
            require(
                f
                and f.id not in seen
                and row
                == {
                    "position": seq,
                    "fact": str(f.id),
                    "incident": str(f.incident),
                    "version": f.seq,
                    "cycle": str(f.cycle),
                    "kind": f.kind,
                    "decision": digest(f.decision),
                }
            )
            require(f.seq == versions.get(f.incident, 0) + 1)
            versions[f.incident] = f.seq
            seen.add(f.id)
    return digest(checkpoint)


async def attest(db, rt, first, second, *, checkpoint, signature):
    """Both independent inventory passes must attest the same frozen boundary."""
    boundary = await compare_checkpoint(db, rt, checkpoint, signature)
    s = await db.get(State, 1, with_for_update=True)
    value = checkpoint["domain"]
    for n, sig in enumerate((first, second), 1):
        rt.custodian.verify(
            sig,
            canonical(
                [
                    "operations-v2",
                    str(rt.installation),
                    str(rt.epoch),
                    str(s.freeze),
                    s.revision,
                    value,
                    boundary,
                    n,
                ]
            ),
        )
    existing = await db.scalar(
        select(Reconciliation).where(Reconciliation.freeze == s.freeze)
    )
    if existing:
        require(existing.digest == value and existing.epoch == rt.epoch)
        return existing.id
    item = Reconciliation(
        id=uuid4(),
        freeze=s.freeze,
        epoch=s.epoch,
        digest=value,
        at=datetime.now(timezone.utc),
        actor=rt.installation,
    )
    db.add(item)
    await event(db, "reconcile", None, item.id, affected=len(checkpoint["records"]))
    await db.commit()
    return item.id


async def quarantine(db, rt):
    s = await db.get(State, 1, with_for_update=True, populate_existing=True)
    require(s and s.installation == rt.installation)
    if s.epoch == rt.epoch:
        require(s.frozen and s.freeze)
        await db.commit()
        return
    s.epoch = rt.epoch
    s.freeze = uuid4()
    s.frozen = True
    s.revision += 1
    await db.execute(
        update(Intent)
        .where(Intent.status.in_(["ready", "leased"]))
        .values(status="cancelled")
    )
    await db.execute(update(Permit).values(revoked=True))
    await event(db, "quarantine", None, s.freeze)
    await db.commit()


async def recover(g, p, at):
    require(g.actor.local_recovery_ready, 403)
    s = g.state
    if p.kind == "freeze":
        # A new freeze invalidates an earlier attestation if a late event arrives.
        s.frozen = True
        s.freeze = uuid4()
    else:
        require(s.frozen and p.proof and not (await g.db.get(Scope, 1)).frozen)
        row = await g.db.get(Reconciliation, p.proof, with_for_update=True)
        require(
            row
            and row.freeze == s.freeze
            and row.epoch == s.epoch
            and row.digest == await inventory(g.db, g.rt)
        )
        from app.models.operations import Incident, Cycle
        from .service import schedule

        # Ignore prior-generation work. Use original anchors, including overdue goals.
        if g.sla:
            active = (
                select(Incident, Cycle)
                .join(
                    Cycle,
                    (Cycle.incident == Incident.id)
                    & (Cycle.ordinal == Incident.ordinal),
                )
                .where(Incident.phase != "closed")
                .order_by(Incident.id)
            )
            rows = await g.db.stream(active.execution_options(yield_per=100))
            async for i, c in rows:
                await schedule(g.db, g.rt.epoch, i, c, at)
        s.frozen = False
        s.freeze = None
        row.actor = g.actor.id
    await event(g.db, "recovery", g.actor.id, g.rt.installation, operation=p.kind)


async def initialize(db, rt, b, *, untimed: bool = False):
    """Explicit bootstrap of the empty, isolated installation, without any grants."""
    from app.core.config import settings
    from app.models.operations import Incident
    from app.services.admin_invariants import lock_active_admin_set
    from .security import open_gate

    require(settings.APP_ENV in ("test", "integration"), 403)
    await lock_active_admin_set(db)
    require(not await db.get(State, 1, with_for_update=True))
    for model in (Permit, Intent, Incident, Reconciliation):
        require(not await db.scalar(select(model).limit(1)))
    db.add(
        State(
            id=1,
            installation=rt.installation,
            epoch=rt.epoch,
            routing={"untimed": untimed},
            frozen=False,
        )
    )
    await db.flush()
    gate = await open_gate(db, b, rt, control=True)
    require(gate.actor.local_recovery_ready and gate.core, 403)
    await event(db, "control", gate.actor.id, rt.installation, operation="initialize")
    await gate.finish()
