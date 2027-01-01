"""Approved projections only. Never serialize a source model."""

from hashlib import sha256
from uuid import UUID
from sqlalchemy import select
from app.core.access import AccessContext
from app.core.session_policy import utc
from app.models import customer as c
from app.models.asset import Asset
from app.models.access import AccessAssignment
from app.models.evidence import now
from app.services.access_reports import Archive
from app.services import delegation_sources
from app.services.session_receipts import request_digest
from app.services.mssp import security as mf
from app.services.mssp.dto import require
from app.services.operations.signals import signals


async def mandate(ctx, ref, category):
    row = await ctx.db.get(c.Mandate, ref, populate_existing=True)
    require(
        row
        and row.period == ctx.period.id
        and row.category == category
        and not row.revoked_at
        and utc(row.valid_from) <= now() < utc(row.valid_until),
        404,
    )
    ctx.g.deadlines.add(utc(row.valid_until))
    return row


async def manual(ctx, person):
    grants = {}
    stmt = delegation_sources.base_rows(person, now()).add_columns(
        AccessAssignment.id, AccessAssignment.ends_at
    )
    for action, asset, path, end in await ctx.db.execute(stmt):
        grants.setdefault(path, {}).setdefault(action, set()).add(asset)
        if end:
            ctx.g.deadlines.add(utc(end))
    return grants


def covers(grants, required, assets):
    return bool(assets) and any(
        all(assets <= group.get(k, set()) for k in required)
        for group in grants.values()
    )


async def source(ctx, kind, object_id, reader):
    db = ctx.db
    require(
        reader
        and reader.is_active
        and not reader.mf_only
        and (
            reader.cx_only
            or (
                reader.id == ctx.actor.id
                and ctx.member
                and ctx.member.kind == "coordinator"
                and kind != "report"
            )
        ),
        404,
    )
    grants = await manual(ctx, reader.id)
    payload = None
    if kind == "asset":
        a = await db.get(
            Asset, object_id, populate_existing=True, with_for_update={"read": True}
        )
        require(a and a.is_active and covers(grants, ["assets.read"], {object_id}), 404)
        projected = dict(kind=a.asset_type, monitoring="active")
        shape = [a.asset_type, a.asset_value, str(a.created_at)]
    elif kind == "case":
        from app.models.operations import Scope

        ids = set(
            await db.scalars(select(Scope.asset).where(Scope.incident == object_id))
        )
        require(covers(grants, ["assets.read", "findings.read"], ids), 404)
        shape, info = await mf.project(ctx.g, object_id, reader)
        projected = dict(
            stage=info["state"], priority=info["priority"], nextDueUtc=info["due"]
        )
    elif kind == "finding":
        allowed = set().union(
            *(
                g.get("assets.read", set()) & g.get("findings.read", set())
                for g in grants.values()
            )
        )
        ctx.g.rights = {"read": allowed}
        result = await signals(
            ctx.g, "findings", [object_id], permission="read", lock=True
        )
        require(object_id in result, 404)
        info, keys, stamp = result[object_id]
        require(
            covers(grants, ["assets.read", "findings.read"], {UUID(k) for k in keys}),
            404,
        )
        shape = [info["version"], keys, str(stamp)]
        projected = dict(
            category="finding", level="review", adviceCode="request_review"
        )
    else:
        require(kind == "report", 404)
        context = AccessContext(ctx.g.rt.installation, ctx.g.policy.revision, True)
        item = await Archive(db)._visible(object_id, reader.id, False, context)
        m = item.manifest
        require(
            item.file.phase == "ready"
            and not m.request.sensitive
            and m.request.template in ("standard", "executive_v1")
            and covers(
                grants, ["assets.read", "findings.read", "reports.read"], m.assets
            ),
            404,
        )
        payload = item.file.payload
        shape = [sha256(payload).hexdigest(), m.request.template, str(m.report)]
        projected = dict(template=m.request.template)
    return (
        request_digest(
            "customer.source", {"type": kind, "id": str(object_id), "shape": shape}
        ),
        projected,
        payload,
    )


async def visible(ctx, ref):
    require(ctx.member.kind == "member" and ctx.observation.connected, 404)
    p = await ctx.db.scalar(
        select(c.Publication)
        .join(c.Recipient, c.Recipient.publication == c.Publication.id)
        .where(
            c.Publication.period == ctx.period.id,
            c.Publication.ref == ref,
            c.Publication.state == "approved",
            c.Recipient.member == ctx.member.id,
            c.Recipient.ended.is_(None),
            c.Recipient.employment == ctx.actor.access_version,
        )
        .execution_options(populate_existing=True)
    )
    require(p and utc(p.expires) > now(), 404)
    ctx.g.deadlines.add(utc(p.expires))
    right = await mandate(ctx, p.mandate, "report" if p.kind == "report" else "source")
    digest, fields, payload = await source(ctx, p.kind, p.object_ref, ctx.actor)
    require(p.source_digest == digest == right.digest, 404)
    if p.kind == "asset":
        fields["alias"] = "Asset " + p.ref.hex[:10]
    if p.kind == "report":
        fields["approvedAt"] = utc(p.approved_at)
    return p, dict(ref=ref, **fields), payload


async def asset_cards(ctx):
    # Read the assignment paths once. Each card still needs one complete
    # manual path and a current source mandate with an identical snapshot.
    grants = await manual(ctx, ctx.actor.id)
    stamp = now()
    stmt = (
        select(c.Publication, c.Mandate, Asset)
        .select_from(c.Publication)
        .join(c.Recipient, c.Recipient.publication == c.Publication.id)
        .join(c.Mandate, c.Mandate.id == c.Publication.mandate)
        .join(Asset, Asset.id == c.Publication.object_ref)
        .where(
            c.Recipient.member == ctx.member.id,
            c.Recipient.ended.is_(None),
            c.Recipient.period == ctx.period.id,
            c.Recipient.employment == ctx.actor.access_version,
            c.Publication.period == ctx.period.id,
            c.Publication.state == "approved",
            c.Publication.expires > stamp,
            c.Publication.kind == "asset",
            c.Mandate.period == ctx.period.id,
            c.Mandate.category == "source",
            c.Mandate.revoked_at.is_(None),
            c.Mandate.valid_from <= stamp,
            c.Mandate.valid_until > stamp,
            Asset.is_active.is_(True),
        )
        .order_by(c.Publication.ref)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    result = []
    for p, m, a in await ctx.db.execute(stmt):
        if not covers(grants, ["assets.read"], {a.id}):
            continue
        digest = request_digest(
            "customer.source",
            {
                "type": "asset",
                "id": str(a.id),
                "shape": [a.asset_type, a.asset_value, str(a.created_at)],
            },
        )
        if digest != p.source_digest or digest != m.digest:
            continue
        ctx.g.deadlines.update((utc(p.expires), utc(m.valid_until)))
        result.append(
            dict(
                ref=p.ref,
                alias="Asset " + p.ref.hex[:10],
                kind=a.asset_type,
                monitoring="active",
            )
        )
    return result


async def finding_cards(ctx):
    grants = await manual(ctx, ctx.actor.id)
    allowed = set().union(
        *(
            g.get("assets.read", set()) & g.get("findings.read", set())
            for g in grants.values()
        )
    )
    if not allowed:
        return []
    stamp = now()
    pairs = (
        await ctx.db.execute(
            select(c.Publication, c.Mandate)
            .select_from(c.Publication)
            .join(c.Recipient, c.Recipient.publication == c.Publication.id)
            .join(c.Mandate, c.Mandate.id == c.Publication.mandate)
            .where(
                c.Recipient.member == ctx.member.id,
                c.Recipient.ended.is_(None),
                c.Recipient.period == ctx.period.id,
                c.Recipient.employment == ctx.actor.access_version,
                c.Publication.period == ctx.period.id,
                c.Publication.state == "approved",
                c.Publication.expires > stamp,
                c.Publication.kind == "finding",
                c.Mandate.period == ctx.period.id,
                c.Mandate.category == "source",
                c.Mandate.revoked_at.is_(None),
                c.Mandate.valid_from <= stamp,
                c.Mandate.valid_until > stamp,
            )
            .order_by(c.Publication.ref)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    ).all()
    if not pairs:
        return []
    ctx.g.rights = {"read": allowed}
    ids = sorted({p.object_ref for p, _ in pairs})
    data = {}
    for index in range(0, len(ids), 1000):
        data.update(
            await signals(
                ctx.g,
                "findings",
                ids[index : index + 1000],
                limit=1000,
                permission="read",
                lock=True,
            )
        )
    result = []
    for p, m in pairs:
        if p.object_ref not in data:
            continue
        info, keys, created = data[p.object_ref]
        if not covers(
            grants, ["assets.read", "findings.read"], {UUID(k) for k in keys}
        ):
            continue
        digest = request_digest(
            "customer.source",
            {
                "type": "finding",
                "id": str(p.object_ref),
                "shape": [info["version"], keys, str(created)],
            },
        )
        if digest != p.source_digest or digest != m.digest:
            continue
        ctx.g.deadlines.update((utc(p.expires), utc(m.valid_until)))
        result.append(
            dict(
                ref=p.ref,
                category="finding",
                level="review",
                adviceCode="request_review",
            )
        )
    return result


async def _cases(ctx, pairs, grants, *, scopes=None):
    from collections import defaultdict
    from app.models.operations import Cycle, Incident, Link, Scope
    from app.services.operations import security
    from app.services.operations.signals import visible as incident_visible
    from app.services.operations.workflow import OPEN

    g, db = ctx.g, ctx.db
    g.rights = await security.rights(g, ctx.actor, manual_only=True, actions=("read",))
    refs = {p.object_ref for p, _ in pairs}
    incidents = {
        row.id: row
        for row in await db.scalars(
            select(Incident)
            .where(
                Incident.id.in_(refs),
                incident_visible(g),
                ~Incident.archived,
                Incident.phase.in_(OPEN),
            )
            .order_by(Incident.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    }
    if not incidents:
        return {}
    assets = defaultdict(set)
    links = defaultdict(list)
    groups = defaultdict(set)
    for case, asset in await db.execute(
        select(Scope.incident, Scope.asset).where(Scope.incident.in_(incidents.keys()))
    ):
        assets[case].add(asset)
    for link in await db.scalars(
        select(Link)
        .where(Link.incident.in_(incidents.keys()))
        .order_by(Link.id)
        .execution_options(populate_existing=True)
    ):
        links[link.incident].append(link)
        groups[link.kind].add(link.source)
    due = dict(
        (
            await db.execute(
                select(Cycle.incident, Cycle.next_due).where(
                    Cycle.incident.in_(incidents.keys()), Cycle.ended.is_(None)
                )
            )
        ).all()
    )
    resolved = {}
    for kind in sorted(groups):
        keys = sorted(groups[kind])
        for start in range(0, len(keys), 1000):
            values = await signals(
                g,
                kind,
                keys[start : start + 1000],
                limit=1000,
                permission="read",
                lock=True,
            )
            resolved.update({(kind, key): value for key, value in values.items()})
    result = {}
    if scopes is not None:
        scopes.update(assets)
    for ref, incident in incidents.items():
        if not links[ref] or not covers(
            grants, ["assets.read", "findings.read"], assets[ref]
        ):
            continue
        for link in links[ref]:
            entry = resolved.get((link.kind, link.source))
            if (
                not entry
                or entry[1] != link.keys
                or entry[0]["version"] != link.version
            ):
                break
        else:
            shape = request_digest(
                "mf.scope",
                [
                    sorted(str(a) for a in assets[ref]),
                    [[str(x.id), str(x.source), x.kind, x.keys] for x in links[ref]],
                ],
            )
            moment = due.get(ref)
            result[ref] = (
                shape,
                dict(
                    stage=incident.phase,
                    priority=incident.priority,
                    nextDueUtc=utc(moment).isoformat() if moment else None,
                ),
            )
    return result


async def _reports(ctx, pairs, grants):
    context = AccessContext(ctx.g.rt.installation, ctx.g.policy.revision, True)
    proofs = await Archive(ctx.db)._page_proofs(
        {p.object_ref for p, _ in pairs}, ctx.actor.id, context
    )
    result = {}
    for rid, (manifest, artifact) in proofs.items():
        if manifest.request.template in ("standard", "executive_v1") and covers(
            grants, ["assets.read", "findings.read", "reports.read"], manifest.assets
        ):
            shape = [artifact, manifest.request.template, str(rid)]
            result[rid] = shape, dict(template=manifest.request.template)
    return result


async def listing(ctx, kind):
    require(ctx.member.kind == "member" and ctx.observation.connected, 403)
    if kind == "asset":
        return await asset_cards(ctx)
    if kind == "finding":
        return await finding_cards(ctx)
    require(kind in ("case", "report"), 404)
    stamp = now()
    pairs = (
        await ctx.db.execute(
            select(c.Publication, c.Mandate)
            .select_from(c.Publication)
            .join(c.Recipient, c.Recipient.publication == c.Publication.id)
            .join(c.Mandate, c.Mandate.id == c.Publication.mandate)
            .where(
                c.Recipient.member == ctx.member.id,
                c.Recipient.ended.is_(None),
                c.Recipient.period == ctx.period.id,
                c.Recipient.employment == ctx.actor.access_version,
                c.Publication.period == ctx.period.id,
                c.Publication.state == "approved",
                c.Publication.expires > stamp,
                c.Publication.kind == kind,
                c.Mandate.period == ctx.period.id,
                c.Mandate.category == ("report" if kind == "report" else "source"),
                c.Mandate.revoked_at.is_(None),
                c.Mandate.valid_from <= stamp,
                c.Mandate.valid_until > stamp,
            )
            .order_by(c.Publication.ref)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    ).all()
    if not pairs:
        return []
    grants = await manual(ctx, ctx.actor.id)
    results = []
    for offset in range(0, len(pairs), 50):
        chunk = pairs[offset : offset + 50]
        records = await (
            _cases(ctx, chunk, grants)
            if kind == "case"
            else _reports(ctx, chunk, grants)
        )
        for publication, right in chunk:
            item = records.get(publication.object_ref)
            if not item:
                continue
            shape, fields = item
            digest = request_digest(
                "customer.source",
                {"type": kind, "id": str(publication.object_ref), "shape": shape},
            )
            if digest != publication.source_digest or digest != right.digest:
                continue
            ctx.g.deadlines.update((utc(publication.expires), utc(right.valid_until)))
            entry = dict(ref=publication.ref, **fields)
            if kind == "report":
                entry["approvedAt"] = utc(publication.approved_at)
            results.append(entry)
    return results


async def _manual_set(ctx, people, stamp):
    """Keep each person's independent live assignment paths separate."""
    from collections import defaultdict
    from sqlalchemy import true
    from app.models.user import User

    users = select(User.id.label("person")).where(User.id.in_(people)).subquery()
    # base_rows correlates its active group membership check to users.person.
    stmt = (
        delegation_sources.base_rows(users.c.person, stamp)
        .join_from(AccessAssignment, users, true())
        .add_columns(users.c.person, AccessAssignment.id, AccessAssignment.ends_at)
    )
    result = defaultdict(dict)
    for action, asset, person, path, end in await ctx.db.execute(stmt):
        result[person].setdefault(path, {}).setdefault(action, set()).add(asset)
        if end:
            ctx.g.deadlines.add(utc(end))
    return result


async def routed(ctx, tickets):
    """Check the assigned coordinator and each original recipient in this page."""
    from collections import defaultdict
    from app.models.operations import Permit
    from app.models.user import User
    from .security import valid_member

    require(ctx.member.kind == "coordinator", 403)
    keys = {(t.publication, t.author) for t in tickets if t.publication}
    if not keys or not ctx.observation.connected:
        return set()
    stamp = now()
    stmt = (
        select(c.Publication, c.Mandate, c.Member, User)
        .select_from(c.Publication)
        .join(c.Recipient, c.Recipient.publication == c.Publication.id)
        .join(c.Member, c.Member.id == c.Recipient.member)
        .join(User, User.id == c.Member.person)
        .join(c.Mandate, c.Mandate.id == c.Publication.mandate)
        .where(
            c.Publication.id.in_({pid for pid, _ in keys}),
            c.Publication.period == ctx.period.id,
            c.Publication.kind.in_(("asset", "finding", "case")),
            c.Publication.expires > stamp,
            c.Publication.state == "approved",
            c.Recipient.period == ctx.period.id,
            c.Recipient.ended.is_(None),
            c.Recipient.employment == User.access_version,
            c.Member.period == ctx.period.id,
            c.Member.kind == "member",
            c.Mandate.period == ctx.period.id,
            c.Mandate.category == "source",
            c.Mandate.revoked_at.is_(None),
            c.Mandate.valid_from <= stamp,
            c.Mandate.valid_until > stamp,
            c.Mandate.digest == c.Publication.source_digest,
        )
        .order_by(c.Publication.id, c.Member.id)
        .with_for_update(
            read=True, of=[c.Publication, c.Recipient, c.Mandate, c.Member]
        )
        .execution_options(populate_existing=True)
    )
    pairs = [
        (p, m, member, user)
        for p, m, member, user in await ctx.db.execute(stmt)
        if (p.id, member.id) in keys and valid_member(member, user, stamp)
    ]
    if not pairs:
        return set()
    people = {user.id for _, _, _, user in pairs}
    grants = await _manual_set(ctx, people | {ctx.actor.id}, stamp)
    coordinator = grants[ctx.actor.id]
    required = ["assets.read", "findings.read"]
    objects = defaultdict(set)
    for pub, _, _, _ in pairs:
        objects[pub.kind].add(pub.object_ref)

    shapes = {}
    if objects["asset"]:
        for a in await ctx.db.scalars(
            select(Asset)
            .where(Asset.id.in_(objects["asset"]), Asset.is_active)
            .order_by(Asset.id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        ):
            shapes["asset", a.id] = (
                [a.asset_type, a.asset_value, str(a.created_at)],
                {a.id},
            )

    if objects["finding"]:
        ctx.g.rights = {
            "read": set().union(
                *(
                    row.get("assets.read", set()) & row.get("findings.read", set())
                    for row in coordinator.values()
                )
            )
        }
        data = await signals(
            ctx.g,
            "findings",
            sorted(objects["finding"]),
            limit=len(objects["finding"]),
            permission="read",
            lock=True,
        )
        for fid, (info, refs, created) in data.items():
            shapes["finding", fid] = (
                [info["version"], refs, str(created)],
                {UUID(k) for k in refs},
            )

    permits = defaultdict(set)
    if objects["case"]:
        scope = {}
        cases = await _cases(
            ctx,
            [(p, m) for p, m, _, _ in pairs if p.kind == "case"],
            coordinator,
            scopes=scope,
        )
        for cid, (shape, _) in cases.items():
            shapes["case", cid] = (shape, scope[cid])
        for person, asset in await ctx.db.execute(
            select(Permit.person, Permit.asset)
            .join(User, User.id == Permit.person)
            .join(Asset, Asset.id == Permit.asset)
            .where(
                Permit.person.in_(people),
                Permit.action == "incidents.read",
                Permit.employment == User.access_version,
                Permit.mode == User.access_mode,
                ~Permit.revoked,
                Asset.is_active,
            )
        ):
            permits[person].add(asset)

    allowed = set()
    for p, m, member, user in pairs:
        current = shapes.get((p.kind, p.object_ref))
        if not current:
            continue
        material, assets = current
        actions = ["assets.read"] if p.kind == "asset" else required
        if not all(
            covers(grants[key], actions, assets) for key in (ctx.actor.id, user.id)
        ):
            continue
        if p.kind == "case" and not (
            ctx.g.core
            and delegation_sources.ready(user, projection=True)
            and assets <= permits[user.id]
        ):
            continue
        digest = request_digest(
            "customer.source",
            {"type": p.kind, "id": str(p.object_ref), "shape": material},
        )
        if digest == p.source_digest:
            ctx.g.deadlines.update(
                (utc(member.ends), utc(p.expires), utc(m.valid_until))
            )
            allowed.add((p.id, member.id))
    return allowed
