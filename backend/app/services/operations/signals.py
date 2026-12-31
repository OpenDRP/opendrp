"""Re-use the approved per-dataset binding rules for every disclosure."""

from collections import defaultdict
from uuid import UUID
from sqlalchemy import String, cast, func, select, exists, or_, and_, union_all
from app.core.access import DataFilter
from app.models.operations import Incident, Link, Scope
from app.services.access_projection import MODELS, projection
from app.services.evidence.control import digest
from .dto import require

FIELDS = {
    "findings": ("module", "finding_kind", "connector_name", "dedup_key", "payload"),
    "breaches": (
        "source_id",
        "breach_name",
        "exposure_kind",
        "severity",
        "data_classes",
    ),
    "phishing": (
        "phishing_domain",
        "detection_source",
        "signals",
        "confidence",
        "verdict",
    ),
    "dns": ("observation_type", "subject", "record_type", "value", "source"),
    "exposure": ("source", "observation_key", "subject", "payload"),
}


def anchors(db, kind, ids):
    return projection(
        kind,
        DataFilter(frozenset(ids), frozenset()),
        db.get_bind().dialect.name == "postgresql",
        anchors=True,
    )


def material(value):
    if isinstance(value, dict):
        return {
            k: material(v)
            for k, v in value.items()
            if k
            not in {
                "last_seen",
                "last_seen_at",
                "title",
                "status",
                "count",
                "updated_at",
            }
        }
    if isinstance(value, list):
        return sorted([material(v) for v in value], key=digest)
    return value


async def signals(
    g, kind, source_ids=None, *, limit=50, asset=None, permission="create", lock=False
):
    ids = g.assets(permission)
    if not ids:
        return {}
    model = MODELS[kind]
    stmt = anchors(g.db, kind, ids).add_columns(model)
    if source_ids is not None:
        stmt = stmt.where(model.id.in_(source_ids))
    if asset:
        keys = anchors(g.db, kind, ids).subquery()
        stmt = stmt.where(
            model.id.in_(
                select(keys.c.id).where(or_(*(k == asset for k in list(keys.c)[1:])))
            )
        )
    if lock:
        stmt = stmt.with_for_update(of=model, read=True)
    rows = await g.db.execute(
        stmt.order_by(model.id).limit(limit).execution_options(populate_existing=True)
    )
    result = {}
    for sid, *refs, row in rows:
        keys = sorted(str(k) for k in refs if k)
        sig = digest(
            [
                1,
                str(g.rt.installation),
                kind,
                str(sid),
                keys,
                material([getattr(row, k) for k in FIELDS[kind]]),
            ]
        )
        result[sid] = (dict(id=str(sid), kind=kind, version=sig), keys, row.created_at)
    return result


async def resolve(g, refs, permission):
    groups = defaultdict(set)
    for ref in refs:
        groups[ref.kind].add(ref.id)
    require(sum(map(len, groups.values())) == len(refs), 422)
    result = {}
    for kind in sorted(groups):
        for key, value in (
            await signals(g, kind, groups[kind], permission=permission, lock=True)
        ).items():
            result[kind, key] = value
    require(len(result) == len(refs), 404)
    for ref in refs:
        require(ref.version == result[ref.kind, ref.id][0]["version"], 412)
    return result


def covered(ids):
    return and_(
        exists(select(Scope.asset).where(Scope.incident == Incident.id)),
        ~exists(
            select(Scope.asset).where(
                Scope.incident == Incident.id, Scope.asset.not_in(ids)
            )
        ),
    )


def same_keys(refs, stored_keys=Link.keys):
    """Compare the complete ordered multiset, including repeated DNS keys.

    A second key that disappears, or moves to another authorized object,
    must not leave a case count or a replay visible before reconciliation.
    """
    keys = list(refs.c)[1:]
    first = func.replace(cast(keys[0], String), "-", "")
    stored = func.replace(stored_keys[0].as_string(), "-", "")
    count = func.json_array_length(stored_keys)
    single = and_(count == 1, first == stored)
    if len(keys) == 1:
        return single
    if len(keys) != 2:
        raise ValueError("unknown source key layout")
    second = func.replace(cast(keys[1], String), "-", "")
    other = func.replace(stored_keys[1].as_string(), "-", "")
    return or_(
        and_(keys[1].is_(None), single),
        and_(
            count == 2,
            or_(
                and_(first == stored, second == other),
                and_(first == other, second == stored),
            ),
        ),
    )


def narrow_visible(db, ids):
    """Start from granted assets, then check *all* bindings on each candidate.

    The leading (asset, incident) index supplies only a superset. A case with
    any other inaccessible key, including one absent from a source, must
    still be rejected. Bound the source probe to this short list as well.
    """
    candidates = (
        select(Scope.incident).where(Scope.asset.in_(ids))
        .distinct().cte().prefix_with("MATERIALIZED")
    )
    links = (
        select(Link.incident, Link.kind, Link.source, Link.keys, Link.missing)
        .where(Link.incident.in_(select(candidates.c.incident)))
        .cte().prefix_with("MATERIALIZED")
    )
    scoped = (
        select(Scope.incident, Scope.asset)
        .where(Scope.incident.in_(select(candidates.c.incident)))
        .cte().prefix_with("MATERIALIZED")
    )
    edge = links.c
    rejected = [
        select(scoped.c.incident).where(scoped.c.asset.not_in(ids)),
        select(edge.incident).where(or_(edge.missing, edge.kind.not_in(FIELDS))),
    ]
    for kind in FIELDS:
        wanted = select(edge.source).where(edge.kind == kind)
        refs = anchors(db, kind, ids).where(MODELS[kind].id.in_(wanted)).subquery()
        rows = select(edge.incident).outerjoin(refs, refs.c.id == edge.source)
        invalid = [refs.c.id.is_(None), same_keys(refs, edge["keys"]).is_not(True)]
        for col in list(refs.c)[1:]:
            key = scoped.alias()
            rows = rows.outerjoin(
                key, and_(key.c.incident == edge.incident, key.c.asset == col)
            )
            invalid.append(and_(col.is_not(None), key.c.asset.is_(None)))
        rejected.append(rows.where(edge.kind == kind, or_(*invalid)))
    return Incident.id.in_(
        select(edge.incident).where(edge.incident.not_in(union_all(*rejected)))
    )


def collection_visible(g, permission="read"):
    """Reject the union of all unsafe links, including unknown and missing kinds.

    Reproject each dataset once per statement, not once per incident. Each
    non-null key must still belong to this incident's historical scope. No
    cross-request cache or grant inferred from a materialized link is used.
    """
    ids = g.assets(permission)
    if not ids:
        return False
    if len(ids) <= 64 and g.db.get_bind().dialect.name == "postgresql":
        return narrow_visible(g.db, ids)
    rejected = [
        select(Link.incident).where(or_(Link.missing, Link.kind.not_in(FIELDS)))
    ]
    for kind in FIELDS:
        refs = anchors(g.db, kind, ids).subquery()
        rows = select(Link.incident).outerjoin(refs, refs.c.id == Link.source)
        invalid = [refs.c.id.is_(None), same_keys(refs).is_not(True)]
        for col in list(refs.c)[1:]:
            key = Scope.__table__.alias()
            rows = rows.outerjoin(
                key, and_(key.c.incident == Link.incident, key.c.asset == col)
            )
            invalid.append(and_(col.is_not(None), key.c.asset.is_(None)))
        rejected.append(rows.where(Link.kind == kind, or_(*invalid)))
    return and_(
        covered(ids),
        exists(select(Link.id).where(Link.incident == Incident.id)),
        Incident.id.not_in(union_all(*rejected)),
    )


def visible(g, permission="read", *, within=None):
    ids = g.assets(permission)
    if within is not None:
        # The pre-read can only narrow the authoritative grants. covered()
        # still checks every key in the same statement as the source joins.
        ids = ids.intersection(within)
    if not ids:
        return False
    # Every historical key stays in the intersection. Reprojection also handles a
    # removed source, conflicting keys and asset recreation before the next sweep.
    permitted = []
    for kind in FIELDS:
        refs = anchors(g.db, kind, ids).subquery()
        permitted.append(
            and_(
                Link.kind == kind,
                exists(
                    select(refs.c.id)
                    .where(
                        refs.c.id == Link.source,
                        same_keys(refs),
                        *(
                            or_(
                                col.is_(None),
                                exists(
                                    select(Scope.asset)
                                    .where(
                                        Scope.incident == Link.incident,
                                        Scope.asset == col,
                                    )
                                    .correlate(Link, refs)
                                ),
                            )
                            for col in list(refs.c)[1:]
                        ),
                    )
                    .correlate(Link)
                ),
            )
        )
    return and_(
        covered(ids),
        exists(select(Link.id).where(Link.incident == Incident.id)),
        ~exists(
            select(Link.id).where(
                Link.incident == Incident.id, or_(Link.missing, ~or_(*permitted))
            )
        ),
    )


async def current(g, i, links):
    groups = defaultdict(set)
    for link in links:
        groups[link.kind].add(link.source)
    resolved = {}
    for kind in sorted(groups):
        result = await signals(
            g, kind, groups[kind], limit=len(groups[kind]), permission="read", lock=True
        )
        require(len(result) == len(groups[kind]), 404)
        resolved.update({(kind, sid): data for sid, data in result.items()})
    changed = []
    for link in links:
        ref, keys, _ = resolved[link.kind, link.source]
        require(link.keys == keys, 404)
        if ref["version"] != link.version:
            changed.append((link, ref["version"]))
    return changed


def keyset(rows):
    return {UUID(asset) for _, keys, _ in rows.values() for asset in keys}
