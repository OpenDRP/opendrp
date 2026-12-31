"""Closed-world SQL projections for the internal managed data service.

Asset matching for display and cleanup does
not prove that every key on a row is inside a particular grant.
"""
from typing import Any
from uuid import UUID

from sqlalchemy import (
    String, Uuid, and_, any_, bindparam, case, cast, func, literal, or_, select,
)
from sqlalchemy.dialects.postgresql import ARRAY

from app.core.access import DataFilter
from app.models.asset import Asset
from app.models.breach import Breach
from app.models.dns_observation import DNSObservation
from app.models.finding import Finding
from app.models.phishing import PhishingDomain
from app.models.source_observation import SourceObservation
from app.services.asset_matching import email_domain_key

MODELS: dict[str, Any] = {
    "assets": Asset, "breaches": Breach, "dns": DNSObservation, "phishing": PhishingDomain,
    "exposure": SourceObservation, "findings": Finding,
}
_LEVELS = ("low", "medium", "high", "critical", "info", "unknown")
_STATES = ("active", "investigating", "resolved", "observed", "current", "stale",
           "expired", "takedown_requested", "taken_down")
_RECORDS = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR", "SRV", "DS", "DNSKEY")
HOST = r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"


def _known(column: Any, allowed: tuple[str, ...]) -> Any:
    return case((column.in_(allowed), column), else_="unknown")


def _member(ids: frozenset[UUID], postgres: bool) -> Any:
    if postgres:
        # One array parameter regardless of how many grants overlap.
        return Asset.id == any_(bindparam(None, list(ids), type_=ARRAY(Uuid())))
    return Asset.id.in_(ids)


def _public_name() -> Any:
    return case((and_(Asset.asset_type == "domain", Asset.asset_value == Asset.normalized_value,
                      Asset.normalized_value.regexp_match(HOST)), Asset.normalized_value),
                else_="Restricted")


def _key(column: Any) -> Any:
    return func.lower(func.rtrim(func.trim(column), "."))


def _identities(scope: DataFilter, postgres: bool, triage: frozenset[UUID], *, anonymous: bool = False) -> Any:
    # Check uniqueness against the whole installation BEFORE restricting by
    # membership. Otherwise an ambiguous key looks unique to a limited reader.
    key = _key(Asset.asset_value)
    unique = (select(key.label("key")).group_by(key).having(func.count() == 1)).subquery()
    if anonymous:
        # An internal anchor only carries identity and temporal evidence.
        # Do not run display-name regexes, or derive editing rights, per key.
        return select(
            Asset.id, key.label("key"), Asset.updated_at, Asset.created_at,
            cast(Asset.asset_type, String).label("type"),
            (Asset.asset_value == Asset.normalized_value).label("canonical"),
        ).join(unique, unique.c.key == key).where(_member(scope.asset_ids, postgres)).cte()
    return select(
        Asset.id, key.label("key"), Asset.updated_at, Asset.created_at,
        cast(Asset.asset_type, String).label("type"), _public_name().label("name"),
        (Asset.asset_value == Asset.normalized_value).label("canonical"),
        _member(scope.sensitive_asset_ids, postgres).label("sensitive"),
        _member(triage, postgres).label("triage"),
    ).join(unique, unique.c.key == key).where(_member(scope.asset_ids, postgres)).cte(None if anonymous else "identities")


def _links(dataset: str) -> tuple[list[tuple[Any, tuple[str, ...]]], list[Any]]:
    """Keys on the same row are conjunctive, never fallback alternatives."""
    addresses = ("domain", "ip_address", "email_account")
    if dataset == "breaches":
        domain = func.coalesce(Breach.matched_domain, email_domain_key(Breach.matched_email))
        return [(domain, ("domain",)), (Breach.matched_email, ("email_account",))], [
            or_(Breach.matched_email.is_(None),
                and_(Breach.matched_email.regexp_match(r"^[^@ ]+@[^@ ]+$"),
                     _key(domain) == email_domain_key(Breach.matched_email))),
        ]
    if dataset == "dns":
        return [(DNSObservation.subject, ("domain", "ip_address")),
                (DNSObservation.value, ("domain", "ip_address"))], []
    if dataset == "phishing":
        # Do not silently drop a conflicting candidate association when
        # deciding whether the candidate (including its score) is disclosable.
        conflict = select(SourceObservation.id).where(
            SourceObservation.candidate_id == PhishingDomain.id,
            or_(SourceObservation.module != "phishing",
                _key(SourceObservation.matched_asset) != _key(PhishingDomain.matched_asset)),
        ).exists()
        return [(PhishingDomain.matched_asset, addresses),
                (PhishingDomain.original_domain, ("domain",))], [~conflict]
    if dataset == "exposure":
        return [(SourceObservation.matched_asset, addresses)], [
            SourceObservation.module == "exposure", SourceObservation.candidate_id.is_(None),
        ]
    if dataset == "findings":
        return [(Finding.matched_asset, addresses)], []
    raise ValueError("unsupported scope")


def projection(dataset: str, scope: DataFilter, postgres: bool, *, related: UUID | None = None,
               triage: frozenset[UUID] | None = None, anchors: bool = False) -> Any:
    """Single source for lists, detail, history, totals, export and write eligibility."""
    model = MODELS[dataset]
    fields = [model.id, model.created_at]
    if dataset == "assets":
        return select(
            *fields, cast(Asset.asset_type, String).label("kind"), _public_name().label("label"),
            case((Asset.is_active, "active"), else_="inactive").label("status"),
            _known(Asset.criticality, _LEVELS).label("level"),
            case((and_(_member(scope.sensitive_asset_ids, postgres),
                       Asset.asset_value == Asset.normalized_value,
                       Asset.asset_type.in_(("domain", "ip_address", "email_account"))),
                  Asset.normalized_value)).label("contact"),
        ).where(_member(scope.asset_ids, postgres))

    keys, conditions = _links(dataset)
    identities = _identities(scope, postgres, triage or frozenset(), anonymous=anchors)
    stmt = select().select_from(model)
    linked, sensitive, editable = [], [], []
    for i, (column, types) in enumerate(keys):
        ref = identities.alias(None if anchors else f"link_{i}")
        stmt = stmt.outerjoin(ref, ref.c.key == _key(column))
        # A re-created or edited asset is not evidence for an earlier row.
        valid = and_(ref.c.id.is_not(None), ref.c.canonical,
                     ref.c.type.in_(types), ref.c.created_at < model.created_at,
                     ref.c.updated_at <= model.created_at)
        conditions.append(or_(column.is_(None), valid) if i else valid)
        linked.append(ref.c.id)
        if anchors:
            continue
        sensitive.append(or_(column.is_(None), ref.c.sensitive))
        editable.append(or_(column.is_(None), ref.c.triage))
        if i == 0:
            fields.append(ref.c.name.label("label"))
    if anchors:
        # Internal callers need the exact same conjunctive, unambiguous IDs.
        return stmt.with_only_columns(model.id, *[item.label(f"asset_{n}") for n, item in enumerate(linked)]).where(*conditions)
    if related is not None:
        conditions.append(or_(*(column == related for column in linked)))
    if triage is not None:
        fields.append(and_(*editable).label("can_triage"))
    reveal = and_(*sensitive)
    fields.extend([literal(dataset).label("kind"), _known(model.status, _STATES).label("status")])
    if dataset == "breaches":
        fields.extend([
            _known(Breach.severity, _LEVELS).label("level"), Breach.breach_date.label("date"),
            case((reveal, Breach.matched_email)).label("contact"),
            case((reveal, Breach.data_classes)).label("classes"),
        ])
    elif dataset == "phishing":
        fields.extend([
            case((PhishingDomain.confidence.between(0, 100), PhishingDomain.confidence)).label("score"),
            case((reveal, PhishingDomain.urlscan_final_url)).label("url"),
        ])
    elif dataset == "dns":
        fields.append(_known(DNSObservation.record_type, _RECORDS).label("record_type"))
    return stmt.with_only_columns(*fields).where(*conditions)
