"""Scoped authorization contract and the unchanged legacy role adapter."""

from dataclasses import replace
from uuid import UUID

from sqlalchemy import Uuid, create_engine, insert, select

from app.core.access import (
    AccessContext,
    AccessMode,
    Action,
    DataFilter,
    Grant,
    Reason,
    Subject,
    SubjectKind,
    decide_legacy,
    decide_scoped,
    legacy_subject,
)
from app.core.permissions import Capability
from app.models.user import User, UserRole


def uid(number: int) -> UUID:
    return UUID(int=number)


INSTALLATION = uid(1)
PERSON = uid(2)
NORTH, SOUTH, SHARED, ORPHAN = (uid(n) for n in range(3, 7))
CONTEXT = AccessContext(INSTALLATION, 4, feature_available=True)
MANAGED = Subject(PERSON, SubjectKind.HUMAN, AccessMode.MANAGED, "admin", INSTALLATION)


def grant(action: Action, *assets: UUID) -> Grant:
    return Grant(PERSON, INSTALLATION, CONTEXT.revision, action, frozenset(assets))


def north_south_grants() -> list[Grant]:
    return [
        grant(Action.ASSETS_READ, NORTH, SHARED),
        grant(Action.FINDINGS_READ, NORTH, SHARED),
        grant(Action.ASSETS_READ, SOUTH, SHARED),
        grant(Action.FINDINGS_READ, SOUTH, SHARED),
        grant(Action.FINDINGS_TRIAGE, SOUTH, SHARED),
        grant(Action.SENSITIVE_READ, SOUTH, SHARED),
        grant(Action.EXPORTS_CREATE, SOUTH, SHARED),
    ]


def test_legacy_role_matrix_and_authentication_subject_types():
    expected = {
        "admin": set(Capability),
        "analyst": {Capability.SELF_SERVICE, Capability.VIEW_PLATFORM, Capability.ANALYSE},
        "viewer": {Capability.SELF_SERVICE, Capability.VIEW_PLATFORM},
        "unknown": set(),
    }
    for role, capabilities in expected.items():
        human = Subject(PERSON, SubjectKind.HUMAN, AccessMode.LEGACY, role)
        assert {cap for cap in Capability if decide_legacy(human, cap).allowed} == capabilities
        service = replace(human, kind=SubjectKind.SERVICE)
        assert {cap for cap in Capability if decide_legacy(service, cap).allowed} == (
            capabilities - {Capability.SELF_SERVICE, Capability.ADMINISTER}
        )


def test_authenticated_token_has_its_own_subject_identity():
    principal = User(id=PERSON, role=UserRole.analyst, is_active=True, access_mode="legacy")
    assert legacy_subject(principal).kind is SubjectKind.HUMAN
    setattr(principal, "is_service_token", True)
    service = legacy_subject(principal)
    assert service.kind is SubjectKind.SERVICE
    assert service.id == PERSON
    assert decide_legacy(service, Capability.ANALYSE).allowed
    assert decide_legacy(service, Capability.SELF_SERVICE).reason is Reason.HUMAN_REQUIRED


def test_legacy_gate_has_no_managed_or_system_fallback():
    for subject in (
        MANAGED,
        replace(MANAGED, mode=AccessMode.LEGACY, kind=SubjectKind.CONNECTOR),
        replace(MANAGED, mode=AccessMode.LEGACY, kind=SubjectKind.SYSTEM),
    ):
        assert all(not decide_legacy(subject, cap).allowed for cap in Capability)
    assert decide_legacy(replace(MANAGED, mode=AccessMode.LEGACY), "unknown").reason is Reason.UNKNOWN_ACTION  # type: ignore[arg-type]


def test_scoped_decisions_with_north_and_south_overlap():
    grants = north_south_grants()
    read = decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_READ, grants)
    triage = decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_TRIAGE, grants)
    export = decide_scoped(MANAGED, CONTEXT, Action.EXPORTS_CREATE, grants, additional=frozenset({Action.FINDINGS_READ}))
    assert read.allowed and read.data_filter is not None
    assert triage.allowed and triage.data_filter is not None
    assert export.allowed and export.data_filter is not None
    assert read.data_filter.asset_ids == {NORTH, SOUTH, SHARED}
    assert triage.data_filter.asset_ids == export.data_filter.asset_ids == {SOUTH, SHARED}
    assert read.data_filter.sensitive_asset_ids == {SOUTH, SHARED}
    for links, can_read, can_triage in (
        (frozenset({NORTH}), True, False),
        (frozenset({SOUTH}), True, True),
        (frozenset({SHARED}), True, True),
        (frozenset({ORPHAN}), False, False),
        (frozenset({NORTH, SOUTH}), True, False),
        (frozenset({NORTH, ORPHAN}), False, False),
        (frozenset(), False, False),
    ):
        assert read.data_filter.permits(links) is can_read
        assert triage.data_filter.permits(links) is can_triage


def test_field_selection_requires_full_coverage_at_each_level():
    decision = decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_READ, north_south_grants())
    assert decision.data_filter is not None
    ordinary, sensitive = frozenset({"status"}), frozenset({"contact"})
    for links, expected in (
        (frozenset({NORTH}), ordinary),
        (frozenset({SOUTH}), ordinary | sensitive),
        (frozenset({NORTH, SOUTH}), ordinary),
        (frozenset({ORPHAN}), frozenset()),
        (frozenset(), frozenset()),
    ):
        assert decision.data_filter.allowed_fields(links, ordinary, sensitive) == expected


def test_filter_applies_to_query_before_count_and_limit():
    from sqlalchemy import Column, Integer, MetaData, Table, func

    engine = create_engine("sqlite://")
    metadata = MetaData()
    assets = Table("sample_assets", metadata, Column("asset_id", Uuid, primary_key=True), Column("rank", Integer))
    metadata.create_all(engine)
    decision = decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_TRIAGE, north_south_grants())
    assert decision.data_filter is not None
    with engine.begin() as connection:
        connection.execute(insert(assets), [
            {"asset_id": asset, "rank": rank}
            for rank, asset in enumerate((ORPHAN, NORTH, SOUTH, SHARED))
        ])
        predicate = decision.data_filter.predicate(assets.c.asset_id)
        count = connection.scalar(select(func.count()).select_from(assets).where(predicate))
        page = connection.scalars(select(assets.c.asset_id).where(predicate).order_by(assets.c.rank).limit(1)).all()
        assert count == 2
        assert page == [SOUTH]
        empty = DataFilter(frozenset(), frozenset())
        assert connection.scalar(select(func.count()).select_from(assets).where(empty.predicate(assets.c.asset_id))) == 0
    engine.dispose()


def test_prerequisites_and_export_dataset_actions_use_same_asset():
    grants = [
        grant(Action.ASSETS_READ, NORTH, SOUTH),
        grant(Action.FINDINGS_READ, NORTH),
        grant(Action.EXPORTS_CREATE, SOUTH),
        grant(Action.REPORTS_GENERATE, SOUTH),
        grant(Action.REPORTS_READ, SOUTH),
    ]
    assert not decide_scoped(MANAGED, CONTEXT, Action.REPORTS_GENERATE, grants).allowed
    assert decide_scoped(MANAGED, CONTEXT, Action.EXPORTS_CREATE, grants).allowed
    assert not decide_scoped(
        MANAGED, CONTEXT, Action.EXPORTS_CREATE, grants, additional=frozenset({Action.FINDINGS_READ})
    ).allowed


def test_other_installations_subjects_and_revisions_never_supply_grants():
    valid = grant(Action.ASSETS_READ, NORTH)
    wrong = [
        replace(valid, subject_id=uid(9), asset_ids=frozenset({ORPHAN})),
        replace(valid, installation_id=uid(10), asset_ids=frozenset({ORPHAN})),
        replace(valid, revision=CONTEXT.revision - 1, asset_ids=frozenset({ORPHAN})),
    ]
    assert not decide_scoped(MANAGED, CONTEXT, Action.ASSETS_READ, wrong).allowed
    result = decide_scoped(MANAGED, CONTEXT, Action.ASSETS_READ, [valid, *wrong])
    assert result.data_filter is not None
    assert result.data_filter.asset_ids == {NORTH}
    assert not decide_scoped(replace(MANAGED, installation_id=uid(10)), CONTEXT, Action.ASSETS_READ, [valid]).allowed


def test_unavailable_entitlement_and_unclassified_operations_fail_closed():
    grants = north_south_grants()
    assert decide_scoped(MANAGED, replace(CONTEXT, feature_available=False), Action.ASSETS_READ, grants).reason is Reason.FEATURE_UNAVAILABLE
    assert decide_scoped(MANAGED, CONTEXT, "unknown", grants).reason is Reason.UNKNOWN_ACTION  # type: ignore[arg-type]
    assert decide_scoped(MANAGED, CONTEXT, Action.SENSITIVE_READ, grants).reason is Reason.UNKNOWN_ACTION
    assert decide_scoped(MANAGED, CONTEXT, Action.ASSETS_READ, []).reason is Reason.NO_SCOPE
    for kind in (SubjectKind.SERVICE, SubjectKind.CONNECTOR, SubjectKind.SYSTEM):
        assert not decide_scoped(replace(MANAGED, kind=kind), CONTEXT, Action.ASSETS_READ, grants).allowed


def test_revocation_recomputes_without_inheriting_legacy_role():
    grants = north_south_grants()
    assert decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_TRIAGE, grants).allowed
    remaining = grants[:2]
    read = decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_READ, remaining)
    assert read.data_filter is not None
    assert read.data_filter.asset_ids == {NORTH, SHARED}
    assert not decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_TRIAGE, remaining).allowed
    assert not decide_legacy(MANAGED, Capability.VIEW_PLATFORM).allowed


async def test_old_http_handlers_reject_a_managed_subject(client, auth_headers_admin, monkeypatch):
    from app.api import deps

    monkeypatch.setattr(deps, "legacy_subject", lambda principal: replace(MANAGED, id=principal.id))
    for method, path in (
        ("GET", "/api/v1/assets"),
        ("GET", "/api/v1/dns/observations"),
        ("GET", "/api/v1/dns-security/observations"),
        ("GET", "/api/v1/jobs"),
        ("GET", "/api/v1/exports/audit_log"),
        ("GET", "/api/v1/settings"),
        ("GET", "/api/v1/auth/me"),
    ):
        response = await client.request(method, path, headers=auth_headers_admin)
        assert response.status_code == 403, (path, response.text)



def test_malformed_policy_facts_are_rejected():
    human = replace(MANAGED, mode=AccessMode.LEGACY)
    raw_service = replace(human, kind="service")  # type: ignore[arg-type]
    assert not decide_legacy(raw_service, Capability.ADMINISTER).allowed
    assert not decide_legacy(raw_service, Capability.SELF_SERVICE).allowed
    unknown_installation = replace(CONTEXT, installation_id=None)  # type: ignore[arg-type]
    orphan_subject = replace(MANAGED, installation_id=None)
    assert not decide_scoped(orphan_subject, unknown_installation, Action.ASSETS_READ, []).allowed
    invalid_feature = replace(CONTEXT, feature_available="unknown")  # type: ignore[arg-type]
    assert not decide_scoped(MANAGED, invalid_feature, Action.ASSETS_READ, north_south_grants()).allowed
    result = decide_scoped(MANAGED, CONTEXT, Action.FINDINGS_READ, north_south_grants())
    assert result.data_filter is not None
    assert result.data_filter.allowed_fields(frozenset({NORTH}), frozenset({"contact"}), frozenset({"contact"})) == frozenset()
