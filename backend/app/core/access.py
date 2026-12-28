"""Authorization decisions for authenticated principals.

The live adapter serves the existing role model. Scoped decisions below are
pure policy functions used by the internal session boundary. Public data
handlers still reject managed subjects. Authentication, credential onboarding, MFA,
demo restrictions and existing resource-specific checks remain at their
current boundaries. Neither a request nor a licence can select managed mode.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from uuid import UUID

from sqlalchemy.sql.elements import ColumnElement

from app.core.permissions import Capability, role_holds
from app.models.user import User, role_name


class SubjectKind(str, Enum):
    HUMAN = "human"
    SERVICE = "service"
    CONNECTOR = "connector"
    SYSTEM = "system"


class AccessMode(str, Enum):
    LEGACY = "legacy"
    MANAGED = "managed"


class Action(str, Enum):
    ASSETS_READ = "assets.read"
    FINDINGS_READ = "findings.read"
    FINDINGS_TRIAGE = "findings.triage"
    DASHBOARD_READ = "dashboard.read"
    REPORTS_READ = "reports.read"
    REPORTS_GENERATE = "reports.generate"
    EXPORTS_CREATE = "exports.create"
    SENSITIVE_READ = "sensitive.read"


class Reason(str, Enum):
    ALLOWED = "allowed"
    ROLE_REQUIRED = "role_required"
    HUMAN_REQUIRED = "human_required"
    LEGACY_REQUIRED = "legacy_required"
    SUBJECT_FORBIDDEN = "subject_forbidden"
    UNKNOWN_ACTION = "unknown_action"
    FEATURE_UNAVAILABLE = "feature_unavailable"
    NO_SCOPE = "no_scope"


@dataclass(frozen=True)
class Subject:
    id: UUID
    kind: SubjectKind
    mode: AccessMode | None
    role: str | None = None
    installation_id: UUID | None = None


@dataclass(frozen=True)
class AccessContext:
    installation_id: UUID
    revision: int
    # The caller will resolve this from the three EAM entitlements and their
    # current state. Missing/unavailable/expired must pass False.
    feature_available: bool = False


@dataclass(frozen=True)
class Grant:
    # Resolved effective assignment for a single subject and installation at the
    # current policy revision. Group expansion belongs to the data layer.
    subject_id: UUID
    installation_id: UUID
    revision: int
    action: Action
    asset_ids: frozenset[UUID]
    delegated: bool = False


@dataclass(frozen=True)
class DataFilter:
    asset_ids: frozenset[UUID]
    sensitive_asset_ids: frozenset[UUID]

    def predicate(self, asset_id: ColumnElement[UUID]) -> ColumnElement[bool]:
        """Filter a canonical asset-ID column before SQL counts and pagination.

        For a record linked to multiple assets, the data layer must establish
        all of those links and require full coverage. This predicate applies
        to a single proven asset ID only.
        """
        return asset_id.in_(self.asset_ids)

    def permits(self, linked_asset_ids: frozenset[UUID]) -> bool:
        return bool(linked_asset_ids) and linked_asset_ids <= self.asset_ids

    def allowed_fields(
        self,
        linked_asset_ids: frozenset[UUID],
        ordinary: frozenset[str],
        sensitive: frozenset[str],
    ) -> frozenset[str]:
        """Select from reviewed server-defined field allowlists.

        The serializer supplies safe, disjoint allowlists and sanitises values.
        Secrets, unreviewed payloads and arbitrary client-selected fields never
        belong in either list. The result is field names, not ORM data.
        """
        if not self.permits(linked_asset_ids):
            return frozenset()
        if linked_asset_ids <= self.sensitive_asset_ids:
            return ordinary | sensitive
        return ordinary - sensitive


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    data_filter: DataFilter | None = None


def legacy_subject(principal: User) -> Subject:
    """Use persisted account mode; service credentials remain independent.

    No legacy endpoint accepts a managed or unknown mode. The service marker
    comes from the authenticated token resolver, which creates a synthetic
    principal rather than reading a user row.
    """
    if getattr(principal, "is_service_token", False) is True:
        return Subject(principal.id, SubjectKind.SERVICE, AccessMode.LEGACY, role_name(principal.role))
    try:
        mode = AccessMode(getattr(principal, "access_mode", None))
    except (ValueError, TypeError):
        mode = None
    return Subject(principal.id, SubjectKind.HUMAN, mode, role_name(principal.role))


def decide_legacy(subject: Subject, capability: Capability) -> Decision:
    """Operation gate for legacy handlers, with no managed-mode fallback."""
    if not isinstance(capability, Capability):
        return Decision(False, Reason.UNKNOWN_ACTION)
    if subject.mode is not AccessMode.LEGACY:
        return Decision(False, Reason.LEGACY_REQUIRED)
    if subject.kind is not SubjectKind.HUMAN and subject.kind is not SubjectKind.SERVICE:
        return Decision(False, Reason.SUBJECT_FORBIDDEN)
    if subject.kind is SubjectKind.SERVICE:
        if capability is Capability.SELF_SERVICE:
            return Decision(False, Reason.HUMAN_REQUIRED)
        if capability is Capability.ADMINISTER:
            return Decision(False, Reason.ROLE_REQUIRED)
    if not role_holds(subject.role, capability):
        return Decision(False, Reason.ROLE_REQUIRED)
    return Decision(True, Reason.ALLOWED)


# Each value includes every transitive prerequisite. It must hold on the same
# asset as the requested action. Exporting findings requires the additional
# FINDINGS_READ requirement supplied by the dataset adapter.
_REQUIREMENTS: Mapping[Action, frozenset[Action]] = {
    Action.ASSETS_READ: frozenset(),
    Action.FINDINGS_READ: frozenset({Action.ASSETS_READ}),
    Action.FINDINGS_TRIAGE: frozenset({Action.FINDINGS_READ, Action.ASSETS_READ}),
    Action.DASHBOARD_READ: frozenset({Action.FINDINGS_READ, Action.ASSETS_READ}),
    Action.REPORTS_READ: frozenset({Action.FINDINGS_READ, Action.ASSETS_READ}),
    Action.REPORTS_GENERATE: frozenset({Action.REPORTS_READ, Action.FINDINGS_READ, Action.ASSETS_READ}),
    Action.EXPORTS_CREATE: frozenset({Action.ASSETS_READ}),
    Action.SENSITIVE_READ: frozenset({Action.ASSETS_READ}),
}


DELEGABLE = frozenset({Action.ASSETS_READ, Action.FINDINGS_READ, Action.FINDINGS_TRIAGE,
                        Action.DASHBOARD_READ})


def action_requirements(action: Action) -> frozenset[Action]:
    """Return the reviewed transitive data-action prerequisites."""
    return _REQUIREMENTS[action]


def decide_scoped(
    subject: Subject,
    context: AccessContext,
    action: Action,
    grants: Iterable[Grant],
    *,
    additional: frozenset[Action] = frozenset(),
) -> Decision:
    """Compute a scoped data plan using explicit testable policy facts.

    Only trusted adapters may construct these facts. A grant of sensitive.read alone
    does not constitute a data action.
    """
    if (
        not isinstance(action, Action)
        or action is Action.SENSITIVE_READ
        or any(not isinstance(item, Action) for item in additional)
    ):
        return Decision(False, Reason.UNKNOWN_ACTION)
    if (
        subject.mode is not AccessMode.MANAGED
        or subject.kind is not SubjectKind.HUMAN
        or not isinstance(context.installation_id, UUID)
        or subject.installation_id != context.installation_id
    ):
        return Decision(False, Reason.SUBJECT_FORBIDDEN)
    if context.feature_available is not True:
        return Decision(False, Reason.FEATURE_UNAVAILABLE)

    by_action: dict[Action, set[UUID]] = {}
    independent: dict[Action, set[UUID]] = {}
    for grant in grants:
        if (
            grant.subject_id == subject.id
            and grant.installation_id == context.installation_id
            and grant.revision == context.revision
            and isinstance(grant.action, Action)
        ):
            if not grant.delegated:
                independent.setdefault(grant.action, set()).update(grant.asset_ids)
            if not grant.delegated or grant.action in DELEGABLE:
                by_action.setdefault(grant.action, set()).update(grant.asset_ids)

    required = {action, *additional}
    for item in tuple(required):
        required.update(action_requirements(item))
    if not required <= DELEGABLE:
        by_action = independent
    allowed = set.intersection(*(by_action.get(item, set()) for item in required))
    if not allowed:
        return Decision(False, Reason.NO_SCOPE)
    sensitive = allowed.intersection(independent.get(Action.SENSITIVE_READ, set()),
                                     *(independent.get(item, set()) for item in required))
    return Decision(True, Reason.ALLOWED, DataFilter(frozenset(allowed), frozenset(sensitive)))
