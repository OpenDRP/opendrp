"""License state and feature decisions, independent of user authorization."""

from datetime import datetime
from typing import Literal, Mapping

from app.licensing.verifier import LicenseClaims

Edition = Literal["community", "enterprise", "mssp"]
LicenseState = Literal["community", "active", "grace", "expired", "invalid", "unavailable"]

EXECUTIVE_FEATURE = "reports.executive_brief"
ACCESS_FEATURES: Mapping[str, Edition] = {
    "access.custom_roles": "enterprise",
    "access.user_groups": "enterprise",
    "access.asset_scopes": "enterprise",
}
SCIM_FEATURE = "access.scim"
SESSION_POLICY_FEATURE = "access.session_policies"
AUDIT_FEATURES: Mapping[str, Edition] = {
    "audit.advanced": "enterprise", "audit.integrity": "enterprise",
    "audit.archiving": "enterprise", "audit.siem_delivery": "enterprise",
}
MF_FEATURES: Mapping[str, Edition] = {
    "mssp.registry": "mssp", "mssp.service_access": "mssp",
    "mssp.customer_portal": "mssp",
}
FEATURES: Mapping[str, Edition] = {
    **AUDIT_FEATURES,
    "incidents.case_management": "enterprise", "incidents.sla": "enterprise",
    EXECUTIVE_FEATURE: "enterprise", **ACCESS_FEATURES, SESSION_POLICY_FEATURE: "enterprise",
    SCIM_FEATURE: "enterprise",
}
_EDITION_RANK = {"community": 0, "enterprise": 1, "mssp": 2}


def state_at(claims: LicenseClaims, now: datetime) -> LicenseState:
    if now < claims.start:
        return "invalid"
    if now < claims.end:
        return "active"
    if now < claims.grace_end:
        return "grace"
    return "expired"


def allows_feature(
    claims: LicenseClaims | None,
    state: LicenseState,
    feature: str,
    features: Mapping[str, Edition] = FEATURES,
) -> bool:
    required = features.get(feature)
    if required is None or claims is None or state not in {"active", "grace"}:
        return False
    return _EDITION_RANK[claims.edition] >= _EDITION_RANK[required]


def replacement_allowed(old: LicenseClaims, new: LicenseClaims) -> bool:
    if old.customer_id != new.customer_id or new.end < old.end:
        return False
    if _EDITION_RANK[new.edition] < _EDITION_RANK[old.edition]:
        return False
    return new.limits.get("max_tenants", 0) >= old.limits.get("max_tenants", 0)
