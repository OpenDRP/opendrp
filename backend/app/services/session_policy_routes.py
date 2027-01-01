"""Explicit route classification for regulated humans in the closed composition.

Protected operations consume confirmations inside their effect transaction.
Unknown route templates remain closed for regulated families.
"""
from dataclasses import dataclass

from app.core.permissions import Capability
from app.core.exceptions import ForbiddenException
from app.models.session_policy import FamilyAssurance


# Exact route templates, not client-supplied paths, labels or activity signals.
_SAFE = frozenset({
    *(("GET", "/customer/" + path) for path in (
        "me", "overview", "appearance", "appearance/{slot}", "cards/{ref}",
        "tickets", "tickets/{ref}", "notifications",
    )),
    *(("POST", "/customer/" + path) for path in (
        "cards/query", "reports/query", "reports/{ref}/download", "tickets", "tickets/{ref}/actions",
        "notifications/{ref}/seen", "confirm", "admin/query", "admin/preview",
        "admin/apply", "admin/isolate",
    )),
    *(("POST", "/" + mode + "/" + action) for mode in ("service-link", "provider")
      for action in ("preview", "confirm", "apply")),
    *(("GET", "/provider/" + page) for page in ("customers", "customers/{ref}", "capacity", "requests")),
    ("GET", "/service-link/status"), ("GET", "/service-link/history"), ("GET", "/service-view/{grant_ref}"),
    ("POST", "/service-link/isolate"), ("POST", "/service-link/session"), ("POST", "/provider/meeting"),
    *(("GET", "/operations/" + path) for path in ("status", "incidents/{id}", "policies")),
    *(("POST", "/operations/" + path) for path in (
        "queries", "queue", "signals", "incidents", "metrics", "reports", "assignees",
        "incidents/{id}/commands", "incidents/{id}/tasks", "incidents/{id}/tasks/{task}/commands",
        "incidents/{id}/timeline",
    )),
    *(("POST", "/operations/" + group + "/" + step) for group in (
        "assignments", "links", "priorities", "decisions", "cycles",
        "policies", "access", "batches", "exports", "recovery",
    ) for step in ("preview", "apply")),
    ("GET","/audit/evidence/status"), ("POST","/audit/evidence/queries"),
    *(("POST","/audit/evidence/"+path+"/"+step) for path in
        ("cases","queries","controls","reconciliation","segments","downloads","revocations")
        for step in ("preview","apply")),
    ("GET", "/auth/me"), ("GET", "/auth/mfa"),
    ("POST", "/auth/mfa/setup"), ("GET", "/auth/mfa/qr"), ("POST", "/auth/mfa/enable"),
    ("POST", "/auth/password"), ("GET", "/auth/sessions"), ("DELETE", "/auth/sessions/{family_id}"),
    ("POST", "/auth/mfa/disable"), ("POST", "/auth/mfa/recovery-codes/rotate"),
    ("POST", "/auth/sessions/revoke-others"), ("GET", "/auth/security-activity"),
    ("GET", "/access/me"), ("GET", "/access/choices"), ("GET", "/access/actions"),
    ("GET", "/access/objects/{kind}"), ("GET", "/access/effective/{subject}"),
    ("POST", "/access/preview"), ("POST", "/access/page"), ("POST", "/access/detail/{item}"),
    ("POST", "/access/facets"), ("GET", "/access/dashboard"), ("POST", "/access/triage"),
    ("POST", "/access/reauth/export"), ("POST", "/access/reauth/sensitive"),
    ("POST", "/access/reauth/report-submit"), ("POST", "/access/reauth/report-download"),
    ("POST", "/access/export"), ("GET", "/access/reports/capabilities"),
    ("GET", "/access/reports/jobs"), ("GET", "/access/reports"), ("GET", "/access/reports/{item}"),
    ("POST", "/access/reports"), ("GET", "/access/reports/{item}/pdf"),
    ("DELETE", "/access/reports/{item}"),
    ("GET", "/access/delegation/limits"), ("GET", "/access/delegation/me"),
    ("GET", "/access/delegation/candidates"), ("GET", "/access/delegation/issued"),
    ("POST", "/access/delegation/limits/preview"), ("POST", "/access/delegation/grants/preview"),
    ("GET", "/access/reviews"), ("GET", "/access/reviews/options"), ("POST", "/access/reviews/preview"),
    ("GET", "/access/scim"), ("POST", "/access/scim/preview"), ("POST", "/access/scim/apply"),
    ("GET", "/access/identity"), ("POST", "/access/identity/preview"),
    ("GET", "/access/session-policies"), ("POST", "/access/session-policies/preview"),
    ("POST", "/access/session-policies/apply"), ("GET", "/access/session-policies/provider"),
    ("POST", "/access/session-policies/provider/preview"), ("POST", "/access/session-policies/provider/apply"),
    ("POST", "/access/reauth/provider-assurance"),
    ("POST", "/access/session-policies/transition/preview"), ("POST", "/access/session-policies/transition/apply"),
    ("POST", "/access/reauth/policy-transition"),
    ("POST", "/access/reauth/administrative"), ("POST", "/access/reauth/global"),
    ("POST", "/access/reauth/oidc/start"), ("POST", "/access/reauth/oidc/complete"),
    ("POST", "/access/reauth/oidc/enroll"),
    ("POST", "/access/enrollment"), ("POST", "/access/apply"),
    ("POST", "/access/delegation/limits/apply"), ("POST", "/access/delegation/grants/apply"),
    ("POST", "/access/reviews/apply"), ("POST", "/access/identity/apply"),
})


@dataclass(frozen=True)
class LegacyRule:
    capability: Capability
    kind: str
    purposes: tuple[str, ...] = ()


_ADMINISTER_DISCLOSURE_EXPORT_SENSITIVE = LegacyRule(Capability.ADMINISTER, "disclosure", ("export", "sensitive"))
_ADMINISTER_DISCLOSURE_POLICY = LegacyRule(Capability.ADMINISTER, "disclosure", ("policy",))
_ADMINISTER_DISCLOSURE_SENSITIVE = LegacyRule(Capability.ADMINISTER, "disclosure", ("sensitive",))
_ADMINISTER_DISPATCH_POLICY_CREDENTIALS = LegacyRule(Capability.ADMINISTER, "dispatch", ("policy", "credentials"))
_ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY = LegacyRule(Capability.ADMINISTER, "interactive", ("credentials", "grant", "identity", "policy"))
_ADMINISTER_INTERACTIVE_POLICY = LegacyRule(Capability.ADMINISTER, "interactive", ("policy",))
_ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS = LegacyRule(Capability.ADMINISTER, "interactive", ("policy", "credentials"))
_ADMINISTER_INTERACTIVE_RESTRICTED_REPORT_POLICY = LegacyRule(Capability.ADMINISTER, "interactive", ("restricted_report", "policy"))
_ANALYSE_DISPATCH_SENSITIVE = LegacyRule(Capability.ANALYSE, "dispatch", ("sensitive",))
_ANALYSE_INTERACTIVE = LegacyRule(Capability.ANALYSE, "interactive")
_ANALYSE_INTERACTIVE_SENSITIVE = LegacyRule(Capability.ANALYSE, "interactive", ("sensitive",))
_ANALYSE_PASSIVE = LegacyRule(Capability.ANALYSE, "passive")
_VIEW_DISCLOSURE_EXPORT_SENSITIVE = LegacyRule(Capability.VIEW_PLATFORM, "disclosure", ("export", "sensitive"))
_VIEW_DISCLOSURE_RESTRICTED_REPORT_EXPORT_SENSITIVE = LegacyRule(Capability.VIEW_PLATFORM, "disclosure", ("restricted_report", "export", "sensitive"))
_VIEW_DISCLOSURE_SENSITIVE = LegacyRule(Capability.VIEW_PLATFORM, "disclosure", ("sensitive",))
_VIEW_INTERACTIVE_RESTRICTED_REPORT_EXPORT_SENSITIVE = LegacyRule(Capability.VIEW_PLATFORM, "interactive", ("restricted_report", "export", "sensitive"))
_VIEW_ORDINARY = LegacyRule(Capability.VIEW_PLATFORM, "ordinary")
_VIEW_PASSIVE = LegacyRule(Capability.VIEW_PLATFORM, "passive")


# Keep aliases explicit. A new endpoint requires a separate decision.
GLOBAL_OPERATIONS: dict[tuple[str, str], LegacyRule] = {
    ("DELETE", "/api-tokens/{token_id}"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("DELETE", "/assets/{asset_id}"): _ADMINISTER_INTERACTIVE_POLICY,
    ("DELETE", "/breaches/{breach_id}"): _ANALYSE_INTERACTIVE,
    ("DELETE", "/connectors/accounts/{account_id}/api-key"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("DELETE", "/connectors/{connector_id}/token"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("DELETE", "/dns-security/observations/{observation_id}"): _ANALYSE_INTERACTIVE,
    ("DELETE", "/dns/observations/{observation_id}"): _ANALYSE_INTERACTIVE,
    ("DELETE", "/jobs/{job_id}"): _ADMINISTER_INTERACTIVE_POLICY,
    ("DELETE", "/phishing/threats/{threat_id}"): _ANALYSE_INTERACTIVE,
    ("DELETE", "/reports/{report_id}"): _ADMINISTER_INTERACTIVE_RESTRICTED_REPORT_POLICY,
    ("DELETE", "/suppressions/{rule_id}"): _ANALYSE_INTERACTIVE,
    ("DELETE", "/users/{user_id}"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("DELETE", "/users/{user_id}/sessions"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("GET", "/alerts/health"): _VIEW_PASSIVE,
    ("GET", "/alerts/queue"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/alerts/recipients"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/api-tokens"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/assets"): _VIEW_ORDINARY,
    ("GET", "/assets/export"): _VIEW_DISCLOSURE_EXPORT_SENSITIVE,
    ("GET", "/assets/quick-onboard/latest"): _ANALYSE_PASSIVE,
    ("GET", "/assets/{asset_id}"): _VIEW_ORDINARY,
    ("GET", "/assets/{asset_id}/findings"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/audit/actions"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/audit/logs"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/breaches"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/breaches/provider-readiness"): _VIEW_PASSIVE,
    ("GET", "/breaches/{breach_id}"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/connectors"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/connectors/accounts"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/connectors/addons"): _VIEW_ORDINARY,
    ("GET", "/connectors/addons/catalog"): _VIEW_ORDINARY,
    ("GET", "/connectors/health"): _VIEW_PASSIVE,
    ("GET", "/connectors/jobs"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/connectors/modules"): _VIEW_ORDINARY,
    ("GET", "/dashboard/overview"): _VIEW_PASSIVE,
    ("GET", "/dashboard/stats"): _VIEW_PASSIVE,
    ("GET", "/dns-security/observations"): _VIEW_ORDINARY,
    ("GET", "/dns-security/posture"): _VIEW_ORDINARY,
    ("GET", "/dns/observations"): _VIEW_ORDINARY,
    ("GET", "/dns/posture"): _VIEW_ORDINARY,
    ("GET", "/exports/stix"): _VIEW_DISCLOSURE_EXPORT_SENSITIVE,
    ("GET", "/exports/{dataset}"): _VIEW_DISCLOSURE_EXPORT_SENSITIVE,
    ("GET", "/exposure/observations"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/findings"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/jobs"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/jobs/{job_id}"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/license"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/modules"): _VIEW_PASSIVE,
    ("GET", "/phishing/threats"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/phishing/threats/{candidate_id}/evidence"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/phishing/threats/{threat_id}"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/phishing/threats/{threat_id}/evidence-pack"): _VIEW_DISCLOSURE_EXPORT_SENSITIVE,
    ("GET", "/phishing/threats/{threat_id}/takedown-kit"): _VIEW_DISCLOSURE_EXPORT_SENSITIVE,
    ("GET", "/reports"): _VIEW_PASSIVE,
    ("GET", "/reports/branding"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/reports/capabilities"): _VIEW_PASSIVE,
    ("GET", "/reports/{report_id}/download"): _VIEW_DISCLOSURE_RESTRICTED_REPORT_EXPORT_SENSITIVE,
    ("GET", "/settings"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/settings/alert-policy"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/settings/runtime"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/suppressions"): _VIEW_DISCLOSURE_SENSITIVE,
    ("GET", "/users"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/users/brief"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/users/export"): _ADMINISTER_DISCLOSURE_EXPORT_SENSITIVE,
    ("GET", "/users/{user_id}"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("GET", "/users/{user_id}/sessions"): _ADMINISTER_DISCLOSURE_SENSITIVE,
    ("PATCH", "/assets/{asset_id}"): _ANALYSE_INTERACTIVE,
    ("PATCH", "/breaches/{breach_id}"): _ANALYSE_INTERACTIVE,
    ("PATCH", "/connectors/accounts/{account_id}/policy"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PATCH", "/connectors/{connector_id}/account"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PATCH", "/connectors/{connector_id}/config"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PATCH", "/connectors/{connector_id}/status"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PATCH", "/exposure/observations/{observation_id}"): _ANALYSE_INTERACTIVE,
    ("PATCH", "/findings/{finding_id}"): _ANALYSE_INTERACTIVE,
    ("PATCH", "/modules/{module_id}"): _ADMINISTER_INTERACTIVE_POLICY,
    ("PATCH", "/phishing/threats/{threat_id}"): _ANALYSE_INTERACTIVE,
    ("PATCH", "/suppressions/{rule_id}"): _ANALYSE_INTERACTIVE,
    ("POST", "/alerts/recipients/{key}/release"): _ADMINISTER_INTERACTIVE_POLICY,
    ("POST", "/api-tokens"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("POST", "/assets"): _ANALYSE_INTERACTIVE,
    ("POST", "/assets/bulk"): _ANALYSE_INTERACTIVE,
    ("POST", "/assets/import"): _ANALYSE_INTERACTIVE,
    ("POST", "/assets/import/csv"): _ANALYSE_INTERACTIVE,
    ("POST", "/assets/quick-onboard"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/breaches/cleanup-orphans"): _ADMINISTER_INTERACTIVE_POLICY,
    ("POST", "/breaches/domain-verification"): _ANALYSE_DISPATCH_SENSITIVE,
    ("POST", "/breaches/scan"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/breaches/scan-domain"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/breaches/scan-email"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/breaches/{breach_id}/asset"): _ANALYSE_INTERACTIVE,
    ("POST", "/connectors/accounts"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("POST", "/connectors/provision"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("POST", "/connectors/{connector_id}/token"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("POST", "/dns-security/observations/cleanup-orphans"): _ADMINISTER_INTERACTIVE_POLICY,
    ("POST", "/dns-security/observations/{observation_id}/asset"): _ANALYSE_INTERACTIVE,
    ("POST", "/dns-security/scan"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/dns/observations/cleanup-orphans"): _ADMINISTER_INTERACTIVE_POLICY,
    ("POST", "/dns/observations/{observation_id}/asset"): _ANALYSE_INTERACTIVE,
    ("POST", "/dns/scan"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/exposure/observations/{observation_id}/asset"): _ANALYSE_INTERACTIVE,
    ("POST", "/license/preview"): _ADMINISTER_DISCLOSURE_POLICY,
    ("POST", "/modules"): _ADMINISTER_INTERACTIVE_POLICY,
    ("POST", "/modules/{module_id}/scan"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/phishing/scan/dnstwist"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/phishing/scan/shodan"): _ANALYSE_INTERACTIVE_SENSITIVE,
    ("POST", "/phishing/threats/bulk-verdict"): _ANALYSE_INTERACTIVE,
    ("POST", "/phishing/threats/cleanup-orphans"): _ADMINISTER_INTERACTIVE_POLICY,
    ("POST", "/phishing/threats/{threat_id}/asset"): _ANALYSE_INTERACTIVE,
    ("POST", "/phishing/threats/{threat_id}/urlscan"): _ANALYSE_DISPATCH_SENSITIVE,
    ("POST", "/reports/generate"): _VIEW_INTERACTIVE_RESTRICTED_REPORT_EXPORT_SENSITIVE,
    ("POST", "/settings/test-email"): _ADMINISTER_DISPATCH_POLICY_CREDENTIALS,
    ("POST", "/settings/test-telegram"): _ADMINISTER_DISPATCH_POLICY_CREDENTIALS,
    ("POST", "/settings/test-webhook"): _ADMINISTER_DISPATCH_POLICY_CREDENTIALS,
    ("POST", "/settings/validate-telegram"): _ADMINISTER_DISPATCH_POLICY_CREDENTIALS,
    ("POST", "/suppressions"): _ANALYSE_INTERACTIVE,
    ("POST", "/users"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("POST", "/users/bulk"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("POST", "/users/invite"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("POST", "/users/{user_id}/invitation"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("POST", "/users/{user_id}/mfa/reset"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("POST", "/users/{user_id}/unlock"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
    ("PUT", "/connectors/accounts/{account_id}/api-key"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PUT", "/connectors/addons/hibp/consent"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PUT", "/license"): _ADMINISTER_INTERACTIVE_POLICY,
    ("PUT", "/reports/branding"): _ADMINISTER_INTERACTIVE_POLICY,
    ("PUT", "/settings"): _ADMINISTER_INTERACTIVE_POLICY_CREDENTIALS,
    ("PUT", "/users/{user_id}"): _ADMINISTER_INTERACTIVE_CREDENTIALS_GRANT_IDENTITY_POLICY,
}


def _key(method: str, route: str) -> tuple[str, str]:
    return method, route.removeprefix("/api/v1")


def classified(method: str, route: str) -> bool:
    key = _key(method, route)
    return key in _SAFE or key in GLOBAL_OPERATIONS


def require_classified(row: FamilyAssurance | None, method: str, route: str) -> None:
    if row is None or not row.floor:
        return
    if not classified(method, route):
        raise ForbiddenException("session_policy_unclassified_operation")
