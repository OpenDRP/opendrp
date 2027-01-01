from __future__ import annotations

import datetime as _dt
import decimal as _decimal
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.core.database import AsyncSessionLocal
from app.core.logging_config import (
    AUDIT_EVENT_NAME,
    AUDIT_FIELDS,
    configure_logging,
    get_audit_logger,
)
from app.core.request_context import current_request_id
from app.core.safe_errors import sanitize_external_error
from app.models.audit import AuditLog
from app.core.audit_semantics import envelope, service_actor

# Configuration lives in app/core/logging_config.py, which owns the renderer for
# audit events, the stdout handler they need, and the reason the audit logger
# keeps its own level. It is called from here as well as from the process entry
# points because this module is the one that publishes the contract it protects,
# and because the call is idempotent.
configure_logging()

# The audit stream's own logger, pinned to the audit chain by logging_config:
# the trail must not share a level with diagnostic logging, and its line must not
# change shape because a connector configured structlog in this process. See
# `get_audit_logger` for the failure that used to cause.
log = get_audit_logger()

# Process-local degradation marker. Security-critical callers can expose this in
# readiness/health telemetry without making every ordinary read fail closed when
# a database audit insert is temporarily unavailable.
_audit_degraded = False


def audit_is_degraded() -> bool:
    return _audit_degraded


def clear_audit_degraded() -> None:
    global _audit_degraded
    _audit_degraded = False


def _publish_audit_event(event: dict[str, Any]) -> None:
    """Send an already durable audit event to the structured stdout stream."""
    try:
        # The configured processor removes the synthetic event name and
        # serializes exactly the five audit fields as one JSON line.
        log.info(AUDIT_EVENT_NAME, **event)
    except Exception:
        # Last-resort path only. A record dropped for being below the level
        # raises ``structlog.DropEvent``, which derives from BaseException and is
        # why the audit logger's level is pinned in logging_config.
        #
        # The line is built from the five documented fields rather than from the
        # event as it stands: this path exists so a rendering failure cannot lose
        # the trail, and the one thing it must not do is put a sixth key on the
        # stream because an event happened to grow one — the renderer the log call
        # above goes through drops unknown keys for the same reason.
        published = {field: event.get(field) for field in AUDIT_FIELDS}
        print(json.dumps(published, default=str, ensure_ascii=False), flush=True)


def _publish_deferred_audit_events(session: Session) -> None:
    """Publish `commit=False` events only after their caller commits the change."""
    savepoint = session.get_nested_transaction()
    if savepoint is not None:
        parent = savepoint.parent
        dest = parent if parent is not None and parent.nested else None
        session.info.setdefault(("audit",dest), []).extend(session.info.pop(("audit",savepoint), []))
        return
    pending = session.info.pop(("audit",None), [])
    if pending:
        clear_audit_degraded()
    for event_payload in pending:
        _publish_audit_event(event_payload)


def _discard_deferred_audit_events(session: Session) -> None:
    """Do not export an event whose accompanying transaction was rolled back."""
    session.info.pop(("audit",session.get_nested_transaction()), None)


event.listen(Session, "after_commit", _publish_deferred_audit_events)
event.listen(Session, "after_rollback", _discard_deferred_audit_events)


AUDIT_ALLOWED_ACTIONS = frozenset(
    {
        "customer.control", "customer.view", "customer.denied", "customer.support", "customer.delivery", "customer.recovery",
        "mssp.control", "mssp.access", "mssp.denied", "mssp.sync", "mssp.recovery",
        "operation.preview",
        "operation.view",
        "operation.declare",
        "operation.link",
        "operation.note",
        "operation.assign",
        "operation.progress",
        "operation.wait",
        "operation.task",
        "operation.priority",
        "operation.risk_request",
        "operation.risk_decide",
        "operation.disposition",
        "operation.policy",
        "operation.escalate",
        "operation.submit",
        "operation.verify",
        "operation.close",
        "operation.cycle",
        "operation.batch",
        "operation.metrics",
        "operation.export",
        "operation.control",
        "operation.recovery",
        "operation.timer",
        "operation.occurrence",
        "operation.reassign_needed",
        "operation.dispatch",
        "operation.inbox",
        "operation.delivery",
        "operation.quarantine",
        "operation.reconcile",
        "operation.denied",
        "operation.failed",
        "operation.conflict",
        "evidence.preview", "evidence.applied", "evidence.view", "evidence.download",
        "evidence.sealed", "evidence.reconciled", "evidence.quarantine",
        "evidence.failed", "report.intent", "host.keys.rewrapped",
        "auth.login.success",
        "auth.login.failure",
        "auth.login.locked",
        # Second-factor events. Both sides are recorded on purpose: an
        # enrolment that was started and never completed is a fact worth being
        # able to see, and a challenge that failed is the shape a brute-force
        # attempt against a six-digit code takes.
        "auth.mfa.setup_started",
        "auth.mfa.setup_failed",
        "auth.mfa.enrolled",
        "auth.mfa.disabled",
        "auth.mfa.success",
        "auth.mfa.failure",
        # An administrator reached an admin route without a second factor while
        # the deployment requires one. Recorded rather than merely refused: it is
        # the signal that an account is being driven by someone who has the
        # password and not the token — on a timeline, right next to the login
        # that produced it.
        "auth.mfa.required",
        # The account holder replaced the password someone else had chosen for
        # them, and the refusal that precedes it. Both sides are recorded for the
        # same reason the second-factor pair is: the change is the point at which
        # the credential stops being shared, and a failure is the shape a session
        # that is not the owner's takes — someone holding a token and guessing at
        # the password behind it.
        "auth.password.changed",
        "auth.password.change_failed",
        "auth.logout",
        "auth.refresh.success",
        "auth.refresh.failure",
        "auth.session.revoked",
        "auth.session_policy.revoked",
        "auth.reauthentication.success",
        "auth.reauthentication.failure",
        "auth.sessions.revoked_others",
        "auth.mfa.recovery_codes.rotated",
        # An authenticated account was refused by a role gate. One row per account,
        # method and route inside a window (app/core/authorization_audit.py): the
        # event is the signal that somebody is trying the boundary, and a row per
        # refused request would let a client ignoring the 403 write its own load.
        # The second-factor policy refusal stays `auth.mfa.required` — one refusal
        # with two names is one a SIEM rule cannot be written against.
        "authz.denied",
        "asset.create",
        "asset.update",
        "asset.delete",
        "asset.list",
        "asset.view",
        # The asset → findings view (WI-12). A read, but one that resolves the
        # asset against four modules at once, so "who looked at what" has to be
        # answerable from the trail.
        "asset.findings.list",
        # Inventory in bulk (WI-18): one summary row per call, naming the
        # operation, how much of it applied, and which named assets were not
        # found — the alternative was a hundred `asset.update` rows burying the
        # call that produced them.
        "asset.import",
        "asset.export",
        "asset.bulk.activate",
        "asset.bulk.deactivate",
        "asset.bulk.criticality",
        "asset.bulk.delete",
        "settings.update",
        "access.policy.change",
        "scim.directory",
        "access.review",
        "access.denied",
        "access.use",
        "access.triage",
        "access.export",
        "access.report",
        "license.activated",
        "license.replaced",
        "license.rejected",
        "settings.view",
        "settings.runtime.view",
        "settings.test_email_sent",
        "settings.test_email_failed",
        "settings.test_telegram_sent",
        "settings.test_telegram_failed",
        "settings.test_webhook_sent",
        "settings.test_webhook_failed",
        "settings.telegram.validate",
        "settings.telegram.validate_failed",
        "alert.test_sent",
        "report.generate",
        "report.branding.updated",
        "report.generate.failed",
        "report.generate.completed",
        "report.generate.retry",
        # A generation no worker owns any more: the retention sweep returned it to
        # `failed` so the report queue's global admission slot is not held by a
        # report nobody is producing.
        "report.generate.abandoned",
        "report.retention.expired",
        "report.delete",
        "report.list",
        "report.download",
        "report.download.missing",
        # A stored artifact value that is not an artifact name: a row pointing
        # somewhere this platform never writes. Distinct from `.missing` on
        # purpose — one is a lost file, the other is a wrong row.
        "report.artifact.rejected",
        # A destination the policy refused: an operator-supplied host (SMTP) or a
        # discovery-supplied one (WHOIS) that resolved into loopback, the cloud
        # metadata range, or one of this deployment's own networks.
        "outbound.blocked",
        "phishing.scan.dnstwist.start",
        "phishing.scan.shodan.start",
        "phishing.threat.list",
        "phishing.threat.view",
        "phishing.threat.update",
        # The analyst's decision about a candidate (WI-12, W1.6). Declared rather than
        # written as a free string: the decision is what a later reader asks about
        # ("who dismissed this, and why?"), and an undeclared action is one a SIEM
        # rule cannot be written against without reading the source.
        "phishing.threat.verdict",
        "phishing.threat.bulk_verdict",
        "phishing.threat.delete",
        "suppression.rule.create",
        "suppression.rule.update",
        "suppression.rule.delete",
        "auth.oidc_login",
        "export.downloaded",
        "onboarding.quick_setup",
        "service_token.created",
        "service_token.revoked",
        "phishing.takedown_kit.viewed",
        "phishing.evidence_pack.downloaded",
        "phishing.urlscan.enriched",
        "phishing.threat.orphans.cleaned",
        # Taking a finding's own value under monitoring (AWI-13/U-1). The
        # already-exists pair is separate because "the inventory already covered
        # this" is a different answer from "this request added it".
        "phishing.asset.promoted",
        "phishing.asset.already_exists",
        "phishing.scan.scheduled",
        "breach.scan.scheduled",
        "dns_security.scan.scheduled",
        "dns_security.scan.started",
        "dns_security.scan.queued",
        "dns_security.observation.orphans.cleaned",
        "dns_security.observation.delete",
        "dns_security.observations.list",
        "dns_security.asset.promoted",
        "dns_security.asset.already_exists",
        "dns_security.certificates.list",
        "dns_security.certificate_exceptions.list",
        # One action per verdict rather than a template: the allowlist is what a SIEM
        # rule is built from, and `tls.sighting.*` would match nothing an operator can
        # write a rule against.
        "tls.sighting.candidate",
        "tls.sighting.expected",
        "tls.sighting.shared_infrastructure",
        "tls.sighting.confirmed_foreign",
        "tls.sighting.rejected",
        "tls.exception.added",
        "tls.exception.removed",
        "breach.list",
        "breach.view",
        "breach.delete",
        "breach.update",
        "breach.orphans.cleaned",
        "breaches.asset.promoted",
        "breaches.asset.already_exists",
        "breach.scan.start",
        "breach.scan.email",
        "breach.scan.domain",
        # A domain enrolled in the source's own dashboard (WI-20). Recorded before
        # the step is queued, because "nobody asked" and "nobody could ask" are
        # different answers to why a domain is still unscannable.
        "breach.domain_verification.requested",
        "alert.dispatch.success",
        "alert.dispatch.failed",
        "task.started",
        "task.completed",
        "task.failed",
        "dashboard.view",
        "user.created",
        "user.deleted",
        "user.updated",
        "user.password_reset",
        "user.locked",
        "user.unlocked",
        # An administrator clearing someone's second factor. This is the account
        # recovery path, which is why it is auditable separately from a generic
        # user update: it is the one action that removes a factor from an account
        # the administrator does not own.
        "user.mfa.reset",
        # The host-side escape hatch clearing an account's onboarding flags. Its
        # own action rather than a `user.updated`: releasing an account from the
        # forced password change leaves a password somebody else chose in force,
        # so the release has to be findable without reading prose out of details.
        "user.onboarding.cleared",
        # The account holder was told what an administrator did to their account.
        # The outcome is part of the event: "we tried" and "we could not reach
        # SMTP" are different, and an installation whose notification silently
        # never sends would otherwise look exactly like one that works (RWI-15).
        "user.notification.sent",
        "user.notification.failed",
        "user.notification.skipped",
        # Reading the user table as a file is a read, but it is the read that
        # leaves the platform with names, roles and sign-in history in it, which
        # is why an export names itself and its filter (U-1).
        "users.export",
        # One activation change over a selection, recorded once for the batch:
        # "who was deactivated in this operation" is one decision, and N rows
        # would make an off-boarding look like N unrelated events (U-5).
        "users.bulk",
        # An administrator ending somebody else's sessions. Distinct from
        # `auth.sessions.revoked_others`, where the account ends its own (U-2).
        "user.sessions.revoked",
        # An account created without a password the administrator knows (U-7).
        # The invitation mail's outcome is its own event, because "invited" and
        # "the owner was actually told" are different facts.
        "user.invited",
        "user.invitation.sent",
        "user.invitation.failed",
        "user.invitation.skipped",
        "auth.invitation.accepted",
        "audit.log.view",
        # The retention sweep is itself a security-relevant event: deleting audit
        # history is exactly the action an attacker with database access would
        # want to hide, so it is recorded with what was removed and when.
        "audit.retention.purged",
        "connectors.health.view",
        "connectors.modules.view",
        "alerts.health.view",
        # An administrator ending a recipient's hold after an ambiguous delivery.
        # The operator is asserting they reconciled a send whose outcome nobody
        # knew, and the other possible outcome of that assertion is a duplicate
        # notification, so the decision is recorded rather than merely applied.
        "alerts.recipient.released",
        "connectors.list",
        # Module registry: a module is data, so declaring or toggling one is an
        # auditable change to what the platform can collect and store.
        "modules.list",
        "module.declared",
        "module.updated",
        "findings.list",
        "source.scan.queued",
        "source.observations.list",
        "source_account.provisioned",
        "source_account.credential_ref.updated",
        "source_account.policy.updated",
        "source_account.api_key.updated",
        "source_account.api_key.cleared",
        "connector.credential.read",
        "connector.account.bound",
        "source_account.quota_denied",
        "exposure.observation.status_update",
        "exposure.asset.promoted",
        "exposure.asset.already_exists",
        "addon.select",
        "addon.consent",
        "addon.withdraw",
        "addon.verify",
        "addon.activate",
        "addon.disable",
        "addon.remove",
        "connector.registered",
        "connector.findings.ingested",
        # The incident catalogue a breach connector submits (WI-13): the other half
        # of the picture, about incidents no monitored address is in yet.
        "connector.catalogue.ingested",
        "connector.scan.completed",
        "connector.scan.failed",
        "connector.status.updated",
        "connector.config.updated",
        "connector.token.issued",
        "connector.token.rotated",
        "connector.token.revoked",
        "users.list",
        "users.view",
        "jobs.list",
        "job.view",
        "job.delete",
        "rate_limit.manual_action_blocked",
        "rate_limit.request_blocked",
        "finding.status_update",
    }
)

# Routine read-only list/view actions that can be suppressed via AUDIT_LOG_READS=false
# to prevent ~10x audit table bloat in SMB deployments while keeping all auth,
# security refusals, exports, and mutations unconditionally audited.
_READ_ONLY_AUDIT_ACTIONS = frozenset(
    {
        "asset.list",
        "asset.view",
        "asset.findings.list",
        "settings.view",
        "settings.runtime.view",
        "report.list",
        "phishing.threat.list",
        "phishing.threat.view",
        "dns_security.observations.list",
        "dns_security.certificates.list",
        "dns_security.certificate_exceptions.list",
        "breach.list",
        "breach.view",
        "dashboard.view",
        "audit.log.view",
        "connectors.health.view",
        "connectors.modules.view",
        "alerts.health.view",
        "connectors.list",
        "modules.list",
        "findings.list",
        "source.observations.list",
        "users.list",
        "users.view",
        "jobs.list",
        "job.view",
    }
)


_PRIMITIVE_TYPES = (type(None), bool, int, float, str)
_JSON_SPECIAL_TYPES = (uuid.UUID, _dt.datetime, _dt.date, _dt.time, _dt.timedelta, _decimal.Decimal)


#: Detail key names that hold credential material rather than metadata.
#: Harmless metadata keys like ``token_id``, ``token_prefix``, ``has_password``,
#: ``password_changed``, ``api_key_hint`` are intentionally excluded.
_SENSITIVE_DETAIL_KEY_RE = re.compile(
    r"(?i)^(?:password|new_password|current_password|passwd|pwd"
    r"|cookie|set-cookie|otp|totp|totp_code|receipt|claims|private_key|credentials?|jwt|authorization_code"
    r"|idToken|accessToken|refreshToken|clientSecret|apiKey|passphrase|proxy-authorization|session_cookie|signing_key"
    r"|secret|webhook_secret|totp_secret|client_secret|mfa_secret|signature|raw|headers|assertion|signed_document"
    r"|(?:[a-z0-9_-]+_)?token|api_key|apikey"
    r"|invitation_url|webhook_url|authorization"
    r"|x-api-key|recovery_code|recovery_codes)$"
)


# Community v1 event fields. Review new fields explicitly before publication.
# The evidence and transport projections apply narrower, independent schemas.
_DETAIL_FIELDS = frozenset(
    """
    accepted access_version account_id action action_filter action_name active active_families actor
    actor_email actor_id actor_kind actor_type admin_id affected affected_subjects affected_users
    alert_breach_digest_threshold alert_breach_noise_policy alert_candidate_change_notifications
    alert_confidence_digest alert_confidence_direct alert_deliveries alert_email_user_ids
    alert_no_channel_retry_hours alert_phishing_digest_enabled alert_phishing_digest_hour_utc
    alert_recipient_email alert_recipient_state alerts already_exists api_key_hint api_version applied
    approved arg_count artifact_cleanup_pending artifact_name artifact_removed asset asset_id asset_type
    asset_value assets assignment assignment_id assurance_version attempt attempt_id attempted attempts
    audit_attempts audit_bundles audit_case_items audit_consents audit_deliveries audit_holds audit_id
    audit_intents audit_log_read audit_logs audit_persisted audit_purges audit_retention_days
    audit_scope_state audit_segment_items auth_method authenticated_at batch batch_index batch_size
    batch_total batches breach_catalogue breach_date breach_findings_deleted breach_id breach_name brief
    cancelled_generation cascade cascade_findings change change_class changed changed_by changed_count
    changed_fields changed_ids changes channel channels chat_id cleanup_refused command command_id computed
    confidence config confirmed_only connector connector_id connector_type correlation count count_after
    count_before created created_at created_by credential_epoch credential_id credential_ref_set criticality
    cutoff data_classes data_scope dataset days deactivated decision decision_id dedup dedup_fields deleted
    deleted_by deleted_count deleted_rows delivery_state delta demo dependencies description detail
    details_truncated detection_source digest discarded dns_expiry_monitors dns_security_observations domain
    drp_audit_logs drp_breaches drp_connectors drp_findings drp_modules drp_phishing_domains
    drp_refresh_families duplicate duration_ms eam_asset_group_members eam_asset_groups eam_assignments
    eam_candidates eam_delegated eam_family_assurance eam_identity_links eam_identity_mappings
    eam_identity_memberships eam_identity_providers eam_identity_sessions eam_limits eam_paths eam_policy
    eam_provider_assurance_profiles eam_receipts eam_report_assets eam_report_files eam_report_proofs
    eam_report_recipients eam_review_decisions eam_reviews eam_role_actions eam_roles eam_scim_anchors
    eam_scim_bindings eam_scim_changes eam_scim_credentials eam_scim_evidence eam_scim_groups
    eam_scim_impacts eam_scim_incidents eam_scim_mappings eam_scim_members eam_scim_outbox eam_scim_periods
    eam_scim_reconciliations eam_scim_sources eam_scim_users eam_session_policies eam_session_proof_receipts
    eam_user_group_members eam_user_groups edition effective_actions effective_at email email_alerts_enabled
    email_locked email_provided enabled enabled_at ended_at ends_at enrollment entity_id error error_type
    event event_id event_key event_type evidence_id expected_version expiration expires_at expiry
    exposure_kind failed failed_login_attempts failed_login_attempts_cleared families_revoked family_count
    family_id fields file_name file_type final finding_id finding_ids finding_kind findings findings_deleted
    fingerprint_prefix force_submit format fresh_until from from_date full_name generating_since_before
    generation generic_findings_deleted got grant_id granted group_id had_directory_component has_findings
    has_logo has_more has_password id identity_link_id incident_id ingestion_events installation_id
    installation_license invalid ip_address ip_locked is_active is_enabled issue_id items job_id job_ids
    job_ref job_type jobs key_id kind kwarg_keys label last_activity last_seen_at last_success
    lease_expires_at license_version limit limit_minutes limit_per_minute limit_version line link_id links
    locale lock_window_seconds locked locked_until_was mapping_id match_type matched_asset matched_domain
    matched_email member_id membership_id memberships method mfa_enrolled mfa_lockout_cleared
    mfa_lockout_untouched missing missing_count mode module module_label n name nested new_breach_rows
    new_findings new_incidents new_jti new_records new_revision new_status note notifications now num_rows
    object_id objects observation_id observation_type offline_connectors offset old_jti old_status
    onboarding_required op_id operation operation_id operation_ref outcome owner owner_id package page
    page_size password_changed path pattern period_end period_id period_start phase
    phishing_candidate_signals phishing_domain phishing_findings_deleted policy policy_revision
    presented_jti preview_digest previous_edition previous_revision previous_status previous_verdict
    previous_version primary_domain prior_revision probe profile_id profile_version promoted_from protected
    protected_enrollment provider purpose pwn_count rate_limit_minutes reason reason_code reason_key
    received recipient recipient_group recipient_id recipient_key reconciled records records_added
    records_processed reference refresh_families_revoked refresh_family_id refresh_tokens reissued rejected
    rejected_count released removed removed_artifacts report report_artifact_cleanup report_audit_outbox
    report_branding_profile report_branding_versions report_id report_ids report_name report_queue_control
    report_retention_days report_truncated reports request_id request_scope requested requested_at
    requested_count requeued_deliveries required requires_entitlement requires_onboarding resource_id result
    result_count results retention retention_days retry_after_seconds retry_count review_id review_item_id
    reviewer reviewer_id reviews revision revocation_count revoked_count revoked_reason role role_changed
    role_id rotated row_count rows rows_deleted rows_requested rows_returned rule rule_id rules_created
    sample_finding_ids scan_id scan_type scanned schedule_breaches schedule_dns_security schedule_error
    schedule_exposure schedule_occurrences schedule_ok schedule_phishing scheduled scheduled_at schedules
    scope scopes search_used sensitive sensitivity sent sequence service_api_tokens session_id
    session_retention_days sessions severity sign_in signed signed_in singleton_key site_id size size_bytes
    skip_reason skipped smtp_from_email smtp_host smtp_password smtp_port smtp_security_mode smtp_user
    source source_accounts source_id source_ip source_kind source_observations source_version sources
    starts_at status status_code step steps subject subject_id subject_type summary suppressed_existing
    suppression_rules surface system_settings table tables target target_email target_emails target_id
    target_user_id target_user_ids targets task task_id task_name telegram_alerts_enabled telegram_bot_token
    telegram_chat_ids terminated text_len threat_id threat_type timeout_seconds timestamp title to to_date
    token_id token_prefix total transition transition_families_revoked truncated trust_version trusted type
    until updated updated_fields updated_findings urlscan_api_key user_email_filter user_id user_id_filter
    user_type username users valid validation_failed value verdict verification_action version versions view
    was_enabled was_required webhook_alerts_enabled webhook_format webhook_secret webhook_url window
    """.split()
)


def _permitted_key(key: str) -> bool:
    return key in _DETAIL_FIELDS or bool(_SENSITIVE_DETAIL_KEY_RE.fullmatch(key))


def _redact_detail_value(key: str | None, value: Any) -> Any:
    if key in {"smtp_password", "webhook_secret", "telegram_bot_token", "urlscan_api_key", "webhook_url"}:
        if isinstance(value, dict) and set(value) == {"from", "to"} and all(
            v in ("set", "unset") for v in value.values()
        ):
            return value
        return "[REDACTED]"
    if key and _SENSITIVE_DETAIL_KEY_RE.match(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            str(k): _redact_detail_value(str(k), v)
            for k, v in value.items() if _permitted_key(str(k))
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_redact_detail_value(None, item) for item in value]
    if isinstance(value, str) and re.search(r"(?i)(?:^|\s)(?:bearer|basic)\s+\S+", value):
        return "[REDACTED]"
    if isinstance(value, str) and (
        "token=" in value.lower()
        or "secret=" in value.lower()
        or "api_key=" in value.lower()
        or "password=" in value.lower()
    ):
        return sanitize_external_error(value, limit=MAX_DETAIL_STRING)
    return value


def _safe_jsonable(value: Any) -> Any:
    """Convert arbitrary audit details to values accepted by JSON encoders."""
    if isinstance(value, _PRIMITIVE_TYPES):
        return value
    if isinstance(value, _JSON_SPECIAL_TYPES):
        if isinstance(value, _dt.timedelta):
            return value.total_seconds()
        if isinstance(value, _decimal.Decimal):
            return str(value)
        if isinstance(value, (uuid.UUID, _dt.datetime, _dt.date, _dt.time)):
            return value.isoformat() if hasattr(value, "isoformat") else str(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {_safe_jsonable_key(k): _safe_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_safe_jsonable(x) for x in value]
    return str(value)[:500]


def _safe_jsonable_key(key: Any) -> str:
    if isinstance(key, str):
        return key
    return str(key)


#: The bounds a half-trusted caller cannot raise. A connector's `summary` reaches
#: the audit trail, and an immutable chain entry whose size is chosen by the
#: connector is an entry the connector can make unreadable — or expensive to
#: export. These are defense in depth beside the wire schema, not formatting.
MAX_DETAIL_STRING = 200
MAX_DETAIL_ITEMS = 20
MAX_DETAIL_DEPTH = 4
MAX_DETAIL_KEYS = 64
MAX_DETAILS_JSON = 8_000


def bound_details(value: Any, *, _depth: int = 0) -> Any:
    """Cut a details tree down to the shape the audit trail promises.

    Strings lose their tail, lists keep their head, and nesting stops at a fixed
    depth. The cut is silent here because the caller records the fact once, at
    the level where it is observable: `_stdout_event` marks the event
    `details_truncated` when the cap below actually dropped something.
    """
    if isinstance(value, str):
        return value if len(value) <= MAX_DETAIL_STRING else value[:MAX_DETAIL_STRING]
    if isinstance(value, dict):
        if _depth >= MAX_DETAIL_DEPTH:
            return "…"
        items = list(value.items())
        if len(items) > MAX_DETAIL_KEYS:
            items = items[:MAX_DETAIL_KEYS]
        return {_safe_jsonable_key(k): bound_details(v, _depth=_depth + 1) for k, v in items}
    if isinstance(value, (list, tuple, set, frozenset)):
        if _depth >= MAX_DETAIL_DEPTH:
            return "…"
        return [bound_details(item, _depth=_depth + 1) for item in list(value)[:MAX_DETAIL_ITEMS]]
    return value


def _fit_details(details: dict) -> tuple[dict, bool]:
    """Apply the bounds, then the total-size cap, and say whether anything was cut.

    The per-value bounds leave a tree that is small in practice; the serialized
    cap is the hard stop behind them, because sixty-four values of two hundred
    characters still add up. When it bites, the fields are kept in name order
    while they fit and the event says so -- a truncated record that claims to be
    complete is worse than a small one that admits the cut.
    """
    bounded = bound_details(details)
    if not isinstance(bounded, dict):
        return details, False
    if len(json.dumps(bounded, ensure_ascii=False, default=str)) <= MAX_DETAILS_JSON:
        return bounded, bounded != details

    kept: dict[str, Any] = {}
    budget = MAX_DETAILS_JSON - 200
    for key in sorted(bounded):
        chunk = json.dumps({key: bounded[key]}, ensure_ascii=False, default=str)
        if len(chunk) > budget:
            continue
        kept[key] = bounded[key]
        budget -= len(chunk)
    kept["details_truncated"] = True
    return kept, True


async def _persist_audit_row(db: AsyncSession, row: AuditLog, *, commit: bool) -> None:
    """Persist an audit row inside the caller's session or commit immediately."""
    db.add(row)
    if commit:
        await db.commit()
    else:
        await db.flush()


class AuditPersistenceError(RuntimeError):
    """A required audit event could not be durably committed."""


class AuditLogger:
    """
    Strict JSON audit logger (AGENTS Rule 3).

    Emits:
      1. Persistent row in drp_audit_logs (PostgreSQL).
      2. One-line JSON log event on stdout with exactly 5 mandatory top-level
         keys: timestamp, user_id, action, ip_address, details
         — ready for direct ingestion into an Elastic Security pipeline.
    """

    @staticmethod
    def _normalize_action(action: str) -> str:
        if action in AUDIT_ALLOWED_ACTIONS:
            return action
        log.warning("audit_action_unrecognized", action=action)
        return action

    @staticmethod
    def _stdout_event(
        ts: datetime,
        user_id: uuid.UUID | str | None,
        action: str,
        ip_address: str | None,
        details: dict | None,
    ) -> tuple[dict, uuid.UUID | None, str, str, datetime]:
        ts_iso = ts.astimezone(timezone.utc).isoformat()
        uid = None
        if user_id is not None:
            try:
                uid = uuid.UUID(str(user_id))
            except (ValueError, TypeError, AttributeError):
                uid = None
        ip = (ip_address or "unknown").strip() or "unknown"
        normalized_action = AuditLogger._normalize_action(action)
        det = {
            str(k): _safe_jsonable(_redact_detail_value(str(k), v))
            for k, v in (details or {}).items() if _permitted_key(str(k))
        }
        removed = len(det) != len(details or {})
        det, cut = _fit_details(det)
        if cut or removed:
            det["details_truncated"] = True
        # Correlation goes *inside* details, never beside it: the five top-level
        # fields are a published contract (see logging_config.AUDIT_FIELDS), and a
        # sixth would reach a SIEM index that maps the documented shape and
        # quietly become unindexed noise. A caller that already set its own id —
        # a Celery task adopting its producer's — wins.
        request_id = current_request_id()
        if request_id and "request_id" not in det:
            det["request_id"] = request_id
        return {
            "timestamp": ts_iso,
            "user_id": str(uid) if uid else None,
            "action": normalized_action,
            "ip_address": ip,
            "details": det,
        }, uid, ip, normalized_action, ts

    @staticmethod
    async def emit(
        db: AsyncSession,
        *,
        action: str,
        ip_address: str | None,
        user_id: uuid.UUID | str | None = None,
        details: dict | None = None,
        timestamp: datetime | None = None,
        require_persistence: bool = False,
        commit: bool = True,
        verified: dict[str, Any] | None = None,
    ) -> bool:
        """Write one audit event to the trail and to stdout.

        ``require_persistence`` is for the events the platform promises to
        record — an asset added or removed, an inventory changed by a promotion.
        When it is set and the row could not be written, this raises
        ``AuditPersistenceError`` instead of returning a flag nobody reads.

        ``commit=False`` writes into the caller's transaction rather than
        committing: the mutation this event describes is not durable until the
        caller commits, so neither is the event. That is what makes the promise
        hold — a caller that owns a mutation and its audit row in one transaction
        cannot end up with the first without the second. Use it with
        ``require_persistence`` and an explicit commit in the caller.
        """
        from app.core.config import settings

        if (
            not settings.AUDIT_LOG_READS
            and not require_persistence
            and action in _READ_ONLY_AUDIT_ACTIONS
        ):
            return True

        ts = timestamp or datetime.now(timezone.utc)
        event, uid, ip, normalized_action, ts_db = AuditLogger._stdout_event(
            ts, user_id, action, ip_address, details
        )
        event["details"]["audit_persisted"] = True

        persisted = False
        try:
            if (uid is not None and uid != service_actor.get() and not action.startswith(("access.","evidence.","operation.","customer."))
                    and not (action == "authz.denied" and "subject_id" in event["details"])
                    and "actor_email" not in event["details"]):
                from app.models.user import User
                actor = await db.get(User, uid)
                if actor is not None:
                    event["details"]["actor_email"] = actor.email

            row_details = dict(event["details"])
            row_details.pop("audit_persisted", None)
            row = AuditLog(
                timestamp=ts_db,
                user_id=uid,
                action=normalized_action,
                ip_address=ip,
                details=row_details,
                **envelope(normalized_action, {**row_details, **(verified or {})}, uid, require_persistence),
            )
            await _persist_audit_row(db, row, commit=commit)
            persisted = True
            # A later successful write proves the audit path recovered. Keep
            # readiness degraded only while the failure is current, rather than
            # carrying a transient database/SQLite error forever in this worker.
            if commit:
                clear_audit_degraded()
        except Exception as e:
            global _audit_degraded
            _audit_degraded = True
            try:
                await db.rollback()
            except Exception:
                pass
            log.error(
                "audit_db_write_failed",
                err=type(e).__name__,
                audit_degraded=True,
            )

        event["details"]["audit_persisted"] = persisted

        if persisted and not commit:
            sync = db.sync_session
            sync.info.setdefault(("audit",sync.get_nested_transaction()), []).append(event)
            return True

        _publish_audit_event(event)

        if require_persistence and not persisted:
            raise AuditPersistenceError(
                f"required audit event {normalized_action!r} was not persisted"
            )
        return persisted

    @staticmethod
    async def emit_operations_batch(
        db: AsyncSession, actor: uuid.UUID, items: list[tuple[str, dict[str, Any]]]
    ) -> None:
        """Flush mandatory child events together. Publish only after the enclosing commit."""
        if not items or len(items) > 50:
            raise ValueError("invalid operation count")
        events = []
        rows = []
        for name, details in items:
            if name not in {"operation.assign", "operation.priority"} or name not in AUDIT_ALLOWED_ACTIONS:
                raise ValueError("invalid operation")
            ev, uid, ip, action, ts = AuditLogger._stdout_event(
                datetime.now(timezone.utc), actor, name, None, details
            )
            payload = dict(ev["details"])
            rows.append(AuditLog(timestamp=ts, user_id=uid, action=action, ip_address=ip,
                                 details=payload, **envelope(action, payload, uid, True)))
            ev["details"]["audit_persisted"] = True
            events.append(ev)
        try:
            db.add_all(rows)
            await db.flush()
        except Exception as exc:
            global _audit_degraded
            _audit_degraded = True
            await db.rollback()
            raise AuditPersistenceError("required operations batch failed") from exc
        sync = db.sync_session
        sync.info.setdefault(("audit", sync.get_nested_transaction()), []).extend(events)

    @staticmethod
    async def emit_background(
        db: AsyncSession | None = None,
        *,
        action: str,
        ip_address: str | None,
        user_id: uuid.UUID | str | None = None,
        details: dict | None = None,
        timestamp: datetime | None = None,
    ) -> None:
        """Emit an audit row for read-heavy list/view endpoints.

        If a caller-scoped ``db`` session is provided it is used directly
        (``emit_background`` now runs in the request stack and never
        schedules fire-and-forget tasks). Otherwise a brand new isolated
        ``AsyncSessionLocal()`` is opened for the audit write.

        Guarantees:

        * No ``IllegalStateChangeError`` races — there is no ``ensure_future``.
        * No SQLite ``database is locked`` in tests — callers pass the same
          scoped session so only one DB connection is ever active.
        """
        if db is not None:
            await AuditLogger.emit(
                db,
                action=action,
                ip_address=ip_address,
                user_id=user_id,
                details=details,
                timestamp=timestamp,
            )
            return

        fresh_db: AsyncSession | None = None
        try:
            fresh_db = AsyncSessionLocal()
            await AuditLogger.emit(
                fresh_db,
                action=action,
                ip_address=ip_address,
                user_id=user_id,
                details=details,
                timestamp=timestamp,
            )
        finally:
            if fresh_db is not None:
                try:
                    await fresh_db.close()
                except Exception:
                    pass
