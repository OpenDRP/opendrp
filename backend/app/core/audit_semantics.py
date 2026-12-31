"""Shared classification for stored events and pre-envelope history."""

from __future__ import annotations

from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import case, func

from app.models.audit import AuditLog

operation: ContextVar[UUID | None] = ContextVar("audit_operation", default=None)
cause: ContextVar[UUID | None] = ContextVar("event_cause", default=None)
service_actor: ContextVar[UUID | None] = ContextVar("audit_service", default=None)
KNOWN_RESULTS = {
    "success",
    "failed",
    "denied",
    "pending",
    "unknown",
    "cancelled",
    "conflict",
}
KNOWN_STAGES = {
    "authorized",
    "observed",
    "committed",
    "requested",
    "rejected",
    "proposed",
    "queued",
    "rendered",
    "published",
    "terminal",
    "response_started",
    "transport_written",
}
DENIED = frozenset(
    """
mssp.denied operation.denied access.denied authz.denied auth.login.locked auth.mfa.required outbound.blocked
rate_limit.manual_action_blocked rate_limit.request_blocked report.artifact.rejected
source_account.quota_denied license.rejected
""".split()
)
FAILED = frozenset(
    """
auth.login.failure auth.mfa.failure auth.mfa.setup_failed auth.password.change_failed
auth.reauthentication.failure auth.refresh.failure alert.dispatch.failed
connector.scan.failed report.generate.failed report.download.missing
settings.telegram.validate_failed settings.test_email_failed settings.test_telegram_failed
settings.test_webhook_failed task.failed user.invitation.failed user.notification.failed
report.generate.abandoned evidence.failed operation.failed
""".split()
)
PENDING = frozenset(
    """
evidence.download report.intent report.generate.retry task.started auth.mfa.setup_started source.scan.queued
dns_security.scan.queued report.generate export.downloaded report.download
phishing.evidence_pack.downloaded users.export asset.export access.export
""".split()
)
INDETERMINATE = frozenset(
    """
user.invitation.skipped user.notification.skipped users.bulk access.report
access.review access.use access.triage
""".split()
)


def classify(action: str, details: dict[str, Any]) -> str:
    from app.core.audit import AUDIT_ALLOWED_ACTIONS

    if action == "scim.directory":
        return {"refused": "denied", "ok": "success", "unchanged": "success"}.get(
            str(details.get("outcome")), "unknown"
        )
    if action in DENIED:
        return "denied"
    if action in FAILED:
        return "failed"
    if action in PENDING:
        return "pending"
    if action in INDETERMINATE or action not in AUDIT_ALLOWED_ACTIONS:
        return "unknown"
    return "success"


def result_expression():
    from app.core.audit import AUDIT_ALLOWED_ACTIONS

    action = AuditLog.action
    scim = AuditLog.details["outcome"].as_string()
    historical = case(
        (
            action == "scim.directory",
            case(
                (scim == "refused", "denied"),
                (scim.in_(("ok", "unchanged")), "success"),
                else_="unknown",
            ),
        ),
        (action.in_(DENIED), "denied"),
        (action.in_(FAILED), "failed"),
        (action.in_(PENDING), "pending"),
        (action.in_(INDETERMINATE), "unknown"),
        (action.in_(AUDIT_ALLOWED_ACTIONS), "success"),
        else_="unknown",
    )
    return func.coalesce(AuditLog.outcome, historical)


BASIS = {
    "method": {"oidc", "password", "service", "scim", "cli", "totp", "recovery_code"},
    "factor": {"recovery", "totp", "verified_idp", "primary"},
    "purpose": {"policy", "identity", "credentials", "grant", "delegation", "review",
                "sensitive", "export", "restricted_report"},
    "phase": {"draft", "scheduled", "enforced", "retired"},
    "transition": {"schedule", "retire"},
    "operation": {
        "submit", "publish", "cancel", "list", "download", "review.open", "review.keep",
        "review.revoke", "review.close", "external_membership", "session_policy_transition",
        "session_policy_license_transition", "case", "query", "revoke", "hold", "release",
        "retention", "archive", "destination", "pause", "resume", "replay", "checkpoint",
        "reconcile", "segment",
    },
    "result": {
        "authorized",
        "allowed",
        "denied",
        "applied",
        "queued",
        "ready",
        "refused",
        "unchanged",
        "revoked",
        "expired",
        "published",
        "cancelled",
        "second_admin_required",
    },
    "reason": {
        "validated",
        "granted",
        "revoked",
        "expired",
        "denied",
        "unavailable",
        "policy_changed",
        "forbidden",
        "delivery_capacity",
        "trust",
        "channel_unavailable",
        "issuance_cancelled",
    },
}


def envelope(
    action: str, fields: dict[str, Any], actor: UUID | None, mandatory: bool
) -> dict[str, Any]:
    outcome = classify(action, fields)
    kind = "human" if actor else "system"
    if actor and service_actor.get() == actor:
        kind = "service"
    elif not actor and action == "scim.directory":
        kind = "provisioning"
    elif fields.get("source") == "cli":
        kind = "host"
    stage = "committed" if mandatory else "observed"
    if outcome in {"denied", "failed"}:
        stage = "rejected"
    elif action == "access.use" and fields.get("result") == "authorized":
        stage, outcome = "authorized", "success"
    elif outcome == "pending":
        stage = "requested"
    if action == "operation.conflict":
        stage, outcome = "rejected", "conflict"
    elif action == "operation.export":
        stage, outcome = "authorized", "unknown"
    elif action in {"operation.preview", "evidence.preview"}:
        stage = "proposed"
    elif action == "report.generate.completed":
        stage = "published"
    elif action.endswith(".queued") or (
        action == "evidence.applied" and fields.get("result") == "queued"
    ):
        stage, outcome = "queued", "pending"
    elif action == "report.generate.abandoned":
        stage, outcome = "terminal", "cancelled"
    elif action == "evidence.download":
        stage = "authorized"
    # Interpret only explicit observations by current producers. Older rows
    # keep the conservative classification in result_expression.
    if action == "access.report" and fields.get("result") == "allowed" and mandatory:
        stage, outcome = {
            "submit": ("requested", "pending"),
            "publish": ("published", "success"),
            "cancel": ("terminal", "cancelled"),
            "download": ("authorized", "pending"),
            "list": ("authorized", "success"),
        }.get(str(fields.get("operation")), ("observed", "unknown"))
    elif action == "access.use" and fields.get("result") == "allowed":
        stage, outcome = "authorized", "success"
    elif mandatory and (
        (action == "access.triage" and fields.get("result") == "allowed")
        or (action == "access.review" and fields.get("result") == "applied")
    ):
        stage, outcome = "committed", "success"
    elif action == "report.download" and fields.get("delivery_state") == "response_started":
        stage, outcome = "response_started", "pending"
    elif action == "report.generate" and type(fields.get("schedule_ok")) is bool:
        stage, outcome = ("queued", "pending") if fields["schedule_ok"] else ("rejected", "failed")
    elif action == "access.export" and fields.get("result") == "allowed":
        stage, outcome = "rendered", "pending"
    context: dict[str, Any] = {
        key: fields[key]
        for key in (
            "revision",
            "previous_revision",
            "generation",
            "sequence",
            "credential_epoch",
            "source_version",
            "profile_version",
            "version",
            "previous_version",
            "affected",
            "families_revoked",
            "transition_families_revoked",
            "family_count",
            "access_version",
            "policy_revision",
            "assurance_version",
        )
        if type(fields.get(key)) is int
    }
    for key in (
        "job_id",
        "source_id",
        "target_id",
        "report_id",
        "installation_id",
        "subject_id",
        "family_id",
        "event_id",
        "grant_id",
        "assignment_id",
        "period_id",
        "review_id",
        "session_id",
        "user_id",
        "credential_id",
        "generation",
        "identity_link_id",
        "link_id",
        "refresh_family_id",
        "recipient_id",
        "reviewer",
        "decision",
    ):
        if key == "generation" and key in context:
            continue
        try:
            context[key] = str(UUID(str(fields[key])))
        except (KeyError, ValueError):
            continue
    for stamp in ("proof_until", "effective_at", "transition_end"):
        if isinstance(fields.get(stamp), str):
            try:
                at = datetime.fromisoformat(fields[stamp])
                if at.tzinfo:
                    context[stamp] = at.astimezone(timezone.utc).isoformat()
            except (ValueError, OverflowError):
                continue
    for key, options in BASIS.items():
        if isinstance(fields.get(key), str) and fields[key] in options:
            context[key] = fields[key]
    return dict(
        envelope_version=1,
        cause_id=cause.get(),
        operation_id=operation.get() or uuid4(),
        actor_kind=kind,
        stage=stage,
        outcome=outcome,
        event_class=action.partition(".")[0][:48],
        context={**context, "mandatory": mandatory, "attempt": str(uuid4())},
    )
