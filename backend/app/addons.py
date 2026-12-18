"""Offline package policy shared by the host installer and platform.

The platform ships reviewed disclosures independently of image availability.
Release fragments must match this policy. A host operator supplies their
independently trusted file hash, never a digest read from the fragment itself.
"""
import hashlib
import json
import re
from datetime import date, datetime, timezone
from pathlib import Path

DESCRIPTOR = json.loads(Path(__file__).with_name("hibp.json").read_text("utf8"))
NAME = "breaches-hibp"
PACKAGE = "hibp"
# Platform identifier written into the reviewed release fragments.
# A platform patch does not change the catalog contract.
CATALOG_PLATFORM = "0.11.0"
SERVICE = "addon-hibp"
PREVIEW = {**DESCRIPTOR["functions"][0], **{
    k: DESCRIPTOR[k] for k in ("package", "version", "protocol", "sdk", "schema")
}}


OPTIONAL = json.loads(Path(__file__).with_name("optional.json").read_text("utf8"))
FEEDS = ("urlhaus", "openphish", "ransomware-live")
INSTALLABLE = (PACKAGE, *FEEDS)
CATALOG = {PACKAGE: DESCRIPTOR, **OPTIONAL}
NAMES = {slug: CATALOG[slug]["functions"][0]["function"] for slug in INSTALLABLE}
OWNERS = {name: slug for slug, name in NAMES.items()}


BLOCKED = {
    row["function"] for slug, item in OPTIONAL.items() if slug not in INSTALLABLE
    for row in item["functions"]
}
MANAGED = BLOCKED | set(OWNERS)


def preview(slug):
    m = CATALOG[slug]
    return {**m["functions"][0], **{key: m[key] for key in ("package","version","protocol","sdk","schema")}}


class Refused(ValueError):
    """Safe to display to an operator."""


def today():
    return datetime.now(timezone.utc).date()


def fingerprint(record):
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def policy_error(record):
    if record.get("commercial") not in {"free-commercial", "licensed"}:
        return "Commercial use has not been verified"
    if not date.fromisoformat(record["reviewed"]) <= today() < date.fromisoformat(record["expires"]):
        return "Commercial review is missing or expired"
    return None


def validate(entry):
    if not isinstance(entry, dict) or set(entry) != {
        "schema", "package", "platform", "image", "version", "state", "settings", "records", "evidence"
    }:
        raise Refused("Unexpected catalog format")
    slug = entry["package"]
    if not isinstance(slug, str) or slug not in INSTALLABLE:
        raise Refused("Provider not approved for installation")
    descriptor = CATALOG[slug]
    name = NAMES[slug]
    if (type(entry["schema"]) is not int or entry["schema"] != 1 or entry["platform"] != CATALOG_PLATFORM
            or any(entry[k] != descriptor[k] for k in ("package", "state", "settings"))
            or not isinstance(entry["records"], dict) or set(entry["records"]) != {name}
            or not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", entry["version"])):
        raise Refused("Unsupported package, function or platform")
    record = entry["records"][name]
    digest = entry["image"].split("@")[-1]
    expected = {**preview(slug), "version": entry["version"], "image_digest": digest}
    if (not re.fullmatch("sha256:[a-f0-9]{64}", digest)
            or entry["image"] != descriptor["image"] + "@" + digest
            or fingerprint(record) != fingerprint(expected)):
        raise Refused("Image, SDK or reviewed terms differ from the trusted catalog")
    proof = entry["evidence"]
    if (not isinstance(proof, dict) or set(proof) != {
            "tests", "run", "commit", "archive", "smoke", "trivy", "sbom", "provenance"}
            or not re.fullmatch("[a-f0-9]{40}", proof["commit"])
            or not re.fullmatch("[a-f0-9]{64}", proof["archive"])
            or type(proof["run"]) is not int or proof["run"] < 1 or proof["tests"] != "success"
            or any(proof[k] != digest for k in ("trivy", "smoke", "sbom", "provenance"))):
        raise Refused("Incomplete release evidence")
    return record


def blocker(state, account):
    if not state.get("entry"):
        return "Package not installed"
    record = validate(state["entry"])
    if reason := policy_error(record):
        return reason
    feed = record["package"] in FEEDS
    if not feed and (not account or (account.policy or {}).get("approved") is not True or account.source_id != PACKAGE):
        return "Approve the HIBP provider account and quota"
    grant = state.get("grant") or {}
    identity = fingerprint(record)
    fields = {"account", "record", "expires"}
    if feed:
        fields.add("daily_budget")
        limit = grant.get("daily_budget")
        if type(limit) is not int or not 1 <= limit <= 1440:
            return "A separate daily snapshot budget is required"
    if (set(grant) != fields or grant["account"] != (record["package"] if feed else str(account.id))
            or grant["record"] != identity or not today() < date.fromisoformat(grant["expires"])
            <= date.fromisoformat(record["expires"])):
        return "Review licensed export rights" if feed else "Verify the key and subscription for this account and release"
    if state.get("consent") != identity:
        return "Data transfer has not been approved"
    return None


def describe(conn, account, job=None, *, stale_seconds=120, slug=PACKAGE):
    state = (conn.addon if conn else None) or {}
    entry = state.get("entry")
    record = validate(entry) if entry else preview(slug)
    reason = blocker(state, account)
    now = datetime.now(timezone.utc)
    ready = conn.readiness or {} if conn else {}
    if not entry:
        status = "not_installed"
    elif policy_error(record):
        status = "blocked"
    elif not conn.is_enabled:
        status = "disabled" if state.get("disabled") else "unconfigured"
    elif reason:
        status = "blocked"
    elif not conn.has_token or not conn.last_seen_at or (
        now - conn.last_seen_at.replace(tzinfo=timezone.utc)
    ).total_seconds() > stale_seconds:
        status = "offline"
    elif (not ready.get("credentials_configured") or ready.get("provider_error")
          or ready.get("credential_state") in {"invalid", "unsupported"}
          or not ready.get("capabilities") or conn.last_error
          or (job and job.status in ("error", "partial") and conn.token_created_at and
              job.created_at.replace(tzinfo=timezone.utc) >= conn.token_created_at.replace(tzinfo=timezone.utc))):
        status = "degraded"
    else:
        status = "running"
    result = "no_data"
    if job and job.status == "success" and isinstance(job.result_summary, dict):
        summary = job.result_summary
        count = summary.get("findings")
        if summary.get("new_breach_rows", 0) and type(summary["new_breach_rows"]) is int:
            count = summary["new_breach_rows"]
        elif summary.get("emails_scanned") or summary.get("domains_scanned"):
            result = "completed"
        if type(count) is int and count >= 0:
            result = "matches" if count else "zero_matches"
    elif job:
        result = str(getattr(job.status, "value", job.status))
    return {
        "record": record, "fingerprint": fingerprint(record) if entry else None,
        "state": status, "reason": policy_error(record) or reason,
        "approved": bool(entry and state.get("consent") == fingerprint(record)),
        "can_consent": bool(entry and not policy_error(record) and not conn.is_enabled),
        "can_activate": bool(entry and not reason and not conn.is_enabled),
        "coverage": [record["function"]] if status == "running" else [],
        "last_result": result, "retained": bool(state.get("removed")),
    }
