"""Allowlist / suppression matching and normalization for noisy findings."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.phishing import PhishingDomain
from app.models.suppression import SuppressionRule

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

VALID_SCOPES = frozenset({"phishing", "brand_abuse", "all"})
VALID_MATCH_TYPES = frozenset(
    {
        "exact_domain",
        "domain_suffix",
        "ip_cidr",
        "official_handle",
        "official_app_id",
    }
)


def normalize_suppression_pattern(match_type: str, raw_pattern: str) -> str:
    """Validate and canonicalize a suppression pattern for its match_type."""
    if match_type not in VALID_MATCH_TYPES:
        raise ValueError(f"Unsupported match_type: {match_type}")
    cleaned = (raw_pattern or "").strip()
    if not cleaned:
        raise ValueError("Pattern must not be empty")
    if _CONTROL_RE.search(cleaned):
        raise ValueError("Pattern must not contain control characters")

    if match_type in {"exact_domain", "domain_suffix"}:
        domain = cleaned.lower()
        if match_type == "domain_suffix":
            if domain.startswith("*."):
                domain = domain[2:]
            domain = domain.lstrip(".")
        domain = domain.rstrip(".")
        if len(domain) > 253 or not _DOMAIN_RE.fullmatch(domain):
            raise ValueError(
                f"Pattern '{raw_pattern}' is not a valid domain for {match_type}"
            )
        return domain

    if match_type == "ip_cidr":
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Pattern '{raw_pattern}' is not a valid IP address or CIDR"
            ) from exc
        return str(net)

    # official_handle / official_app_id
    normalized = cleaned.lower()
    if len(normalized) > 255:
        raise ValueError("Pattern must be at most 255 characters")
    return normalized


def rule_matches_phishing(
    rule: SuppressionRule,
    *,
    domain: str,
    ip_address: str | None = None,
) -> bool:
    """Return True when an active suppression rule covers this phishing candidate."""
    if not rule.is_active or rule.scope not in {"phishing", "all"}:
        return False
    norm_domain = (domain or "").strip().rstrip(".").lower()
    if rule.match_type == "exact_domain":
        return bool(norm_domain) and norm_domain == rule.pattern
    if rule.match_type == "domain_suffix":
        return bool(norm_domain) and (
            norm_domain == rule.pattern
            or norm_domain.endswith(f".{rule.pattern}")
        )
    if rule.match_type == "ip_cidr":
        try:
            net = ipaddress.ip_network(rule.pattern, strict=False)
        except ValueError:
            return False
        for candidate_ip in (ip_address, norm_domain):
            if not candidate_ip:
                continue
            try:
                if ipaddress.ip_address(candidate_ip.strip()) in net:
                    return True
            except ValueError:
                continue
        return False
    return False


async def list_active_phishing_rules(db: AsyncSession) -> list[SuppressionRule]:
    rows = (
        await db.execute(
            select(SuppressionRule).where(
                SuppressionRule.is_active.is_(True),
                SuppressionRule.scope.in_(("phishing", "all")),
            )
        )
    ).scalars().all()
    return list(rows)


async def find_matching_phishing_rule(
    db: AsyncSession,
    *,
    domain: str,
    ip_address: str | None = None,
    rules: Iterable[SuppressionRule] | None = None,
) -> SuppressionRule | None:
    """Return the first active rule matching the phishing domain or IP, if any."""
    candidates = (
        list(rules) if rules is not None else await list_active_phishing_rules(db)
    )
    for rule in candidates:
        if rule_matches_phishing(rule, domain=domain, ip_address=ip_address):
            return rule
    return None


def rule_matches_brand_abuse(
    rule: SuppressionRule,
    *,
    handle_or_app_id: str | None = None,
    external_id: str | None = None,
    publisher_or_owner: str | None = None,
    url: str | None = None,
) -> bool:
    """Return True when an active suppression rule covers this brand_abuse candidate."""
    if not rule.is_active or rule.scope not in {"brand_abuse", "all"}:
        return False
    pattern = (rule.pattern or "").strip().lower()
    if not pattern:
        return False

    if rule.match_type in {"official_handle", "official_app_id"}:
        target_pat = pattern.lstrip("@")
        for candidate in (handle_or_app_id, external_id, publisher_or_owner):
            if not candidate:
                continue
            norm = str(candidate).strip().lower().lstrip("@")
            if norm and norm == target_pat:
                return True
        return False

    if rule.match_type in {"exact_domain", "domain_suffix"} and url:
        from urllib.parse import urlsplit

        try:
            host = (urlsplit(str(url).strip()).hostname or "").strip().rstrip(".").lower()
        except ValueError:
            host = ""
        if not host:
            return False
        if rule.match_type == "exact_domain":
            return host == pattern
        return host == pattern or host.endswith(f".{pattern}")

    return False


async def list_active_brand_abuse_rules(db: AsyncSession) -> list[SuppressionRule]:
    rows = (
        await db.execute(
            select(SuppressionRule).where(
                SuppressionRule.is_active.is_(True),
                SuppressionRule.scope.in_(("brand_abuse", "all")),
            )
        )
    ).scalars().all()
    return list(rows)


async def find_matching_brand_abuse_rule(
    db: AsyncSession,
    *,
    handle_or_app_id: str | None = None,
    external_id: str | None = None,
    publisher_or_owner: str | None = None,
    url: str | None = None,
    rules: Iterable[SuppressionRule] | None = None,
) -> SuppressionRule | None:
    """Return the first active rule matching this brand_abuse candidate, if any."""
    candidates = (
        list(rules) if rules is not None else await list_active_brand_abuse_rules(db)
    )
    for rule in candidates:
        if rule_matches_brand_abuse(
            rule,
            handle_or_app_id=handle_or_app_id,
            external_id=external_id,
            publisher_or_owner=publisher_or_owner,
            url=url,
        ):
            return rule
    return None


async def apply_rule_to_existing_phishing(
    db: AsyncSession,
    rule: SuppressionRule,
    *,
    actor_id: uuid.UUID | None,
) -> int:
    """Reject unreviewed phishing candidates that match ``rule``.

    Already-decided rows (e.g. explicitly confirmed by an analyst) are left
    untouched so an allowlist rule never silently overrides a human verdict.
    """
    if not rule.is_active or rule.scope not in {"phishing", "all"}:
        return 0
    unreviewed = (
        await db.execute(
            select(PhishingDomain).where(PhishingDomain.verdict.is_(None))
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    reason = f"Suppressed by allowlist rule ({rule.match_type}: {rule.pattern})"
    if rule.reason:
        reason = f"{reason} — {rule.reason}"
    reason = reason[:2000]
    count = 0
    for row in unreviewed:
        if rule_matches_phishing(
            rule,
            domain=str(row.phishing_domain),
            ip_address=row.ip_address,
        ):
            row.verdict = "rejected"
            row.verdict_reason = reason
            row.verdict_by = actor_id
            row.verdict_at = now
            row.status = "resolved"
            count += 1
    if count:
        await db.flush()
    return count
