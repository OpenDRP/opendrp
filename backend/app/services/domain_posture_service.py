"""Deterministic Email Spoofing Posture (SPF/DMARC/CAA) and Subdomain Takeover evaluator.

Operates purely on stored ``DNSObservation`` rows collected by ``dns-resolver``
(and other DNS sources) with zero outbound network calls or paid APIs.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetType
from app.models.dns_observation import DNSObservation
from app.schemas.dns_posture import (
    DNSPostureResponse,
    DNSPostureSummary,
    DomainPostureFinding,
    DomainPostureItem,
    PostureGrade,
)

# Curated low-false-positive cloud/SaaS CNAME suffixes prone to dangling-CNAME takeover.
SUBDOMAIN_TAKEOVER_TARGETS: tuple[tuple[str, str], ...] = (
    ("github.io", "GitHub Pages"),
    ("s3.amazonaws.com", "AWS S3"),
    ("s3-website.amazonaws.com", "AWS S3 Website"),
    ("s3-website-us-east-1.amazonaws.com", "AWS S3 Website"),
    ("s3-website-us-west-2.amazonaws.com", "AWS S3 Website"),
    ("s3-website-eu-west-1.amazonaws.com", "AWS S3 Website"),
    ("azurewebsites.net", "Azure App Service"),
    ("cloudapp.azure.com", "Azure Cloud Services"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("blob.core.windows.net", "Azure Blob Storage"),
    ("herokuapp.com", "Heroku"),
    ("herokudns.com", "Heroku"),
    ("fastly.net", "Fastly"),
    ("shops.myshopify.com", "Shopify"),
    ("netlify.app", "Netlify"),
    ("vercel.app", "Vercel"),
    ("pantheonsite.io", "Pantheon"),
    ("zendesk.com", "Zendesk"),
    ("ghost.io", "Ghost"),
    ("bitbucket.io", "Bitbucket"),
    ("surge.sh", "Surge.sh"),
    ("readthedocs.io", "Read the Docs"),
    ("unbouncepages.com", "Unbounce"),
    ("wpengine.com", "WP Engine"),
    ("fly.dev", "Fly.io"),
    ("pages.dev", "Cloudflare Pages"),
)

_SPF_LOOKUP_MECH_RE = re.compile(
    r"(?:^|\s)[+\-~?]?(?:include:|a(?:[:/]|$|\s)|mx(?:[:/]|$|\s)|ptr(?:[:/]|$|\s)|exists:|redirect=)",
    re.IGNORECASE,
)
_DMARC_TAG_RE = re.compile(r"(?:^|;\s*)([a-z]+)\s*=\s*([^;\s]+)", re.IGNORECASE)


def _norm_host(value: str | None) -> str:
    return (value or "").strip().rstrip(".").lower()


def _extract_values(obs: DNSObservation) -> list[str]:
    vals: list[str] = []
    if obs.value:
        vals.append(str(obs.value).strip())
    meta = obs.metadata_json if isinstance(obs.metadata_json, dict) else {}
    raw_members = meta.get("record_values") or meta.get("values") or meta.get("records")
    if isinstance(raw_members, list):
        for item in raw_members:
            text = str(item).strip()
            if text and text not in vals:
                vals.append(text)
    return vals


def _clean_txt(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    return s.replace('" "', "").strip()


def _count_spf_lookups(spf: str) -> int:
    tokens = spf.split()
    count = 0
    for tok in tokens[1:]:
        clean = tok.lstrip("+-~?").lower()
        if (
            clean.startswith("include:")
            or clean == "a"
            or clean.startswith("a:")
            or clean.startswith("a/")
            or clean == "mx"
            or clean.startswith("mx:")
            or clean.startswith("mx/")
            or clean == "ptr"
            or clean.startswith("ptr:")
            or clean.startswith("exists:")
            or clean.startswith("redirect=")
        ):
            count += 1
    return count


def _parse_dmarc_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for match in _DMARC_TAG_RE.finditer(record):
        tags[match.group(1).lower()] = match.group(2).strip().lower()
    return tags


def _match_takeover_provider(cname_target: str) -> str | None:
    target = _norm_host(cname_target)
    if not target:
        return None
    for suffix, provider in SUBDOMAIN_TAKEOVER_TARGETS:
        if target == suffix or target.endswith(f".{suffix}"):
            return provider
    return None


def _grade_for_score(score: int) -> PostureGrade:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def evaluate_domain_posture(
    domain: str,
    observations: Iterable[DNSObservation],
) -> DomainPostureItem:
    """Evaluate email spoofing posture (SPF/DMARC/CAA) and subdomain takeover for one domain."""
    norm_domain = _norm_host(domain)
    dmarc_host = f"_dmarc.{norm_domain}"

    apex_txt: list[str] = []
    dmarc_txt: list[str] = []
    mx_records: list[str] = []
    caa_present = False
    cnames_by_host: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    hosts_with_ip: set[str] = set()
    has_dns_data = False

    for obs in observations:
        if obs.status not in {"current", "active"}:
            continue
        subj = _norm_host(obs.subject)
        rtype = (obs.record_type or "").upper()
        if not (
            subj == norm_domain
            or subj == dmarc_host
            or subj.endswith(f".{norm_domain}")
        ):
            continue
        if rtype in {"A", "AAAA", "MX", "TXT", "CNAME", "CAA", "NS"}:
            has_dns_data = True
        values = _extract_values(obs)
        meta = obs.metadata_json if isinstance(obs.metadata_json, dict) else {}

        if rtype in {"A", "AAAA"} and values:
            hosts_with_ip.add(subj)
        elif subj == norm_domain and rtype == "TXT":
            for v in values:
                cleaned = _clean_txt(v)
                if cleaned not in apex_txt:
                    apex_txt.append(cleaned)
        elif subj == dmarc_host and rtype == "TXT":
            for v in values:
                cleaned = _clean_txt(v)
                if cleaned not in dmarc_txt:
                    dmarc_txt.append(cleaned)
        elif subj == norm_domain and rtype == "MX":
            for v in values:
                if v not in mx_records:
                    mx_records.append(v)
        elif subj == norm_domain and rtype == "CAA" and values:
            caa_present = True
        elif rtype == "CNAME":
            for v in values:
                cnames_by_host[subj].append((_norm_host(v), meta))

    if not has_dns_data:
        return DomainPostureItem(
            domain=norm_domain,
            grade="unknown",
            score=None,
            has_dns_data=False,
            findings=[],
        )

    score = 100
    findings: list[DomainPostureFinding] = []

    # --- DMARC evaluation ---
    dmarc_records = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
    dmarc_record = dmarc_records[0] if dmarc_records else None
    dmarc_policy: str | None = None
    if not dmarc_records:
        score -= 35
        findings.append(
            DomainPostureFinding(
                code="dmarc_missing",
                severity="high",
                title="Missing DMARC record",
                detail=f"No v=DMARC1 TXT record was observed at {dmarc_host}. Attackers can spoof email from {norm_domain}.",
                remediation=f"Publish a TXT record at {dmarc_host} (e.g. v=DMARC1; p=quarantine; rua=mailto:dmarc@{norm_domain}).",
                subject=dmarc_host,
            )
        )
    else:
        tags = _parse_dmarc_tags(dmarc_record or "")
        dmarc_policy = tags.get("p")
        if dmarc_policy == "none" or not dmarc_policy:
            score -= 20
            findings.append(
                DomainPostureFinding(
                    code="dmarc_policy_none",
                    severity="medium",
                    title="DMARC policy is monitoring-only (p=none)",
                    detail=f"DMARC at {dmarc_host} does not instruct receivers to quarantine or reject spoofed mail.",
                    remediation="After reviewing aggregate reports, enforce p=quarantine or p=reject.",
                    subject=dmarc_host,
                )
            )
        elif dmarc_policy in {"quarantine", "reject"}:
            raw_pct = tags.get("pct")
            if raw_pct is not None and raw_pct.isdigit() and int(raw_pct) < 100:
                score -= 5
                findings.append(
                    DomainPostureFinding(
                        code="dmarc_partial_pct",
                        severity="low",
                        title=f"DMARC enforcement applies to only {raw_pct}% of mail",
                        detail=f"pct={raw_pct} leaves {100 - int(raw_pct)}% of spoofed messages unenforced.",
                        remediation="Raise pct=100 once legitimate senders pass SPF/DKIM alignment.",
                        subject=dmarc_host,
                    )
                )

    # --- SPF evaluation ---
    spf_records = [t for t in apex_txt if t.lower().startswith("v=spf1")]
    spf_record = spf_records[0] if spf_records else None
    if not spf_records:
        score -= 25
        findings.append(
            DomainPostureFinding(
                code="spf_missing",
                severity="high",
                title="Missing SPF record",
                detail=f"No v=spf1 TXT record was observed on {norm_domain}.",
                remediation="Publish an explicit SPF TXT record listing authorized mail senders ending in -all or ~all.",
                subject=norm_domain,
            )
        )
    else:
        if len(spf_records) > 1:
            score -= 25
            findings.append(
                DomainPostureFinding(
                    code="spf_multiple",
                    severity="high",
                    title="Multiple SPF records published",
                    detail=f"Found {len(spf_records)} v=spf1 TXT records on {norm_domain}; RFC 7208 treats this as a PermError.",
                    remediation="Merge all authorized senders into a single v=spf1 TXT record.",
                    subject=norm_domain,
                )
            )
        tokens_lower = (spf_record or "").lower().split()
        if "+all" in tokens_lower:
            score -= 40
            findings.append(
                DomainPostureFinding(
                    code="spf_plus_all",
                    severity="critical",
                    title="SPF allows any sender (+all)",
                    detail=f"{norm_domain} publishes +all in SPF, authorizing every host on the internet to send mail as your domain.",
                    remediation="Replace +all with -all (hard fail) or ~all (soft fail) immediately.",
                    subject=norm_domain,
                )
            )
        elif "?all" in tokens_lower:
            score -= 15
            findings.append(
                DomainPostureFinding(
                    code="spf_neutral_all",
                    severity="medium",
                    title="SPF uses neutral qualifier (?all)",
                    detail=f"{norm_domain} publishes ?all, providing no protection against unauthorized senders.",
                    remediation="Replace ?all with ~all or -all.",
                    subject=norm_domain,
                )
            )
        lookup_count = _count_spf_lookups(spf_record or "")
        if lookup_count > 10:
            score -= 20
            findings.append(
                DomainPostureFinding(
                    code="spf_too_many_lookups",
                    severity="high",
                    title=f"SPF exceeds 10 DNS lookups ({lookup_count})",
                    detail=f"SPF on {norm_domain} requires at least {lookup_count} DNS lookups, exceeding RFC 7208's limit of 10 (PermError).",
                    remediation="Flatten or remove unused SPF include:/a/mx mechanisms to stay at or below 10 lookups.",
                    subject=norm_domain,
                )
            )
        if any(t.lstrip("+-~?") == "ptr" or t.lstrip("+-~?").startswith("ptr:") for t in tokens_lower):
            score -= 5
            findings.append(
                DomainPostureFinding(
                    code="spf_deprecated_ptr",
                    severity="low",
                    title="SPF uses deprecated ptr mechanism",
                    detail="RFC 7208 discourages ptr because it is slow and unreliable.",
                    remediation="Replace ptr with explicit ip4/ip6 or include: mechanisms.",
                    subject=norm_domain,
                )
            )

    # --- CAA evaluation ---
    if not caa_present:
        score -= 10
        findings.append(
            DomainPostureFinding(
                code="caa_missing",
                severity="low",
                title="No CAA record restricting certificate authorities",
                detail=f"Any public CA can issue TLS certificates for {norm_domain}.",
                remediation="Publish a CAA record naming only your approved certificate authority (e.g. 0 issue \"letsencrypt.org\").",
                subject=norm_domain,
            )
        )

    # --- Subdomain takeover / dangling CNAME evaluation ---
    takeover_candidates = 0
    for host, entries in sorted(cnames_by_host.items()):
        for target, meta in entries:
            provider = _match_takeover_provider(target)
            if provider is None:
                continue
            is_dangling = (
                host not in hosts_with_ip
                or bool(meta.get("dangling"))
                or bool(meta.get("nxdomain"))
            )
            if is_dangling:
                takeover_candidates += 1
                score -= 25
                findings.append(
                    DomainPostureFinding(
                        code="subdomain_takeover_risk",
                        severity="high",
                        title=f"Potential subdomain takeover ({provider})",
                        detail=f"{host} has a CNAME pointing to {target} ({provider}) with no active A/AAAA resolution observed.",
                        remediation=f"Verify whether {host} is still provisioned in {provider}; if decommissioned, delete the dangling CNAME record.",
                        subject=host,
                        target=target,
                        provider=provider,
                    )
                )

    bounded_score = max(0, min(100, score))
    return DomainPostureItem(
        domain=norm_domain,
        grade=_grade_for_score(bounded_score),
        score=bounded_score,
        has_dns_data=True,
        spf_record=spf_record,
        dmarc_record=dmarc_record,
        dmarc_policy=dmarc_policy,
        caa_present=caa_present,
        mx_count=len(mx_records),
        takeover_candidates=takeover_candidates,
        findings=findings,
    )


async def compute_dns_posture(
    db: AsyncSession,
    *,
    domain_filter: str | None = None,
) -> DNSPostureResponse:
    """Compute Email Spoofing Posture & Subdomain Takeover summary for monitored domains."""
    q = select(Asset).where(
        Asset.asset_type == AssetType.domain,
        Asset.is_active.is_(True),
    )
    if domain_filter:
        norm = _norm_host(domain_filter)
        q = q.where(Asset.normalized_value == norm)
    domain_assets = (await db.execute(q.order_by(Asset.normalized_value.asc()))).scalars().all()
    domains = [_norm_host(a.normalized_value or a.asset_value) for a in domain_assets]
    domains = [d for d in dict.fromkeys(domains) if d]

    if not domains:
        return DNSPostureResponse(
            domains=[],
            summary=DNSPostureSummary(
                total_domains=0,
                evaluated_domains=0,
                grade_counts={},
                high_or_critical_findings=0,
                takeover_risks=0,
            ),
        )

    observations = list(
        (
            await db.execute(
                select(DNSObservation).where(
                    DNSObservation.status.in_(("current", "active"))
                )
            )
        )
        .scalars()
        .all()
    )

    items = [evaluate_domain_posture(d, observations) for d in domains]
    grade_counts: dict[str, int] = {}
    high_or_critical = 0
    takeover_risks = 0
    evaluated = 0
    for item in items:
        grade_counts[item.grade] = grade_counts.get(item.grade, 0) + 1
        if item.has_dns_data:
            evaluated += 1
        takeover_risks += item.takeover_candidates
        high_or_critical += sum(
            1 for f in item.findings if f.severity in {"critical", "high"}
        )

    return DNSPostureResponse(
        domains=items,
        summary=DNSPostureSummary(
            total_domains=len(items),
            evaluated_domains=evaluated,
            grade_counts=grade_counts,
            high_or_critical_findings=high_or_critical,
            takeover_risks=takeover_risks,
        ),
    )
