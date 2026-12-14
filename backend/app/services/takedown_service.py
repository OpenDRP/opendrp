"""Self-service Takedown Kit & Evidence Pack builder for confirmed phishing threats.

Assembles registrar & hosting abuse contacts (with best-effort public IP RDAP
enrichment), a structured RFC-2142 abuse notice, direct reporting links for
major blocklists, and a downloadable ZIP evidence bundle with SHA-256 hashes.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import httpx
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.phishing import PhishingCandidateSignal, PhishingDomain

log = structlog.get_logger()

_RDAP_IP_BASE = "https://rdap.org/ip/"
_RDAP_MAX_REDIRECTS = 3
_RDAP_TIMEOUT_SECONDS = 6.0
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass(frozen=True)
class HostingRdapInfo:
    hosting_org: str | None = None
    hosting_asn: str | None = None
    hosting_abuse_email: str | None = None


def _extract_vcard_field(entity: dict[str, Any], field_name: str) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for entry in vcard[1]:
        if isinstance(entry, list) and len(entry) >= 4 and entry[0] == field_name:
            val = entry[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def parse_rdap_ip_payload(data: dict[str, Any]) -> HostingRdapInfo:
    """Extract hosting org, ASN, and abuse email from a standard IP RDAP response."""
    if not isinstance(data, dict):
        return HostingRdapInfo()

    hosting_org: str | None = None
    raw_name = data.get("name")
    if isinstance(raw_name, str) and raw_name.strip():
        hosting_org = raw_name.strip()[:255]

    hosting_asn: str | None = None
    origin_asns = data.get("arin_originas0_originautnums")
    if isinstance(origin_asns, list) and origin_asns:
        first_asn = str(origin_asns[0]).strip()
        if first_asn:
            hosting_asn = first_asn if first_asn.upper().startswith("AS") else f"AS{first_asn}"

    abuse_email: str | None = None
    fallback_email: str | None = None

    def _walk_entities(entities: Any) -> None:
        nonlocal hosting_org, abuse_email, fallback_email
        if not isinstance(entities, list):
            return
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = {str(r).lower() for r in (ent.get("roles") or []) if isinstance(r, str)}
            fn = _extract_vcard_field(ent, "fn")
            email = _extract_vcard_field(ent, "email")
            if fn and ("registrant" in roles or not hosting_org):
                hosting_org = fn[:255]
            if email:
                if "abuse" in roles and not abuse_email:
                    abuse_email = email[:255]
                elif not fallback_email:
                    fallback_email = email[:255]
            _walk_entities(ent.get("entities"))

    _walk_entities(data.get("entities"))
    return HostingRdapInfo(
        hosting_org=hosting_org,
        hosting_asn=hosting_asn[:64] if hosting_asn else None,
        hosting_abuse_email=abuse_email or fallback_email,
    )


async def lookup_ip_rdap(ip_raw: str | None) -> HostingRdapInfo | None:
    """Best-effort global IP RDAP lookup via IANA RDAP bootstrap (ARIN/RIPE/APNIC/LACNIC/AFRINIC).

    Refuses private, loopback, link-local, and non-global addresses and validates
    every redirect hop through ``ensure_allowed(..., strict=True)`` so no internal
    address is ever queried.
    """
    import asyncio
    from urllib.parse import urljoin, urlsplit
    from app.core.outbound import OutboundBlocked, ensure_allowed

    if not ip_raw:
        return None
    candidate = ip_raw.strip().split(",")[0].strip()
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if not addr.is_global:
        return None

    url = f"{_RDAP_IP_BASE}{addr.compressed}"
    try:
        async with httpx.AsyncClient(
            timeout=_RDAP_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            resp = None
            for _ in range(_RDAP_MAX_REDIRECTS + 1):
                host = (urlsplit(url).hostname or "").strip()
                if not host:
                    return None
                await asyncio.to_thread(ensure_allowed, host, strict=True)
                resp = await client.get(
                    url,
                    headers={"Accept": "application/rdap+json, application/json"},
                )
                if resp.status_code in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("location")
                    if not location:
                        return None
                    next_url = urljoin(url, location)
                    if not next_url.lower().startswith("https://"):
                        return None
                    url = next_url
                    continue
                break
        if resp is None or resp.status_code != 200:
            return None
        return parse_rdap_ip_payload(resp.json())
    except (httpx.HTTPError, ValueError, OutboundBlocked) as exc:
        log.debug("takedown_rdap_lookup_unavailable", ip=addr.compressed, err=type(exc).__name__)
        return None


async def check_open_takedown_liveness(db: AsyncSession, *, limit: int = 50) -> dict[str, int]:
    """Check DNS reachability of open phishing takedowns and auto-resolve dead domains."""
    import asyncio
    import socket

    rows = (
        await db.execute(
            select(PhishingDomain)
            .where(PhishingDomain.status == "takedown_requested")
            .order_by(PhishingDomain.updated_at.asc())
            .limit(limit)
        )
    ).scalars().all()
    if not rows:
        return {"checked": 0, "still_live": 0, "resolved": 0}

    now = datetime.now(timezone.utc)
    still_live = 0
    resolved = 0
    for row in rows:
        domain = (row.phishing_domain or "").strip().lower().rstrip(".")
        if not domain:
            continue
        try:
            await asyncio.to_thread(socket.getaddrinfo, domain, 443, type=socket.SOCK_STREAM)
            still_live += 1
        except socket.gaierror as exc:
            nxdomain_errnos = {socket.EAI_NONAME}
            if hasattr(socket, "EAI_NODATA"):
                nxdomain_errnos.add(socket.EAI_NODATA)
            if exc.errno not in nxdomain_errnos:
                still_live += 1
                continue
            row.status = "taken_down"
            row.takedown_resolved_at = now
            row.signals = {
                **(row.signals or {}),
                "takedown_liveness": {
                    "status": "nxdomain",
                    "checked_at": now.isoformat(),
                },
            }
            resolved += 1
        except OSError:
            still_live += 1

    if resolved > 0:
        await db.commit()
    return {"checked": len(rows), "still_live": still_live, "resolved": resolved}


def build_report_urls(phishing_domain: str) -> list[dict[str, str]]:
    """Direct external blocklist / abuse submission URLs for a phishing domain."""
    encoded_url = quote(f"https://{phishing_domain}", safe="")
    encoded_domain = quote(phishing_domain, safe="")
    return [
        {
            "provider": "google_safe_browsing",
            "label": "Google Safe Browsing",
            "url": f"https://safebrowsing.google.com/safebrowsing/report_phish/?url={encoded_url}",
        },
        {
            "provider": "microsoft_security",
            "label": "Microsoft Security Intelligence",
            "url": "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site-guest",
        },
        {
            "provider": "cloudflare_abuse",
            "label": "Cloudflare Abuse",
            "url": "https://abuse.cloudflare.com/phishing",
        },
        {
            "provider": "netcraft",
            "label": "Netcraft Phishing Report",
            "url": f"https://report.netcraft.com/report?url={encoded_url}",
        },
        {
            "provider": "urlhaus",
            "label": "abuse.ch URLhaus",
            "url": f"https://urlhaus.abuse.ch/browse.php?search={encoded_domain}",
        },
    ]


def build_abuse_notice(
    *,
    phishing_domain: str,
    matched_asset: str,
    ip_address: str | None,
    web_ports: str | None,
    domain_created_at: datetime | None,
    registrar_name: str | None,
    hosting_org: str | None,
    hosting_asn: str | None,
    confidence: int,
    verdict: str | None,
    signals: list[dict[str, Any]],
    generated_at: datetime,
) -> tuple[str, str]:
    """Generate a ready-to-send RFC-2142 plain-text phishing abuse report."""
    subject = f"[Abuse Report] Phishing / Brand Impersonation: {phishing_domain} targeting {matched_asset}"

    lines = [
        "To Whom It May Concern,",
        "",
        "We are reporting an active phishing / brand impersonation domain targeting our organization.",
        "",
        "=== Incident Summary ===",
        f"Suspicious Domain : {phishing_domain}",
        f"Targeted Brand    : {matched_asset}",
        f"IP Address        : {ip_address or 'Not resolved'}",
        f"Observed Ports    : {web_ports or 'N/A'}",
        f"Domain Created    : {domain_created_at.isoformat() if domain_created_at else 'Unknown'}",
        f"Registrar         : {registrar_name or 'Unknown'}",
        f"Hosting Provider  : {hosting_org or 'Unknown'}"
        + (f" ({hosting_asn})" if hosting_asn else ""),
        f"Confidence Score  : {confidence}/100"
        + (f" (Analyst Verdict: {verdict})" if verdict else ""),
        f"Report Timestamp  : {generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "=== Technical Indicators ===",
    ]
    if signals:
        for sig in signals:
            obs = sig.get("observed_at") or "n/a"
            lines.append(
                f"- {sig['name']} (+{sig['confidence']} pts, source={sig.get('source') or 'platform'}, observed={obs}): {sig.get('value')}"
            )
    else:
        lines.append("- Look-alike domain registered targeting protected brand asset.")

    lines.extend(
        [
            "",
            "=== Requested Action ===",
            "Please investigate this domain/infrastructure for phishing and trademark/brand abuse",
            "and suspend DNS resolution or hosting services in accordance with your Acceptable Use Policy.",
            "",
            "Please confirm receipt of this report and provide a case reference number.",
            "",
            "Regards,",
            "Security Operations Team (generated via OpenDRP)",
        ]
    )
    return subject, "\n".join(lines)


async def build_takedown_kit(
    db: AsyncSession,
    threat: PhishingDomain,
    *,
    refresh_rdap: bool = False,
) -> dict[str, Any]:
    """Build a structured Takedown Kit for one phishing threat row."""
    if threat.ip_address and (refresh_rdap or not threat.hosting_abuse_email):
        rdap = await lookup_ip_rdap(threat.ip_address)
        if rdap is not None:
            if rdap.hosting_org and (refresh_rdap or not threat.hosting_org):
                threat.hosting_org = rdap.hosting_org
            if rdap.hosting_asn and (refresh_rdap or not threat.hosting_asn):
                threat.hosting_asn = rdap.hosting_asn
            if rdap.hosting_abuse_email and (refresh_rdap or not threat.hosting_abuse_email):
                threat.hosting_abuse_email = rdap.hosting_abuse_email
            await db.flush()

    sig_rows = list(
        (
            await db.execute(
                select(PhishingCandidateSignal)
                .where(PhishingCandidateSignal.candidate_id == threat.id)
                .order_by(PhishingCandidateSignal.confidence.desc(), PhishingCandidateSignal.name.asc())
            )
        )
        .scalars()
        .all()
    )
    signals = [
        {
            "name": row.name,
            "confidence": int(row.confidence or 0),
            "value": row.value,
            "source": row.source,
            "observed_at": row.observed_at.isoformat() if row.observed_at else None,
        }
        for row in sig_rows
    ]

    generated_at = datetime.now(timezone.utc)
    subject, body = build_abuse_notice(
        phishing_domain=threat.phishing_domain,
        matched_asset=threat.matched_asset,
        ip_address=threat.ip_address,
        web_ports=threat.web_ports,
        domain_created_at=threat.domain_created_at,
        registrar_name=threat.whois_registrar,
        hosting_org=threat.hosting_org,
        hosting_asn=threat.hosting_asn,
        confidence=int(threat.confidence or 0),
        verdict=threat.verdict,
        signals=signals,
        generated_at=generated_at,
    )

    return {
        "threat_id": threat.id,
        "phishing_domain": threat.phishing_domain,
        "matched_asset": threat.matched_asset,
        "status": threat.status,
        "confidence": int(threat.confidence or 0),
        "verdict": threat.verdict,
        "ip_address": threat.ip_address,
        "web_ports": threat.web_ports,
        "domain_created_at": threat.domain_created_at,
        "takedown_requested_at": threat.takedown_requested_at,
        "takedown_resolved_at": threat.takedown_resolved_at,
        "registrar_name": threat.whois_registrar,
        "registrar_abuse_email": threat.whois_abuse_email,
        "hosting_org": threat.hosting_org,
        "hosting_asn": threat.hosting_asn,
        "hosting_abuse_email": threat.hosting_abuse_email,
        "signals": signals,
        "abuse_notice_subject": subject,
        "abuse_notice_body": body,
        "report_urls": build_report_urls(threat.phishing_domain),
        "generated_at": generated_at,
    }


def safe_evidence_filename(phishing_domain: str) -> str:
    cleaned = _SAFE_FILENAME_RE.sub("_", phishing_domain.strip().lower()).strip("._")
    if not cleaned:
        cleaned = "threat"
    return f"evidence-{cleaned[:80]}.zip"


def build_evidence_zip(kit: dict[str, Any]) -> bytes:
    """Package the Takedown Kit into a downloadable ZIP with SHA-256 hashes."""
    serializable = dict(kit)
    serializable["threat_id"] = str(kit["threat_id"])
    for key in ("domain_created_at", "takedown_requested_at", "takedown_resolved_at", "generated_at"):
        val = serializable.get(key)
        if isinstance(val, datetime):
            serializable[key] = val.isoformat()

    evidence_bytes = json.dumps(serializable, indent=2, sort_keys=True).encode("utf-8")
    notice_bytes = (
        f"Subject: {kit['abuse_notice_subject']}\n\n{kit['abuse_notice_body']}\n"
    ).encode("utf-8")
    links_bytes = (
        "\n".join(f"{item['label']}: {item['url']}" for item in kit["report_urls"]) + "\n"
    ).encode("utf-8")

    manifest_lines = [
        "OpenDRP Phishing Evidence Pack",
        f"Domain      : {kit['phishing_domain']}",
        f"Brand Asset : {kit['matched_asset']}",
        f"Generated   : {serializable['generated_at']}",
        "",
        "SHA-256 File Integrity Manifest:",
        f"  {hashlib.sha256(evidence_bytes).hexdigest()}  evidence.json",
        f"  {hashlib.sha256(notice_bytes).hexdigest()}  abuse_notice.txt",
        f"  {hashlib.sha256(links_bytes).hexdigest()}  report_links.txt",
        "",
    ]
    readme_bytes = "\n".join(manifest_lines).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.txt", readme_bytes)
        zf.writestr("evidence.json", evidence_bytes)
        zf.writestr("abuse_notice.txt", notice_bytes)
        zf.writestr("report_links.txt", links_bytes)
    return buf.getvalue()
