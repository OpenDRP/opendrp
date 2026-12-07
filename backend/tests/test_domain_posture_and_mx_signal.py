"""Unit and API tests for Email Spoofing Posture (SPF/DMARC/CAA), Subdomain Takeover, and Phishing MX signal."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.models.asset import Asset, AssetType
from app.models.dns_observation import DNSObservation
from app.models.phishing import PhishingDomain
from app.models.source_observation import SourceObservation
from app.services.domain_posture_service import evaluate_domain_posture
from app.services.phishing_score_service import record_stored_signals


def _obs(
    subject: str,
    record_type: str,
    value: str,
    *,
    metadata_json: dict | None = None,
    key_suffix: str = "1",
) -> DNSObservation:
    now = datetime.now(timezone.utc)
    return DNSObservation(
        observation_key=f"{subject}:{record_type}:{key_suffix}",
        observation_type="dns_record",
        subject=subject,
        record_type=record_type,
        value=value,
        source="dns-resolver",
        first_seen_at=now,
        last_seen_at=now,
        status="current",
        metadata_json=metadata_json or {},
    )


def test_domain_posture_unknown_when_no_dns_observations() -> None:
    res = evaluate_domain_posture("example.com", [])
    assert res.grade == "unknown"
    assert res.score is None
    assert res.has_dns_data is False
    assert res.findings == []


def test_domain_posture_grade_a_when_spf_dmarc_caa_hardened() -> None:
    obs = [
        _obs("example.com", "A", "93.184.216.34"),
        _obs("example.com", "TXT", '"v=spf1 include:_spf.google.com -all"'),
        _obs("_dmarc.example.com", "TXT", '"v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com"'),
        _obs("example.com", "CAA", '0 issue "letsencrypt.org"'),
        _obs("example.com", "MX", "10 mail.example.com"),
    ]
    res = evaluate_domain_posture("example.com", obs)
    assert res.grade == "A"
    assert res.score == 100
    assert res.dmarc_policy == "reject"
    assert res.caa_present is True
    assert res.mx_count == 1
    assert res.findings == []


def test_domain_posture_flags_spoofing_risks_and_spf_lookup_limit() -> None:
    too_many_includes = " ".join(f"include:s{i}.example.net" for i in range(11))
    obs = [
        _obs("weak.example.com", "A", "93.184.216.34"),
        _obs("weak.example.com", "TXT", f"v=spf1 {too_many_includes} +all"),
    ]
    res = evaluate_domain_posture("weak.example.com", obs)
    codes = {f.code for f in res.findings}
    assert "dmarc_missing" in codes
    assert "spf_plus_all" in codes
    assert "spf_too_many_lookups" in codes
    assert "caa_missing" in codes
    assert res.grade == "F"
    assert res.score is not None and res.score < 40


def test_domain_posture_flags_dangling_cname_subdomain_takeover_only() -> None:
    obs = [
        _obs("example.com", "TXT", "v=spf1 -all"),
        _obs("_dmarc.example.com", "TXT", "v=DMARC1; p=reject"),
        _obs("example.com", "CAA", '0 issue "letsencrypt.org"'),
        # Dangling CNAME (no A/AAAA for blog.example.com)
        _obs("blog.example.com", "CNAME", "abandoned-org.github.io"),
        # Active CNAME (has A record for docs.example.com -> should NOT flag)
        _obs("docs.example.com", "CNAME", "live-docs.netlify.app"),
        _obs("docs.example.com", "A", "75.2.60.5"),
    ]
    res = evaluate_domain_posture("example.com", obs)
    takeover = [f for f in res.findings if f.code == "subdomain_takeover_risk"]
    assert len(takeover) == 1
    assert takeover[0].subject == "blog.example.com"
    assert takeover[0].provider == "GitHub Pages"
    assert res.takeover_candidates == 1


@pytest.mark.asyncio
async def test_dns_posture_endpoint_and_filter(
    client, db_session, auth_headers_viewer
) -> None:
    db_session.add_all(
        [
            Asset(
                asset_type=AssetType.domain,
                asset_value="alpha.example.com",
                normalized_value="alpha.example.com",
                criticality="high",
                is_active=True,
            ),
            Asset(
                asset_type=AssetType.domain,
                asset_value="beta.example.com",
                normalized_value="beta.example.com",
                criticality="medium",
                is_active=True,
            ),
            _obs("alpha.example.com", "A", "203.0.113.10"),
            _obs("alpha.example.com", "TXT", "v=spf1 -all"),
            _obs("_dmarc.alpha.example.com", "TXT", "v=DMARC1; p=none"),
        ]
    )
    await db_session.commit()

    resp = await client.get("/api/v1/dns/posture", headers=auth_headers_viewer)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["summary"]["total_domains"] == 2
    assert body["summary"]["evaluated_domains"] == 1
    by_domain = {d["domain"]: d for d in body["domains"]}
    assert by_domain["alpha.example.com"]["dmarc_policy"] == "none"
    assert by_domain["alpha.example.com"]["grade"] == "C"
    assert by_domain["beta.example.com"]["grade"] == "unknown"

    filtered = await client.get(
        "/api/v1/dns/posture?domain=alpha.example.com",
        headers=auth_headers_viewer,
    )
    assert filtered.status_code == 200
    assert len(filtered.json()["domains"]) == 1


@pytest.mark.asyncio
async def test_phishing_mail_ready_signal_scores_mx_hosts(db_session) -> None:
    cand = PhishingDomain(
        phishing_domain="lookalike-mail.example.org",
        matched_asset="example.org",
        ip_address="203.0.113.55",
        detection_source="dnstwist",
        status="active",
    )
    db_session.add(cand)
    await db_session.flush()

    now = datetime.now(timezone.utc)
    db_session.add(
        SourceObservation(
            module="phishing",
            source="dnstwist",
            subject=cand.phishing_domain,
            matched_asset=cand.matched_asset,
            candidate_id=cand.id,
            observation_key="dnstwist:mx:lookalike-mail.example.org",
            payload={
                "metadata": {
                    "capability": "mx",
                    "mx_hosts": ["mail.lookalike-mail.example.org"],
                }
            },
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    await db_session.flush()

    await record_stored_signals(db_session, candidate=cand)
    assert cand.signals.get("mail_ready") == "mx_hosts"
    assert cand.confidence == 10
