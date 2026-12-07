"""Tests for allowlist/suppression rules, ingestion suppression, and phishing bulk triage."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models.phishing import PhishingDomain
from app.models.suppression import SuppressionRule
from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


@pytest.mark.asyncio
async def test_suppression_rules_crud_and_rbac(
    client, db_session, auth_headers_analyst, auth_headers_viewer
) -> None:
    # Viewer cannot create rules
    denied = await client.post(
        "/api/v1/suppressions",
        headers=auth_headers_viewer,
        json={
            "scope": "phishing",
            "match_type": "domain_suffix",
            "pattern": "*.amazonaws.com",
        },
    )
    assert denied.status_code == 403

    # Invalid domain rejected with 400
    bad = await client.post(
        "/api/v1/suppressions",
        headers=auth_headers_analyst,
        json={
            "scope": "phishing",
            "match_type": "exact_domain",
            "pattern": "local",
        },
    )
    assert bad.status_code == 400

    # Create domain_suffix rule (strips leading *. and lowercases)
    created = await client.post(
        "/api/v1/suppressions",
        headers=auth_headers_analyst,
        json={
            "scope": "phishing",
            "match_type": "domain_suffix",
            "pattern": "*.AmazonAWS.com.",
            "reason": "Shared cloud hosting",
            "apply_to_existing": False,
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    rule_id = body["rule"]["id"]
    assert body["rule"]["pattern"] == "amazonaws.com"
    assert body["rule"]["is_active"] is True
    assert body["suppressed_existing"] == 0

    # Duplicate returns 409
    dup = await client.post(
        "/api/v1/suppressions",
        headers=auth_headers_analyst,
        json={
            "scope": "phishing",
            "match_type": "domain_suffix",
            "pattern": "amazonaws.com",
        },
    )
    assert dup.status_code == 409

    # Viewer can list rules
    listed = await client.get(
        "/api/v1/suppressions?search=amazon",
        headers=auth_headers_viewer,
    )
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
    assert listed.json()["items"][0]["id"] == rule_id

    # Toggle inactive
    patched = await client.patch(
        f"/api/v1/suppressions/{rule_id}",
        headers=auth_headers_analyst,
        json={"is_active": False, "reason": "Paused"},
    )
    assert patched.status_code == 200
    assert patched.json()["is_active"] is False
    assert patched.json()["reason"] == "Paused"

    # Delete rule
    deleted = await client.delete(
        f"/api/v1/suppressions/{rule_id}",
        headers=auth_headers_analyst,
    )
    assert deleted.status_code == 204

    after = await client.get("/api/v1/suppressions", headers=auth_headers_viewer)
    assert after.json()["total"] == 0


@pytest.mark.asyncio
async def test_suppression_applies_retroactively_and_on_ingestion(
    client, db_session, auth_headers_analyst
) -> None:
    # Seed two existing phishing rows: one unreviewed, one explicitly confirmed
    unreviewed = PhishingDomain(
        phishing_domain="ec2-1-2-3-4.amazonaws.com",
        matched_asset="pwned",
        ip_address="32.199.125.161",
        detection_source="shodan",
        status="active",
        verdict=None,
    )
    confirmed = PhishingDomain(
        phishing_domain="evil.amazonaws.com",
        matched_asset="pwned",
        ip_address="32.199.125.162",
        detection_source="shodan",
        status="active",
        verdict="confirmed",
        verdict_reason="Confirmed phishing kit",
    )
    db_session.add_all([unreviewed, confirmed])
    await db_session.commit()

    resp = await client.post(
        "/api/v1/suppressions",
        headers=auth_headers_analyst,
        json={
            "scope": "phishing",
            "match_type": "domain_suffix",
            "pattern": "amazonaws.com",
            "reason": "AWS noise",
            "apply_to_existing": True,
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["suppressed_existing"] == 1
    rule_id = resp.json()["rule"]["id"]

    await db_session.refresh(unreviewed)
    await db_session.refresh(confirmed)
    assert unreviewed.verdict == "rejected"
    assert unreviewed.status == "resolved"
    assert (
        unreviewed.verdict_reason
        == "Suppressed by allowlist rule (domain_suffix: amazonaws.com) — AWS noise"
    )
    # Confirmed human verdict must NOT be overridden
    assert confirmed.verdict == "confirmed"

    # Ingestion should suppress a new matching subdomain
    conn = await ConnectorService(db_session).register(
        name="phishing-shodan",
        connector_type="phishing",
        default_job_type="phishing.shodan",
    )
    specs = await load_modules(db_session)
    res = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=[
            {
                "phishing_domain": "new-host.amazonaws.com",
                "matched_asset": "pwned",
                "ip_address": "198.51.100.10",
            },
            {
                "phishing_domain": "real-phish-example.org",
                "matched_asset": "pwned",
                "ip_address": "198.51.100.11",
            },
        ],
        connector_name=conn.name,
        connector_type=conn.connector_type,
        finding_kind="phishing",
        module_spec=specs["phishing"],
    )
    assert res.created == 1
    assert res.unchanged == 1

    suppressed_row = (
        await db_session.execute(
            select(PhishingDomain).where(
                PhishingDomain.phishing_domain == "new-host.amazonaws.com"
            )
        )
    ).scalar_one_or_none()
    assert suppressed_row is None

    # Deactivating the rule lets future ingestion pass
    await client.patch(
        f"/api/v1/suppressions/{rule_id}",
        headers=auth_headers_analyst,
        json={"is_active": False},
    )
    res2 = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=[
            {
                "phishing_domain": "new-host.amazonaws.com",
                "matched_asset": "pwned",
                "ip_address": "198.51.100.10",
            }
        ],
        connector_name=conn.name,
        connector_type=conn.connector_type,
        finding_kind="phishing",
        module_spec=specs["phishing"],
    )
    assert res2.created == 1


@pytest.mark.asyncio
async def test_phishing_bulk_verdict_confirm_reject_and_allowlist(
    client, db_session, auth_headers_analyst, auth_headers_viewer
) -> None:
    r1 = PhishingDomain(
        phishing_domain="bulk-one.example.net",
        matched_asset="example.com",
        ip_address="203.0.113.1",
        detection_source="shodan",
        status="active",
    )
    r2 = PhishingDomain(
        phishing_domain="bulk-two.example.net",
        matched_asset="example.com",
        ip_address="203.0.113.2",
        detection_source="shodan",
        status="active",
    )
    r3 = PhishingDomain(
        phishing_domain="cdn-noise.cloudfront.net",
        matched_asset="example.com",
        ip_address="203.0.113.3",
        detection_source="shodan",
        status="active",
    )
    db_session.add_all([r1, r2, r3])
    await db_session.commit()

    # Viewer forbidden
    denied = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_viewer,
        json={"ids": [str(r1.id)], "action": "confirm"},
    )
    assert denied.status_code == 403

    # Reject without reason -> 400
    no_reason = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_analyst,
        json={"ids": [str(r1.id)], "action": "reject"},
    )
    assert no_reason.status_code == 400

    # Confirm r1
    confirmed = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_analyst,
        json={"ids": [str(r1.id)], "action": "confirm", "reason": "Confirmed clone"},
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json() == {"updated": 1, "rules_created": 0, "skipped": 0}
    await db_session.refresh(r1)
    assert r1.verdict == "confirmed"

    # Reject r2 with reason
    rejected = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_analyst,
        json={"ids": [str(r2.id)], "action": "reject", "reason": "Parked domain"},
    )
    assert rejected.status_code == 200
    assert rejected.json() == {"updated": 1, "rules_created": 0, "skipped": 0}
    await db_session.refresh(r2)
    assert r2.verdict == "rejected"
    assert r2.status == "resolved"

    # Allowlist r3
    allowlisted = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_analyst,
        json={
            "ids": [str(r3.id)],
            "action": "allowlist",
            "allowlist_match_type": "domain_suffix",
            "reason": "CDN noise",
        },
    )
    assert allowlisted.status_code == 200, allowlisted.text
    assert allowlisted.json()["rules_created"] == 1
    assert allowlisted.json()["updated"] >= 1
    await db_session.refresh(r3)
    assert r3.verdict == "rejected"
    assert r3.status == "resolved"

    rules = list((await db_session.execute(select(SuppressionRule))).scalars().all())
    assert len(rules) == 1
    assert rules[0].pattern == "cdn-noise.cloudfront.net"
    assert rules[0].match_type == "domain_suffix"


@pytest.mark.asyncio
async def test_phishing_bulk_verdict_edge_cases(
    client, db_session, auth_headers_analyst
) -> None:
    import uuid

    missing_id = str(uuid.uuid4())
    ip_row = PhishingDomain(
        phishing_domain="198.51.100.77",
        matched_asset="example.com",
        ip_address="198.51.100.77",
        detection_source="shodan",
        status="active",
    )
    bad_row = PhishingDomain(
        phishing_domain="not a valid domain or ip !!!",
        matched_asset="example.com",
        ip_address=None,
        detection_source="shodan",
        status="active",
    )
    confirmed_row = PhishingDomain(
        phishing_domain="reactivate-me.example.org",
        matched_asset="example.com",
        ip_address="203.0.113.99",
        detection_source="shodan",
        status="active",
        verdict="confirmed",
    )
    inactive_rule = SuppressionRule(
        scope="phishing",
        match_type="exact_domain",
        pattern="reactivate-me.example.org",
        reason="Previously disabled",
        is_active=False,
    )
    db_session.add_all([ip_row, bad_row, confirmed_row, inactive_rule])
    await db_session.commit()

    # Confirm with a missing ID exercises the row-is-None skip branch
    resp_confirm = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_analyst,
        json={"ids": [missing_id, str(ip_row.id)], "action": "confirm"},
    )
    assert resp_confirm.status_code == 200
    assert resp_confirm.json()["skipped"] == 1
    assert resp_confirm.json()["updated"] == 1

    # Allowlist with missing ID, IP literal (ip_cidr fallback), unparseable value,
    # and a confirmed row whose existing rule is inactive
    resp_allow = await client.post(
        "/api/v1/phishing/threats/bulk-verdict",
        headers=auth_headers_analyst,
        json={
            "ids": [missing_id, str(ip_row.id), str(bad_row.id), str(confirmed_row.id)],
            "action": "allowlist",
            "allowlist_match_type": "exact_domain",
            "reason": "Bulk edge case test",
        },
    )
    assert resp_allow.status_code == 200, resp_allow.text
    body = resp_allow.json()
    assert body["rules_created"] == 1  # ip_cidr rule created; inactive rule reactivated
    assert body["skipped"] == 2  # missing_id + bad_row
    assert body["updated"] >= 2

    await db_session.refresh(inactive_rule)
    await db_session.refresh(confirmed_row)
    await db_session.refresh(ip_row)
    assert inactive_rule.is_active is True
    assert confirmed_row.verdict == "rejected"
    assert ip_row.verdict == "rejected"
