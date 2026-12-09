"""Tests for Plan 048 batch-04: Self-Service Takedown Kit & Evidence Pack."""

from __future__ import annotations

import hashlib
import io
import json
import uuid
import zipfile
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.models.phishing import PhishingCandidateSignal, PhishingDomain
from app.services.takedown_service import (
    HostingRdapInfo,
    lookup_ip_rdap,
    parse_rdap_ip_payload,
)


def test_parse_rdap_ip_payload_extracts_org_asn_and_abuse_email():
    payload = {
        "name": "CLOUD-NET-1",
        "arin_originas0_originautnums": [13335],
        "entities": [
            {
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting Inc."]]],
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["fn", {}, "text", "Abuse Desk"],
                                ["email", {}, "text", "abuse@example-host.net"],
                            ],
                        ],
                    }
                ],
            }
        ],
    }
    info = parse_rdap_ip_payload(payload)
    assert info.hosting_org == "Example Hosting Inc."
    assert info.hosting_asn == "AS13335"
    assert info.hosting_abuse_email == "abuse@example-host.net"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_ip", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "not-an-ip", ""])
async def test_lookup_ip_rdap_refuses_non_global_addresses(bad_ip: str):
    mock_get = AsyncMock()
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.get = mock_get

    with patch("app.services.takedown_service.httpx.AsyncClient", return_value=mock_client):
        result = await lookup_ip_rdap(bad_ip)

    assert result is None
    mock_get.assert_not_awaited()


async def _seed_phishing_threat(db_session) -> PhishingDomain:
    threat = PhishingDomain(
        id=uuid.uuid4(),
        phishing_domain="acme-secure-login.com",
        matched_asset="acme.com",
        ip_address="198.51.100.42",
        web_ports="80,443",
        detection_source="dnstwist",
        whois_registrar="Example Registrar LLC",
        whois_abuse_email="abuse@example-registrar.test",
        domain_created_at=datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
        status="active",
        confidence=85,
        verdict="confirmed",
    )
    db_session.add(threat)
    await db_session.flush()
    db_session.add(
        PhishingCandidateSignal(
            candidate_id=threat.id,
            name="young_domain",
            value=5,
            confidence=25,
            source="whois",
            observed_at=datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc),
        )
    )
    await db_session.commit()
    await db_session.refresh(threat)
    return threat


@pytest.mark.asyncio
async def test_takedown_lifecycle_stamps_timestamps(client, db_session, auth_headers_analyst):
    threat = await _seed_phishing_threat(db_session)

    req_resp = await client.patch(
        f"/api/v1/phishing/threats/{threat.id}",
        headers=auth_headers_analyst,
        json={"status": "takedown_requested"},
    )
    assert req_resp.status_code == 200, req_resp.text
    req_data = req_resp.json()
    assert req_data["status"] == "takedown_requested"
    assert req_data["takedown_requested_at"] is not None
    assert req_data["takedown_resolved_at"] is None

    done_resp = await client.patch(
        f"/api/v1/phishing/threats/{threat.id}",
        headers=auth_headers_analyst,
        json={"status": "taken_down"},
    )
    assert done_resp.status_code == 200, done_resp.text
    done_data = done_resp.json()
    assert done_data["status"] == "taken_down"
    assert done_data["takedown_requested_at"] == req_data["takedown_requested_at"]
    assert done_data["takedown_resolved_at"] is not None


@pytest.mark.asyncio
async def test_get_takedown_kit_enriches_rdap_and_builds_notice(client, db_session, auth_headers_viewer):
    threat = await _seed_phishing_threat(db_session)
    fake_rdap = HostingRdapInfo(
        hosting_org="CloudHost Corp",
        hosting_asn="AS64512",
        hosting_abuse_email="abuse@cloudhost.test",
    )

    with patch("app.services.takedown_service.lookup_ip_rdap", new=AsyncMock(return_value=fake_rdap)):
        resp = await client.get(
            f"/api/v1/phishing/threats/{threat.id}/takedown-kit",
            headers=auth_headers_viewer,
        )

    assert resp.status_code == 200, resp.text
    kit = resp.json()
    assert kit["phishing_domain"] == "acme-secure-login.com"
    assert kit["matched_asset"] == "acme.com"
    assert kit["registrar_name"] == "Example Registrar LLC"
    assert kit["registrar_abuse_email"] == "abuse@example-registrar.test"
    assert kit["hosting_org"] == "CloudHost Corp"
    assert kit["hosting_asn"] == "AS64512"
    assert kit["hosting_abuse_email"] == "abuse@cloudhost.test"
    assert len(kit["signals"]) == 1
    assert kit["signals"][0]["name"] == "young_domain"
    assert kit["abuse_notice_subject"] == (
        "[Abuse Report] Phishing / Brand Impersonation: acme-secure-login.com targeting acme.com"
    )
    assert "AS64512" in kit["abuse_notice_body"]
    assert len(kit["report_urls"]) == 5


@pytest.mark.asyncio
async def test_download_evidence_pack_returns_valid_zip_with_sha256_manifest(
    client, db_session, auth_headers_viewer
):
    threat = await _seed_phishing_threat(db_session)
    threat.hosting_org = "CloudHost Corp"
    threat.hosting_asn = "AS64512"
    threat.hosting_abuse_email = "abuse@cloudhost.test"
    await db_session.commit()

    resp = await client.get(
        f"/api/v1/phishing/threats/{threat.id}/evidence-pack",
        headers=auth_headers_viewer,
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/zip"
    assert "evidence-acme-secure-login.com.zip" in resp.headers["content-disposition"]

    with zipfile.ZipFile(io.BytesIO(resp.content), "r") as zf:
        names = set(zf.namelist())
        assert names == {"README.txt", "evidence.json", "abuse_notice.txt", "report_links.txt"}

        readme = zf.read("README.txt").decode("utf-8")
        evidence_bytes = zf.read("evidence.json")
        notice_bytes = zf.read("abuse_notice.txt")
        links_bytes = zf.read("report_links.txt")

        assert hashlib.sha256(evidence_bytes).hexdigest() in readme
        assert hashlib.sha256(notice_bytes).hexdigest() in readme
        assert hashlib.sha256(links_bytes).hexdigest() in readme

        evidence = json.loads(evidence_bytes.decode("utf-8"))
        assert evidence["phishing_domain"] == "acme-secure-login.com"
        assert evidence["hosting_abuse_email"] == "abuse@cloudhost.test"


@pytest.mark.asyncio
async def test_takedown_kit_404_for_missing_threat(client, auth_headers_viewer):
    missing_id = uuid.uuid4()
    resp = await client.get(
        f"/api/v1/phishing/threats/{missing_id}/takedown-kit",
        headers=auth_headers_viewer,
    )
    assert resp.status_code == 404
