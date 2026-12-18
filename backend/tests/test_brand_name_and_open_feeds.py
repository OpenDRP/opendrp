"""Tests for Plan 048 / Wave 2 / batch-06: brand_name AssetType & Zero-Key Open Feeds."""

from __future__ import annotations


import pytest

from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


@pytest.mark.asyncio
async def test_brand_name_asset_crud_and_snapshot(client, db_session, auth_headers_analyst):
    create_resp = await client.post(
        "/api/v1/assets",
        headers=auth_headers_analyst,
        json={
            "asset_type": "brand_name",
            "asset_value": "Acme Cloud",
            "criticality": "high",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    assert created["asset_type"] == "brand_name"
    assert created["asset_value"] == "Acme Cloud"

    # Reject forbidden quote characters
    bad_resp = await client.post(
        "/api/v1/assets",
        headers=auth_headers_analyst,
        json={
            "asset_type": "brand_name",
            "asset_value": 'Acme "Injected"',
            "criticality": "medium",
        },
    )
    assert bad_resp.status_code == 422

    snapshot = await ConnectorService(db_session)._active_asset_snapshot(
        asset_types=["brand_name"]
    )
    assert snapshot["brand_names"] == ["Acme Cloud"]


@pytest.mark.asyncio
async def test_threat_feeds_module_ingests_and_deduplicates(
    client, db_session, auth_headers_viewer
):
    conn = await ConnectorService(db_session).register(
        name="threat-feeds-open",
        connector_type="threat_feeds",
        default_job_type="threat_feeds.open",
    )
    specs = await load_modules(db_session)
    assert "threat_feeds" in specs

    payload = [
        {
            "matched_asset": "Acme Cloud",
            "feed": "ransomware_live",
            "indicator": "lockbit3:Acme Cloud",
            "category": "ransomware_victim",
            "reference_url": "https://www.ransomware.live/id/99",
            "summary": "Listed on ransomware leak site.",
        },
        {
            "matched_asset": "Acme Cloud",
            "feed": "ransomware_live",
            "indicator": "lockbit3:Acme Cloud",
            "category": "ransomware_victim",
            "reference_url": "https://www.ransomware.live/id/99",
            "summary": "Duplicate in same batch.",
        },
    ]
    res = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=payload,
        connector_name=conn.name,
        connector_type=conn.connector_type,
        finding_kind="threat_feed_match",
        module_spec=specs["threat_feeds"],
    )
    assert res.created == 1
    await db_session.commit()

    list_resp = await client.get(
        "/api/v1/findings",
        headers=auth_headers_viewer,
        params={"module": "threat_feeds"},
    )
    assert list_resp.status_code == 200, list_resp.text
    data = list_resp.json()
    assert data["total"] == 1
    assert data["items"][0]["title"] == "lockbit3:Acme Cloud"
