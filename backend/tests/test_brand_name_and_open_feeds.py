"""Tests for Plan 048 / Wave 2 / batch-06: brand_name AssetType & Zero-Key Open Feeds."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


def _load_open_feeds_module() -> ModuleType:
    """Import connectors/open_feeds/main.py with connectors/base on sys.path."""
    repo_root = Path(__file__).resolve().parents[2]
    sdk_path = str(repo_root / "connectors" / "base")
    if sdk_path not in sys.path:
        sys.path.insert(0, sdk_path)
    mod_path = repo_root / "connectors" / "open_feeds" / "main.py"
    spec = importlib.util.spec_from_file_location("opendrp_open_feeds_main", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_match_urlhaus_lines_matches_domains_subdomains_and_ips():
    mod = _load_open_feeds_module()
    feed_text = "\n".join(
        [
            "# URLhaus online feed",
            "https://portal.acme.com/dropper.exe",
            "http://198.51.100.42:8080/payload.bin",
            "https://unrelated.example.org/malware.zip",
            "https://portal.acme.com/dropper.exe",  # duplicate
        ]
    )
    hits = mod.match_urlhaus_lines(
        feed_text,
        domains=["acme.com"],
        ips=["198.51.100.42"],
    )
    assert len(hits) == 2
    by_asset = {h["matched_asset"]: h for h in hits}
    assert by_asset["acme.com"]["feed"] == "urlhaus"
    assert by_asset["acme.com"]["category"] == "malware_url"
    assert by_asset["198.51.100.42"]["indicator"] == "http://198.51.100.42:8080/payload.bin"


def test_match_openphish_lines_respects_min_length_and_matches_brand():
    mod = _load_open_feeds_module()
    feed_text = "\n".join(
        [
            "https://login-acme-billing.xyz/verify",
            "https://evil.example.net/ok/login",
            "https://mybrand-support.top/signin",
        ]
    )
    hits = mod.match_openphish_lines(
        feed_text,
        domains=[],
        keywords=["ok", "mybrand"],  # "ok" (<4 chars) must be ignored
        brand_names=["Acme"],
    )
    assert len(hits) == 2
    matched_assets = {h["matched_asset"] for h in hits}
    assert matched_assets == {"Acme", "mybrand"}
    assert all(h["feed"] == "openphish" for h in hits)


def test_match_ransomware_victims_uses_word_boundaries():
    mod = _load_open_feeds_module()
    victims = [
        {
            "victim": "Acme Financial Group",
            "group": "lockbit3",
            "website": "acme-fin.example",
            "discovered": "2026-12-07",
            "post_url": "https://www.ransomware.live/id/123",
        },
        {
            "victim": "Subacme Industries",
            "group": "blackcat",
            "website": "subacme.example",
            "discovered": "2026-12-07",
        },
        {
            "victim": "Unrelated Corp",
            "group": "cl0p",
            "website": "https://portal.target-corp.test",
            "discovered": "2026-12-07",
        },
    ]
    hits = mod.match_ransomware_victims(
        victims,
        brand_names=["Acme"],
        domains=["target-corp.test"],
    )
    assert len(hits) == 2
    by_asset = {h["matched_asset"]: h for h in hits}
    assert "Acme" in by_asset
    assert by_asset["Acme"]["indicator"] == "lockbit3:Acme Financial Group"
    assert by_asset["target-corp.test"]["feed"] == "ransomware_live"
    assert by_asset["target-corp.test"]["category"] == "ransomware_victim"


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
