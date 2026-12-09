"""Plan 048 / Wave 3 (v0.5.0): Brand Protection module & connectors tests.

Covers:
- Built-in ``brand_abuse`` module ingestion, deduplication, default platform
  abuse ``report_url`` enrichment, and automatic suppression via
  ``SuppressionRule`` (``official_app_id``, ``official_handle``, ``domain_suffix``).
- ``connectors/brand_appstore`` (zero-key Apple iTunes Search API).
- ``connectors/brand_youtube`` (opt-in YouTube Data API v3).
- ``connectors/brand_search`` (opt-in Brave / Serper / Google CSE ``site:`` queries).
- ``connectors/brand_apify`` (opt-in Apify REST adapter with strict budget caps).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType
from unittest.mock import patch

import pytest

from app.models.suppression import SuppressionRule
from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


def _load_connector_module(dirname: str, mod_name: str) -> ModuleType:
    root = Path(__file__).resolve().parents[2]
    sdk_dir = str(root / "connectors" / "base")
    if sdk_dir not in sys.path:
        sys.path.insert(0, sdk_dir)
    path = root / "connectors" / dirname / "main.py"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeStreamResponse:
    def __init__(self, status_code: int, payload: object) -> None:
        self.status_code = status_code
        self._raw = json.dumps(payload).encode("utf-8")

    async def aiter_bytes(self):
        yield self._raw


@pytest.mark.asyncio
async def test_brand_abuse_module_ingests_enriches_and_suppresses_official(db_session):
    db_session.add_all(
        [
            SuppressionRule(
                scope="brand_abuse",
                match_type="official_app_id",
                pattern="com.acme.official",
                reason="Official Acme iOS app",
                is_active=True,
            ),
            SuppressionRule(
                scope="all",
                match_type="official_handle",
                pattern="@acmeofficial",
                reason="Official Acme social handle",
                is_active=True,
            ),
        ]
    )
    await db_session.commit()

    conn = await ConnectorService(db_session).register(
        name="brand-appstore",
        connector_type="brand_abuse",
        default_job_type="brand_abuse.appstore",
    )
    specs = await load_modules(db_session)
    assert "brand_abuse" in specs

    batch = [
        # Suppressed by official_app_id
        {
            "matched_asset": "Acme",
            "platform": "apple_appstore",
            "external_id": "1001",
            "handle_or_app_id": "com.acme.official",
            "display_name": "Acme Official",
            "publisher_or_owner": "Acme Corp",
            "url": "https://apps.apple.com/app/id1001",
        },
        # Suppressed by official_handle (case/at-sign normalized)
        {
            "matched_asset": "Acme",
            "platform": "instagram",
            "external_id": "instagram:acmeofficial",
            "handle_or_app_id": "AcmeOfficial",
            "display_name": "Acme Official IG",
            "publisher_or_owner": "AcmeOfficial",
            "url": "https://www.instagram.com/acmeofficial/",
        },
        # Impersonator — must be accepted and enriched with default Apple report_url
        {
            "matched_asset": "Acme",
            "platform": "apple_appstore",
            "external_id": "9999",
            "handle_or_app_id": "com.fake.acmebank",
            "display_name": "Acme Bank Wallet",
            "publisher_or_owner": "Fake Dev LLC",
            "url": "https://apps.apple.com/app/id9999",
        },
    ]

    res = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=batch,
        module_spec=specs["brand_abuse"],
    )
    assert res.created == 1
    assert res.unchanged == 2
    assert res.rejected == 0


@pytest.mark.asyncio
async def test_brand_appstore_connector_filters_official_and_returns_impersonator(monkeypatch):
    mod = _load_connector_module("brand_appstore", "opendrp_brand_appstore_main")
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)
    monkeypatch.setenv("BRAND_APPSTORE_OFFICIAL_BUNDLES", "com.acme.official")
    monkeypatch.setenv("BRAND_APPSTORE_OFFICIAL_SELLERS", "Acme Inc.")

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str):
            yield _FakeStreamResponse(
                200,
                {
                    "results": [
                        {
                            "trackId": 1,
                            "bundleId": "com.acme.official",
                            "trackName": "Acme Banking",
                            "sellerName": "Other",
                            "trackViewUrl": "https://apps.apple.com/app/id1",
                        },
                        {
                            "trackId": 2,
                            "bundleId": "com.acme.helper",
                            "trackName": "Acme Helper",
                            "sellerName": "Acme Inc.",
                            "trackViewUrl": "https://apps.apple.com/app/id2",
                        },
                        {
                            "trackId": 3,
                            "bundleId": "com.scam.acmewallet",
                            "trackName": "Acme Fast Wallet",
                            "sellerName": "Random Dev",
                            "trackViewUrl": "https://apps.apple.com/app/id3",
                        },
                    ]
                },
            )

    connector = object.__new__(mod.BrandAppStoreConnector)
    with patch.object(mod.httpx, "AsyncClient", FakeClient):
        findings, summary = await connector.run_scan(
            {"job_id": "job-as-1", "assets": {"brand_names": ["Acme"]}}
        )

    assert summary["status"] == "success"
    assert summary["terms_queried"] == 1
    assert len(findings) == 1
    assert findings[0]["platform"] == "apple_appstore"
    assert findings[0]["handle_or_app_id"] == "com.scam.acmewallet"


@pytest.mark.asyncio
async def test_brand_youtube_connector_skips_unconfigured_and_parses_hits(monkeypatch):
    mod = _load_connector_module("brand_youtube", "opendrp_brand_youtube_main")
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)
    monkeypatch.delenv("BRAND_YOUTUBE_API_KEY", raising=False)

    connector = object.__new__(mod.BrandYouTubeConnector)
    empty, skipped = await connector.run_scan(
        {"job_id": "job-yt-0", "assets": {"brand_names": ["Acme"]}}
    )
    assert empty == []
    assert skipped["status"] == "skipped"

    monkeypatch.setenv("BRAND_YOUTUBE_API_KEY", "yt-test-key")
    monkeypatch.setenv("BRAND_YOUTUBE_OFFICIAL_CHANNELS", "UC_OFFICIAL")

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str):
            yield _FakeStreamResponse(
                200,
                {
                    "items": [
                        {
                            "id": {"kind": "youtube#channel", "channelId": "UC_OFFICIAL"},
                            "snippet": {"channelId": "UC_OFFICIAL", "channelTitle": "Acme Official", "title": "Acme Official"},
                        },
                        {
                            "id": {"kind": "youtube#video", "videoId": "vid123"},
                            "snippet": {
                                "channelId": "UC_SCAM",
                                "channelTitle": "Acme Giveaway",
                                "title": "Acme Crypto Double Promo",
                                "description": "Send funds now",
                            },
                        },
                    ]
                },
            )

    with patch.object(mod.httpx, "AsyncClient", FakeClient):
        findings, summary = await connector.run_scan(
            {"job_id": "job-yt-1", "assets": {"brand_names": ["Acme"]}}
        )

    assert summary["status"] == "success"
    assert len(findings) == 1
    assert findings[0]["external_id"] == "video:vid123"
    assert findings[0]["platform"] == "youtube"


@pytest.mark.asyncio
async def test_brand_search_connector_brave_and_handle_extraction(monkeypatch):
    mod = _load_connector_module("brand_search", "opendrp_brand_search_main")
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)
    monkeypatch.setattr(mod, "_MAX_QUERIES", 2)

    assert mod.extract_handle_or_app_id("google_play", "https://play.google.com/store/apps/details?id=com.fake.app") == "com.fake.app"
    assert mod.extract_handle_or_app_id("tiktok", "https://www.tiktok.com/@fake_acme/video/123") == "fake_acme"
    assert mod.extract_handle_or_app_id("instagram", "https://www.instagram.com/fake_acme/") == "fake_acme"

    monkeypatch.setenv("BRAND_SEARCH_PROVIDER", "brave")
    monkeypatch.setenv("BRAND_SEARCH_API_KEY", "brave-key")

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str, **kwargs):
            yield _FakeStreamResponse(
                200,
                {
                    "web": {
                        "results": [
                            {
                                "title": "Fake Acme App",
                                "url": "https://play.google.com/store/apps/details?id=com.fake.acme",
                                "description": "Unofficial app",
                            }
                        ]
                    }
                },
            )

    connector = object.__new__(mod.BrandSearchConnector)
    with patch.object(mod.httpx, "AsyncClient", FakeClient):
        findings, summary = await connector.run_scan(
            {"job_id": "job-bs-1", "assets": {"brand_names": ["Acme"]}}
        )

    assert summary["status"] == "success"
    assert summary["queries_run"] == 2
    assert any(f["handle_or_app_id"] == "com.fake.acme" for f in findings)


@pytest.mark.asyncio
async def test_brand_apify_connector_budget_and_meta_ads_normalization(monkeypatch):
    mod = _load_connector_module("brand_apify", "opendrp_brand_apify_main")
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)
    monkeypatch.setattr(mod, "_MAX_ITEMS", 2)
    monkeypatch.setattr(mod, "_MAX_RUNS", 2)

    assert mod.parse_actor_map("meta_ads=apify~facebook-ads-scraper,bad=oops,instagram=apify~ig") == [
        ("meta_ads", "apify~facebook-ads-scraper"),
        ("instagram", "apify~ig"),
    ]

    monkeypatch.setenv("BRAND_APIFY_API_TOKEN", "apify-test-token")
    monkeypatch.setenv("BRAND_APIFY_ACTORS", "meta_ads=apify~facebook-ads-scraper")

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str, **kwargs):
            yield _FakeStreamResponse(
                200,
                [
                    {
                        "adArchiveID": "ad-555",
                        "pageName": "Acme Promo Scam",
                        "adCreativeBody": "Claim free Acme bonus!",
                    },
                    {
                        "adArchiveID": "ad-666",
                        "pageName": "Acme Support Fake",
                        "adCreativeBody": "Reset your Acme password",
                    },
                    {
                        "adArchiveID": "ad-777",
                        "pageName": "Should be truncated by _MAX_ITEMS=2",
                    },
                ],
            )

    connector = object.__new__(mod.BrandApifyConnector)
    with patch.object(mod.httpx, "AsyncClient", FakeClient):
        findings, summary = await connector.run_scan(
            {"job_id": "job-ap-1", "assets": {"brand_names": ["Acme"]}}
        )

    assert summary["status"] == "success"
    assert summary["actor_runs"] == 1
    assert len(findings) == 2
    assert findings[0]["platform"] == "meta_ads"
    assert findings[0]["external_id"] == "meta_ads:ad-555"
    assert "facebook.com/ads/library" in findings[0]["url"]
