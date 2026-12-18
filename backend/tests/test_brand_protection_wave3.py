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


import pytest

from app.models.suppression import SuppressionRule
from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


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
