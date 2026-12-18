"""Tests for Plan 048 / Wave 2 / batch-08: Brand CT-Logs Combosquatting (phishing-ctlogs)."""

from __future__ import annotations


import pytest
from sqlalchemy import select

from app.models.phishing import PhishingDomain
from app.models.suppression import SuppressionRule
from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


@pytest.mark.asyncio
async def test_ctlogs_findings_respect_suppression_rules_on_ingest(db_session):
    db_session.add(
        SuppressionRule(
            scope="phishing",
            match_type="domain_suffix",
            pattern="amazonaws.com",
            reason="Cloud hosting noise",
            is_active=True,
        )
    )
    await db_session.commit()

    conn = await ConnectorService(db_session).register(
        name="phishing-ctlogs",
        connector_type="phishing",
        default_job_type="phishing.ctlogs",
    )
    specs = await load_modules(db_session)
    res = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=[
            {
                "phishing_domain": "acme-test.amazonaws.com",
                "matched_asset": "acme",
                "detection_source": "ctlogs",
            },
            {
                "phishing_domain": "acme-secure-portal.xyz",
                "matched_asset": "acme",
                "detection_source": "ctlogs",
            },
        ],
        connector_name=conn.name,
        connector_type=conn.connector_type,
        finding_kind="phishing",
        module_spec=specs["phishing"],
    )
    assert res.created == 1
    rows = list((await db_session.execute(select(PhishingDomain))).scalars().all())
    assert [r.phishing_domain for r in rows] == ["acme-secure-portal.xyz"]
