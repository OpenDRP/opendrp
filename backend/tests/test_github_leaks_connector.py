"""Tests for Plan 048 / Wave 2 / batch-09: GitHub Code & Secret Leak Connector."""

from __future__ import annotations


import pytest

from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


@pytest.mark.asyncio
async def test_code_leaks_module_ingests_and_deduplicates(client, db_session, auth_headers_viewer):
    conn = await ConnectorService(db_session).register(
        name="leaks-github",
        connector_type="leaks",
        default_job_type="leaks.github",
    )
    specs = await load_modules(db_session)
    assert "leaks" in specs

    batch = [
        {
            "matched_asset": "acme.com",
            "repo_full_name": "contractor/acme-deploy",
            "file_path": "config/.env",
            "html_url": "https://github.com/contractor/acme-deploy/blob/main/config/.env",
            "secret_pattern": "env_or_secret",
            "snippet_redacted": "API_KEY=[REDACTED]",
        },
        {
            "matched_asset": "acme.com",
            "repo_full_name": "contractor/acme-deploy",
            "file_path": "config/.env",
            "html_url": "https://github.com/contractor/acme-deploy/blob/main/config/.env",
            "secret_pattern": "credentials",
            "snippet_redacted": "PASSWORD=[REDACTED]",
        },
    ]
    res = await ingest_findings(
        db_session,
        connector=conn,
        job_id=None,
        findings=batch,
        connector_name=conn.name,
        connector_type=conn.connector_type,
        finding_kind="secret_leak",
        module_spec=specs["leaks"],
    )
    assert res.created == 1
    await db_session.commit()

    list_resp = await client.get(
        "/api/v1/findings",
        headers=auth_headers_viewer,
        params={"module": "leaks"},
    )
    assert list_resp.status_code == 200, list_resp.text
    data = list_resp.json()
    assert data["total"] == 1
    assert data["items"][0]["title"] == "contractor/acme-deploy"
