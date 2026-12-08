"""Tests for Plan 048 / Wave 2 / batch-09: GitHub Code & Secret Leak Connector."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest

from app.services.connector_service import ConnectorService
from app.services.ingestion_service import ingest_findings
from app.services.module_registry import load_modules


def _load_github_leaks_module() -> ModuleType:
    repo_root = Path(__file__).resolve().parents[2]
    sdk_path = str(repo_root / "connectors" / "base")
    if sdk_path not in sys.path:
        sys.path.insert(0, sdk_path)
    mod_path = repo_root / "connectors" / "github_leaks" / "main.py"
    spec = importlib.util.spec_from_file_location("opendrp_github_leaks_main", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeStreamResponse:
    def __init__(self, status_code: int, payload: dict, headers: dict | None = None) -> None:
        self.status_code = status_code
        self.headers = headers or {}
        self._raw = json.dumps(payload).encode("utf-8")

    async def aiter_bytes(self):
        yield self._raw


def test_redact_snippet_masks_tokens_passwords_and_aws_keys():
    mod = _load_github_leaks_module()
    fake_aws = "AKIA" + "1234567890ABCDEF"
    fake_gh = "ghp_" + ("X" * 36)
    raw = (
        f"HOST=api.acme.com\n"
        f"AWS_ACCESS_KEY_ID={fake_aws}\n"
        f"GITHUB_PAT={fake_gh}\n"
        f"DB_PASSWORD=SuperSecretPass99!\n"
        f'api_key: "my_live_key_987654"\n'
    )
    redacted = mod.redact_snippet(raw)
    assert fake_aws not in redacted
    assert fake_gh not in redacted
    assert "SuperSecretPass99!" not in redacted
    assert "my_live_key_987654" not in redacted
    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_GITHUB_TOKEN]" in redacted
    assert "[REDACTED]" in redacted


def test_parse_github_code_items_deduplicates_and_redacts():
    mod = _load_github_leaks_module()
    seen: set[tuple[str, str]] = set()
    items = [
        {
            "path": "deploy/.env",
            "html_url": "https://github.com/devuser/acme-scripts/blob/main/deploy/.env",
            "repository": {"full_name": "devuser/acme-scripts"},
            "text_matches": [{"fragment": "ACME_API_KEY=secret_value_12345"}],
        },
        {
            "path": "deploy/.env",
            "html_url": "https://github.com/devuser/acme-scripts/blob/main/deploy/.env",
            "repository": {"full_name": "devuser/acme-scripts"},
            "text_matches": [{"fragment": "duplicate entry"}],
        },
    ]
    findings = mod.parse_github_code_items(
        items,
        matched_asset="acme.com",
        secret_pattern="env_or_secret",
        seen_keys=seen,
    )
    assert len(findings) == 1
    assert findings[0]["repo_full_name"] == "devuser/acme-scripts"
    assert findings[0]["file_path"] == "deploy/.env"
    assert "secret_value_12345" not in findings[0]["snippet_redacted"]
    assert "[REDACTED]" in findings[0]["snippet_redacted"]


@pytest.mark.asyncio
async def test_github_leaks_connector_handles_missing_token_and_rate_limit(monkeypatch):
    mod = _load_github_leaks_module()
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)
    monkeypatch.delenv("GITHUB_LEAKS_TOKEN", raising=False)

    connector = object.__new__(mod.GitHubLeaksConnector)
    submitted: list[dict] = []

    async def fake_submit(job_id: str, batch: list[dict]):
        submitted.extend(batch)

    connector.submit_findings = fake_submit  # type: ignore[method-assign]

    skipped = await connector.execute_job({"id": "job-gh-1", "assets": {"domains": ["acme.com"]}})
    assert skipped["status"] == "skipped"
    assert skipped["findings_submitted"] == 0

    monkeypatch.setenv("GITHUB_LEAKS_TOKEN", "test_github_token_value")
    call_count = 0

    class RateLimitedClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        @asynccontextmanager
        async def stream(self, method: str, url: str, *, headers: dict):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                yield _FakeStreamResponse(
                    200,
                    {
                        "items": [
                            {
                                "path": ".env.prod",
                                "html_url": "https://github.com/acme-dev/tools/blob/main/.env.prod",
                                "repository": {"full_name": "acme-dev/tools"},
                                "text_matches": [{"fragment": "SECRET_KEY=topsecret999"}],
                            }
                        ]
                    },
                )
            else:
                yield _FakeStreamResponse(429, {"message": "rate limit"}, headers={"Retry-After": "60"})

    with patch.object(mod.httpx, "AsyncClient", RateLimitedClient):
        res = await connector.execute_job({"id": "job-gh-2", "assets": {"domains": ["acme.com"]}})

    assert res["status"] == "partial"
    assert res["rate_limited"] is True
    assert res["findings_submitted"] == 1
    assert len(submitted) == 1
    assert "topsecret999" not in submitted[0]["snippet_redacted"]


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
