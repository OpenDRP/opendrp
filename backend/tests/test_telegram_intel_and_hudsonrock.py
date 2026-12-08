"""Tests for Plan 048 / Wave 2 / batch-10: Telegram Read-Only Channel Reader & Hudson Rock."""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

import pytest


def _load_connector_module(folder: str, mod_name: str) -> ModuleType:
    repo_root = Path(__file__).resolve().parents[2]
    sdk_path = str(repo_root / "connectors" / "base")
    if sdk_path not in sys.path:
        sys.path.insert(0, sdk_path)
    mod_path = repo_root / "connectors" / folder / "main.py"
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_is_allowed_channel_entity_rejects_users_and_dms():
    mod = _load_connector_module("telegram_intel", "opendrp_telegram_intel_main")

    class User:
        phone = "+15551234567"

    class Channel:
        broadcast = True
        username = "leaks_feed"

    class Chat:
        title = "SOC Channel"

    assert mod.is_allowed_channel_entity(User()) is False
    assert mod.is_allowed_channel_entity(SimpleNamespace(bot=True)) is False
    assert mod.is_allowed_channel_entity(None) is False
    assert mod.is_allowed_channel_entity(Channel()) is True
    assert mod.is_allowed_channel_entity(Chat()) is True


def test_match_telegram_message_word_boundaries_and_attachment_filename():
    mod = _load_connector_module("telegram_intel", "opendrp_telegram_intel_main")

    # Document filename match without downloading attachment
    fake_msg = SimpleNamespace(
        document=SimpleNamespace(
            attributes=[SimpleNamespace(file_name="acme.com_combo_2026.txt")]
        )
    )
    fname = mod.extract_document_filename(fake_msg)
    assert fname == "acme.com_combo_2026.txt"

    hit = mod.match_telegram_message(
        channel_label="leak_channel",
        channel_username="leak_channel",
        message_id=4201,
        text="Fresh stealer dump uploaded today.",
        filename=fname,
        domains=["acme.com"],
        emails=[],
        brand_names=["Acme"],
        keywords=[],
    )
    assert hit is not None
    assert hit["matched_asset"] == "acme.com"
    assert hit["repo_full_name"] == "telegram:leak_channel"
    assert hit["file_path"] == "msg/4201"
    assert hit["html_url"] == "https://t.me/leak_channel/4201"
    assert "[attachment: acme.com_combo_2026.txt]" in hit["snippet_redacted"]

    # Word boundary prevents false positive on substring
    no_hit = mod.match_telegram_message(
        channel_label="leak_channel",
        channel_username="leak_channel",
        message_id=4202,
        text="Subacme Corporation quarterly news.",
        filename=None,
        domains=[],
        emails=[],
        brand_names=["Acme"],
        keywords=[],
    )
    assert no_hit is None


def test_checkpoints_and_allowlist_parsing(tmp_path: Path):
    mod = _load_connector_module("telegram_intel", "opendrp_telegram_intel_main")

    parsed = mod.parse_channel_allowlist("@LeakFeed, -1001234567890, @leakfeed, ")
    assert parsed == ["LeakFeed", -1001234567890]

    cp_file = tmp_path / "cp.json"
    mod.save_checkpoints({"LeakFeed": 999}, cp_file)
    assert mod.load_checkpoints(cp_file) == {"LeakFeed": 999}


@pytest.mark.asyncio
async def test_telegram_intel_skips_when_unconfigured(monkeypatch):
    mod = _load_connector_module("telegram_intel", "opendrp_telegram_intel_main")
    for var in (
        "TELEGRAM_INTEL_API_ID",
        "TELEGRAM_INTEL_API_HASH",
        "TELEGRAM_INTEL_SESSION_STRING",
        "TELEGRAM_INTEL_CHANNELS",
    ):
        monkeypatch.delenv(var, raising=False)

    connector = object.__new__(mod.TelegramIntelConnector)
    res = await connector.execute_job({"id": "job-tg-1", "assets": {"domains": ["acme.com"]}})
    assert res["status"] == "skipped"
    assert res["findings_submitted"] == 0


class _FakeStreamResponse:
    def __init__(self, status_code: int, payload: dict) -> None:
        self.status_code = status_code
        self._raw = json.dumps(payload).encode("utf-8")

    async def aiter_bytes(self):
        yield self._raw


@pytest.mark.asyncio
async def test_hudsonrock_connector_parses_and_submits_stealer_log(monkeypatch):
    mod = _load_connector_module("hudsonrock", "opendrp_hudsonrock_main")
    monkeypatch.setattr(mod, "_PACE_SECONDS", 0.0)

    assert mod.parse_hudsonrock_domain_response("clean.example", {"employees": 0, "users": 0}) is None

    connector = object.__new__(mod.HudsonRockConnector)
    submitted: list[dict] = []

    async def fake_submit(job_id: str, batch: list[dict]):
        submitted.extend(batch)

    connector.submit_findings = fake_submit  # type: ignore[method-assign]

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
                {"employees": 4, "users": 12, "third_parties": 3},
            )

    with patch.object(mod.httpx, "AsyncClient", FakeClient):
        res = await connector.execute_job(
            {"id": "job-hr-1", "assets": {"domains": ["acme.com"]}}
        )

    assert res["status"] == "success"
    assert res["domains_checked"] == 1
    assert res["findings_submitted"] == 1
    assert len(submitted) == 1
    assert submitted[0]["exposure_kind"] == "stealer_log"
    assert submitted[0]["pwn_count"] == 16
    assert submitted[0]["breach_name"] == "hudsonrock-infostealer-acme.com"
