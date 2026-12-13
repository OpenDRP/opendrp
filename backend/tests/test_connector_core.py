"""Tests for the unified zero-key SMB connector host (connectors/core/main.py)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_ROOT = REPO_ROOT / "connectors" / "base"
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

_CORE_SPEC = importlib.util.spec_from_file_location(
    "opendrp_connector_core_main",
    REPO_ROOT / "connectors" / "core" / "main.py",
)
assert _CORE_SPEC is not None and _CORE_SPEC.loader is not None
core_main = importlib.util.module_from_spec(_CORE_SPEC)
sys.modules[_CORE_SPEC.name] = core_main
_CORE_SPEC.loader.exec_module(core_main)


def test_core_workers_cover_all_six_zero_key_connectors() -> None:
    names = [spec.name for spec in core_main.CORE_WORKERS]
    assert names == [
        "threat-feeds-open",
        "phishing-ctlogs",
        "brand-appstore",
        "breaches-hudsonrock",
        "dns-rdap",
        "dns-resolver",
        "dns-tlsprobe",
    ]


def test_build_worker_env_isolates_tokens_per_worker() -> None:
    base_env = {
        "CORE_URL": "http://backend:8000",
        "CONNECTOR_TOKEN_OPEN_FEEDS": "tok-open",
        "CONNECTOR_TOKEN_DNS_RDAP": "tok-rdap",
        "BRAND_APPSTORE_COUNTRY": "gb",
    }
    spec = core_main.CORE_WORKERS[0]
    worker_env = core_main.build_worker_env(spec, base_env)
    assert worker_env["CONNECTOR_TOKEN"] == "tok-open"
    assert worker_env["CONNECTOR_NAME"] == "threat-feeds-open"
    assert worker_env["CONNECTOR_TYPE"] == "threat_feeds"
    assert worker_env["CONNECTOR_JOB_TYPE"] == "threat_feeds.open"
    assert "CONNECTOR_TOKEN_DNS_RDAP" not in worker_env
    assert "CONNECTOR_TOKEN_OPEN_FEEDS" not in worker_env
    assert worker_env["BRAND_APPSTORE_COUNTRY"] == "gb"


def test_instantiate_workers_skips_missing_tokens_and_loads_configured(monkeypatch) -> None:
    created: list[dict[str, str]] = []

    class _DummyWorker:
        def __init__(self, env=None):
            self.env = env
            self.name = env["CONNECTOR_NAME"]
            created.append(env)

    monkeypatch.setattr(core_main, "_load_worker_class", lambda _spec: _DummyWorker)

    workers = core_main.instantiate_workers(
        {
            "CORE_URL": "http://backend:8000",
            "CONNECTOR_TOKEN_OPEN_FEEDS": "tok-open",
            "CONNECTOR_TOKEN_DNS_RDAP": "   ",
            "CONNECTOR_TOKEN_BRAND_APPSTORE": "tok-appstore",
        }
    )
    assert [w.name for w in workers] == ["threat-feeds-open", "brand-appstore"]
    assert [c["CONNECTOR_TOKEN"] for c in created] == ["tok-open", "tok-appstore"]
