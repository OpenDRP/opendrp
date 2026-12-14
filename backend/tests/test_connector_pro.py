"""Unit tests for the unified optional connector host (connectors/pro/main.py)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_PRO_MAIN = _ROOT / "connectors" / "pro" / "main.py"

if not _PRO_MAIN.is_file():
    pytest.skip("repository root connectors/pro/main.py not present", allow_module_level=True)

_SDK = _ROOT / "connectors" / "base"
if str(_SDK) not in sys.path:
    sys.path.insert(0, str(_SDK))

_SPEC = importlib.util.spec_from_file_location("opendrp_connector_pro", _PRO_MAIN)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["opendrp_connector_pro"] = _MOD
_SPEC.loader.exec_module(_MOD)


def test_pro_host_covers_all_15_keyed_workers_and_skips_placeholders() -> None:
    assert len(_MOD.PRO_WORKERS) == 15
    env = {
        "CONNECTOR_TOKEN_HIBP": "real-hibp-token",
        "CONNECTOR_TOKEN_SHODAN": "REPLACE_WITH_SHODAN_TOKEN",
        "CONNECTOR_TOKEN_OPENCTI": "CHANGE_ME",
        "CONNECTOR_TOKEN_NETLAS_PHISHING": "real-netlas-token",
        "HIBP_API_KEY": "hibp-key",
        "NETLAS_API_TOKEN": "netlas-key",
    }
    active = _MOD.select_active_specs(env)
    names = [s.name for s in active]
    assert names == ["breaches-hibp", "phishing-netlas"]

    hibp_env = _MOD.build_worker_env(active[0], env)
    assert hibp_env["CONNECTOR_TOKEN"] == "real-hibp-token"
    assert hibp_env["CONNECTOR_NAME"] == "breaches-hibp"
    assert "CONNECTOR_TOKEN_NETLAS_PHISHING" not in hibp_env
    assert hibp_env["HIBP_API_KEY"] == "hibp-key"

    netlas_env = _MOD.build_worker_env(active[1], env)
    assert netlas_env["CONNECTOR_TOKEN"] == "real-netlas-token"
    assert netlas_env["INTELLIGENCE_PROVIDER"] == "netlas"
    assert "CONNECTOR_FINDING_KIND" not in netlas_env
    assert "CONNECTOR_TOKEN_HIBP" not in netlas_env
