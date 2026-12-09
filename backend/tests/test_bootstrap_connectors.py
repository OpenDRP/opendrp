"""Unit tests for the single-command connector token bootstrap helper."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BOOTSTRAP_PATH = _REPO_ROOT / "scripts" / "bootstrap_connectors.py"
if not _BOOTSTRAP_PATH.exists():
    pytest.skip("repository root scripts/bootstrap_connectors.py not present", allow_module_level=True)

_SPEC = importlib.util.spec_from_file_location("bootstrap_connectors", _BOOTSTRAP_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["bootstrap_connectors"] = _MOD
_SPEC.loader.exec_module(_MOD)

DEFAULT_CONNECTORS = _MOD.DEFAULT_CONNECTORS
bootstrap_connectors = _MOD.bootstrap_connectors
extract_token_from_output = _MOD.extract_token_from_output
select_connectors = _MOD.select_connectors
upsert_env_values = _MOD.upsert_env_values


def test_select_connectors_defaults_to_keyless_four_and_rejects_unknown() -> None:
    defaults = select_connectors(None)
    assert [spec.name for spec in defaults] == [spec.name for spec in DEFAULT_CONNECTORS]
    assert len(defaults) == 7

    subset = select_connectors(["phishing-dnstwist,breaches-hibp", "phishing-dnstwist"])
    assert [spec.name for spec in subset] == ["phishing-dnstwist", "breaches-hibp"]

    with pytest.raises(ValueError, match="Unknown connector"):
        select_connectors(["does-not-exist"])


def test_extract_token_from_output_parses_env_line_and_errors_when_absent() -> None:
    stdout = (
        "\n[OK] Credential issued.\n"
        "     CONNECTOR_TOKEN_DNSTWIST=tok_abc_123\n\n"
    )
    assert extract_token_from_output(stdout, "CONNECTOR_TOKEN_DNSTWIST") == "tok_abc_123"

    with pytest.raises(RuntimeError, match="CONNECTOR_TOKEN_DNSTWIST"):
        extract_token_from_output("unrelated output", "CONNECTOR_TOKEN_DNSTWIST")


def test_upsert_env_values_preserves_comments_and_order(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# Deployment secrets\n"
        "OPENDRP_NETWORK_SUBNET=172.30.0.0/16\n"
        "CONNECTOR_TOKEN_DNSTWIST=\n"
        "CONNECTOR_TOKEN_DNS_RDAP=existing-rdap\n",
        encoding="utf-8",
    )

    upsert_env_values(
        env_file,
        {
            "CONNECTOR_TOKEN_DNSTWIST": "new-dnstwist-token",
            "CONNECTOR_TOKEN_DNS_TLSPROBE": "new-tlsprobe-token",
        },
    )

    assert env_file.read_text(encoding="utf-8") == (
        "# Deployment secrets\n"
        "OPENDRP_NETWORK_SUBNET=172.30.0.0/16\n"
        "CONNECTOR_TOKEN_DNSTWIST=new-dnstwist-token\n"
        "CONNECTOR_TOKEN_DNS_RDAP=existing-rdap\n"
        "CONNECTOR_TOKEN_DNS_TLSPROBE=new-tlsprobe-token\n"
    )


def test_bootstrap_connectors_skips_existing_issues_missing_and_supports_rotate_and_dry_run(
    tmp_path: Path,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "CONNECTOR_TOKEN_DNSTWIST=already-present\n"
        "CONNECTOR_TOKEN_DNS_RDAP=\n",
        encoding="utf-8",
    )
    calls: list[list[str]] = []

    def _fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if cmd[:3] == ["docker", "compose", "exec"]:
            env_var = cmd[-1]
            return subprocess.CompletedProcess(
                cmd, 0, stdout=f"     {env_var}=issued-{env_var}\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    dry = bootstrap_connectors(
        env_file=env_file,
        connectors=select_connectors(["phishing-dnstwist", "dns-rdap"]),
        dry_run=True,
        runner=_fake_runner,
    )
    assert dry == {
        "issued": ["dns-rdap"],
        "skipped": ["phishing-dnstwist"],
        "services": ["connector-dns-rdap"],
    }
    assert calls == []

    summary = bootstrap_connectors(
        env_file=env_file,
        connectors=select_connectors(["phishing-dnstwist", "dns-rdap"]),
        apply=True,
        runner=_fake_runner,
    )
    assert summary == {
        "issued": ["dns-rdap"],
        "skipped": ["phishing-dnstwist"],
        "services": ["connector-dns-rdap"],
    }
    assert calls[0][:7] == [
        "docker",
        "compose",
        "exec",
        "-T",
        "backend",
        "python",
        "-m",
    ]
    assert "issue" in calls[0]
    assert calls[1] == ["docker", "compose", "up", "-d", "connector-dns-rdap"]
    assert "CONNECTOR_TOKEN_DNSTWIST=already-present" in env_file.read_text(encoding="utf-8")
    assert "CONNECTOR_TOKEN_DNS_RDAP=issued-CONNECTOR_TOKEN_DNS_RDAP" in env_file.read_text(
        encoding="utf-8"
    )

    calls.clear()
    rotated = bootstrap_connectors(
        env_file=env_file,
        connectors=select_connectors(["phishing-dnstwist"]),
        rotate=True,
        runner=_fake_runner,
    )
    assert rotated["issued"] == ["phishing-dnstwist"]
    assert "rotate" in calls[0]
    assert "CONNECTOR_TOKEN_DNSTWIST=issued-CONNECTOR_TOKEN_DNSTWIST" in env_file.read_text(
        encoding="utf-8"
    )
