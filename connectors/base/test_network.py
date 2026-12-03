"""Regression tests for the shared connector egress IP guard (Plan 046 Stage 2)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SDK_ROOT = str(Path(__file__).resolve().parent)
if _SDK_ROOT not in sys.path:
    sys.path.insert(0, _SDK_ROOT)

from opendrp_connector.network import is_safe_external_ip, require_safe_external_ip  # noqa: E402


@pytest.mark.parametrize(
    "address",
    [
        "192.168.0.1",
        "192.168.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "::1",
        "fe80::1",
        "fc00::1",
        # IPv4-mapped IPv6
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        # 6to4 embedding 127.0.0.1 and 192.168.1.1
        "2002:7f00:0001::1",
        "2002:c0a8:0101::1",
        # Teredo with public server (8.8.8.8) and loopback client (127.0.0.1 XOR 0xffffffff = 80ff:fffe)
        "2001:0000:0808:0808:0000:0000:80ff:fffe",
    ],
)
def test_private_metadata_and_embedded_addresses_are_blocked(address: str) -> None:
    assert is_safe_external_ip(address) is False


@pytest.mark.parametrize(
    "address",
    [
        "1.1.1.1",
        "8.8.8.8",
        "2606:4700:4700::1111",
    ],
)
def test_public_addresses_are_allowed(address: str) -> None:
    assert is_safe_external_ip(address) is True


def test_documentation_range_requires_explicit_test_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TESTING", raising=False)
    monkeypatch.delenv("APP_ENV", raising=False)
    assert is_safe_external_ip("203.0.113.9") is False

    monkeypatch.setenv("TESTING", "1")
    assert is_safe_external_ip("203.0.113.9") is True


def test_require_safe_external_ip_rejects_blocked_addresses() -> None:
    with pytest.raises(ValueError, match="non-public"):
        require_safe_external_ip("192.168.1.1")
    with pytest.raises(ValueError, match="non-public"):
        require_safe_external_ip("::ffff:127.0.0.1")
