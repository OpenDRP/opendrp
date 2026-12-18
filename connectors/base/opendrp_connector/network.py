"""Connector-side egress guard for provider and DNS-derived targets."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor


_BLOCKED = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

_DOCUMENTATION_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_test_documentation_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if os.environ.get("TESTING") != "1" and os.environ.get("APP_ENV") != "test":
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address.version == network.version and address in network for network in _DOCUMENTATION_NETS)


def _is_blocked_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _is_blocked_ip(address.ipv4_mapped)
        if address.sixtofour is not None and _is_blocked_ip(address.sixtofour):
            return True
        if address.teredo is not None and any(_is_blocked_ip(part) for part in address.teredo):
            return True
    return any(address.version == network.version and address in network for network in _BLOCKED)


def is_safe_external_ip(value: str) -> bool:
    """Return whether a connector may open a socket to this address.

    Test fixtures use RFC 5737 documentation ranges to avoid real network
    access. They are allowed only when the process explicitly runs in TESTING;
    production connector containers never set that flag.
    """
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    if _is_test_documentation_ip(address):
        return True
    return not _is_blocked_ip(address)


def resolve_public_ips(host: str, *, timeout: float = 3.0) -> tuple[str, ...]:
    """Resolve and validate every A/AAAA answer with a bounded DNS call."""
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(socket.getaddrinfo, host, None, 0, socket.SOCK_STREAM)
    try:
        infos = future.result(timeout=timeout)
    except (OSError, socket.gaierror, UnicodeError, TimeoutError):
        future.cancel()
        return ()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses or any(not is_safe_external_ip(address) for address in addresses):
        return ()
    return tuple(addresses)


def require_safe_external_ip(value: str) -> str:
    if not is_safe_external_ip(value):
        raise ValueError(f"refusing connector network access to non-public address {value!r}")
    return str(value).strip()


def normalized_host(value: object, *, allow_ip: bool = False) -> str:
    """Normalize an observation subject without performing any network I/O."""
    if not isinstance(value, str) or len(value) > 253:
        raise ValueError("invalid_endpoint")
    value = value.rstrip(".").lower()
    if allow_ip:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid_endpoint") from exc
    if not re.fullmatch(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
        value,
    ):
        raise ValueError("invalid_endpoint")
    return value
