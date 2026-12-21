"""Offline preflight for one function of a provider package.

The caller supplies the trusted catalog entry and local approvals separately.
The manifest never grants permissions. Check before staging any replacement.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

from .base import SDK_VERSION

# The host pins each release in its reviewed catalog (backend/app/addons.py).
# (catalog contract, SDK, manifest revision, wire revision) -> capabilities
SUPPORTED = {
    ("0.12.0", "0.12.0", 1, 2): frozenset(
        {"lease", "heartbeat", "findings", "catalogue"}
    ),
}
_FIELDS = frozenset(
    [
        "schema",
        "protocol",
        "sdk",
        "package",
        "version",
        "function",
        "capabilities",
        "access",
        "commercial",
        "api",
        "plan",
        "terms",
        "reviewed",
        "expires",
        "basis",
        "registration",
        "key",
        "recipients",
        "data",
        "rate",
        "storage",
        "display",
        "attribution",
        "image_digest",
    ]
)
_ID = re.compile(r"[a-z][a-z0-9.-]{0,95}")
_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")


class PreflightError(ValueError):
    """Activation was refused. Keep the currently installed version."""


@dataclass(frozen=True)
class Permissions:
    """Each grant is scoped to the exact catalog record, including its terms."""

    consent: str = ""
    entitlement: str = ""
    account_ready: bool = False
    provider_key_ready: bool = False


def fingerprint(manifest: dict) -> str:
    canonical = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def validate_record(manifest: dict, *, platform: str) -> None:
    """Check the catalog shape even for records that cannot be activated."""
    m = manifest
    if not isinstance(m, dict) or m.keys() != _FIELDS:
        raise PreflightError("Missing or unexpected manifest fields")
    for field in _FIELDS - {
        "schema",
        "protocol",
        "registration",
        "key",
        "capabilities",
        "recipients",
        "data",
    }:
        if (
            not isinstance(m[field], str)
            or not m[field].strip()
            or len(m[field]) > 1024
        ):
            raise PreflightError(f"Invalid manifest text: {field}")
    if any(type(m[k]) is not int for k in ("schema", "protocol")):
        raise PreflightError("Expected integer schema and protocol")
    supported = SUPPORTED.get((platform, m["sdk"], m["schema"], m["protocol"]))
    if not supported or m["sdk"] != SDK_VERSION:
        raise PreflightError(
            "Unsupported platform, SDK, schema or protocol combination"
        )
    for field in ("capabilities", "recipients", "data"):
        items = m[field]
        if (
            not isinstance(items, list)
            or not items
            or not all(
                isinstance(item, str) and item.strip() and len(item) <= 256
                for item in items
            )
            or len(set(items)) != len(items)
        ):
            raise PreflightError(f"Invalid list: {field}")
    caps = set(m["capabilities"])
    if not {"lease", "heartbeat"} <= caps <= supported or not caps.intersection(
        {"findings", "catalogue"}
    ):
        raise PreflightError("Unsupported or incomplete capabilities")
    if not _VERSION.fullmatch(m["version"]) or not all(
        _ID.fullmatch(m[k]) for k in ("package", "function")
    ):
        raise PreflightError("Invalid package, version or function")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", m["image_digest"]):
        raise PreflightError("Expected a pinned image digest")
    try:
        terms = urlsplit(m["terms"])
        reviewed, expires = (
            date.fromisoformat(m["reviewed"]),
            date.fromisoformat(m["expires"]),
        )
    except ValueError as exc:
        raise PreflightError("Invalid evidence URL or review dates") from exc
    if terms.scheme != "https" or not terms.hostname or terms.username is not None:
        raise PreflightError("Expected a public HTTPS terms URL")
    if expires <= reviewed:
        raise PreflightError("Review expiry must follow its date")
    if m["commercial"] not in {"licensed", "free-commercial", "non-commercial", "unverified"}:
        raise PreflightError("Unknown commercial status")
    if any(type(m[k]) is not bool for k in ("key", "registration")):
        raise PreflightError("Invalid credential requirements")
    if m["access"] not in {"built-in", "optional-external", "BYOK"}:
        raise PreflightError("Unknown access mode")
    if m["access"] == "built-in" and (
        m["commercial"] != "free-commercial" or m["key"] or m["registration"]
    ):
        raise PreflightError("Built-ins must be free and account independent")
    if m["key"] and m["access"] != "BYOK":
        raise PreflightError("External keys require BYOK")


def preflight(
    manifest: dict,
    *,
    platform: str,
    approved_digest: str,
    permissions: Permissions,
    today: date | None = None,
) -> None:
    """Validate JSON data, the supported tuple and independent local grants."""
    validate_record(manifest, platform=platform)
    m = manifest
    # Inventory includes unreleased 0.1.x descriptions. Never activate them.
    if m["version"].startswith("0.1."):
        raise PreflightError("Packages in the 0.1.x line cannot run on this platform")
    reviewed = date.fromisoformat(m["reviewed"])
    expires = date.fromisoformat(m["expires"])
    if not reviewed <= (today or date.today()) < expires:
        raise PreflightError("Commercial review missing or expired")
    if m["commercial"] not in {"licensed", "free-commercial"}:
        raise PreflightError("Commercial use is not confirmed")
    digest = fingerprint(m)
    if digest != approved_digest:
        raise PreflightError("No matching trusted catalog entry for this release")
    if permissions.consent != digest:
        raise PreflightError("Data transfer has not been approved")
    if m["commercial"] == "licensed" and permissions.entitlement != digest:
        raise PreflightError("Verified provider entitlement required")
    if m["registration"] and permissions.account_ready is not True:
        raise PreflightError("Provider account required")
    if (
        m["key"] or m["access"] == "BYOK"
    ) and permissions.provider_key_ready is not True:
        raise PreflightError("Provider credentials required")
