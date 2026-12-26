"""Strict version-one OpenDRP license profile (compact JWS, Ed25519)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Literal, Mapping
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

MAX_DOCUMENT_BYTES = 16 * 1024
MAX_SEQUENCE = 2**53 - 1
# Populated only in a separately reviewed production key provisioning change.
TRUSTED_KEYS: Mapping[str, Ed25519PublicKey] = {}
_IDENTIFIER = r"^[A-Za-z0-9_.-]{1,96}$"
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", re.ASCII)


class LicenseErrorCode(StrEnum):
    """The closed set of reasons that may be returned to license clients."""

    ACTIVATION_UNAVAILABLE = "activation_unavailable"
    AUDIT_UNAVAILABLE = "audit_unavailable"
    DOCUMENT_TOO_LARGE = "document_too_large"
    INCOMPATIBLE_REPLACEMENT = "incompatible_replacement"
    INVALID_CLAIMS = "invalid_claims"
    INVALID_FORMAT = "invalid_format"
    INVALID_SIGNATURE = "invalid_signature"
    INVALID_STORED_LICENSE = "invalid_stored_license"
    LICENSE_CONFLICT = "license_conflict"
    LICENSE_NOT_ACTIVE = "license_not_active"
    LICENSE_UNAVAILABLE = "license_unavailable"
    PREVIEW_MISMATCH = "preview_mismatch"
    RATE_LIMITED = "rate_limited"
    STALE_SEQUENCE = "stale_sequence"
    UNKNOWN_SIGNING_KEY = "unknown_signing_key"
    WRONG_DEPLOYMENT = "wrong_deployment"


class LicenseError(ValueError):
    """A stable safe rejection reason, never containing document contents."""

    def __init__(self, reason: str) -> None:
        try:
            self.code = LicenseErrorCode(reason)
        except ValueError:
            self.code = LicenseErrorCode.LICENSE_UNAVAILABLE
        super().__init__(self.code.value)


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise LicenseError("invalid_format")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise LicenseError("invalid_format")


def json_object(raw: bytes) -> dict[str, object]:
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, ValueError, RecursionError):
        raise LicenseError("invalid_format") from None
    if not isinstance(value, dict):
        raise LicenseError("invalid_format")
    return value


def _decode(segment: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", segment):
        raise LicenseError("invalid_format")
    try:
        raw = base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise LicenseError("invalid_format") from None
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != segment:
        raise LicenseError("invalid_format")
    return raw


def normalize(document: str) -> str:
    if document.endswith("\r\n"):
        document = document[:-2]
    elif document.endswith("\n"):
        document = document[:-1]
    if not document.isascii() or not 0 < len(document) <= MAX_DOCUMENT_BYTES:
        raise LicenseError("invalid_format")
    return document


def fingerprint(document: str) -> str:
    return hashlib.sha256(document.encode("ascii")).hexdigest()


def utc_date(value: str) -> datetime:
    if not _DATE.fullmatch(value):
        raise ValueError("Invalid UTC date")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class LicenseClaims(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    schema_version: int = Field(ge=1, le=1)
    product: Literal["opendrp"]
    edition: Literal["enterprise", "mssp"]
    plan_version: int = Field(ge=1, le=1)
    license_id: str = Field(pattern=_IDENTIFIER)
    customer_id: str = Field(pattern=_IDENTIFIER)
    display_name: str | None = Field(default=None, max_length=120)
    deployment_id: str
    sequence: int = Field(ge=1, le=MAX_SEQUENCE)
    issued_at: str
    not_before: str
    expires_at: str
    grace_period_days: int = Field(ge=0, le=30)
    limits: dict[str, int]

    @field_validator("deployment_id")
    @classmethod
    def canonical_uuid(cls, value: str) -> str:
        parsed = UUID(value)
        if parsed.version != 4 or str(parsed) != value:
            raise ValueError("Invalid deployment ID")
        return value

    @field_validator("display_name")
    @classmethod
    def display_text(cls, value: str | None) -> str | None:
        if value is not None and (not value or not value.isprintable()):
            raise ValueError("Invalid display name")
        return value

    @model_validator(mode="after")
    def check_contract(self) -> LicenseClaims:
        if not utc_date(self.issued_at) <= self.start < self.end:
            raise ValueError("Invalid validity period")
        if self.edition == "enterprise" and self.limits:
            raise ValueError("Invalid Enterprise limits")
        if self.edition == "mssp" and (
            set(self.limits) != {"max_tenants"} or not 1 <= self.limits["max_tenants"] <= 2**31 - 1
        ):
            raise ValueError("Invalid MSSP limits")
        _ = self.grace_end
        return self

    @property
    def start(self) -> datetime:
        return utc_date(self.not_before)

    @property
    def end(self) -> datetime:
        return utc_date(self.expires_at)

    @property
    def grace_end(self) -> datetime:
        return self.end + timedelta(days=self.grace_period_days)


def verify(document: str, deployment_id: str, keys: Mapping[str, Ed25519PublicKey]) -> LicenseClaims:
    parts = normalize(document).split(".")
    if len(parts) != 3:
        raise LicenseError("invalid_format")
    header = json_object(_decode(parts[0]))
    if set(header) != {"alg", "typ", "kid"} or (
        header["alg"] != "Ed25519" or header["typ"] != "opendrp-license+jws"
    ):
        raise LicenseError("invalid_format")
    kid = header["kid"]
    if not isinstance(kid, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", kid):
        raise LicenseError("invalid_format")
    if not keys:
        raise LicenseError("activation_unavailable")
    key = keys.get(kid)
    if key is None:
        raise LicenseError("unknown_signing_key")
    signature = _decode(parts[2])
    if len(signature) != 64:
        raise LicenseError("invalid_signature")
    try:
        key.verify(signature, ".".join(parts[:2]).encode("ascii"))
    except InvalidSignature:
        raise LicenseError("invalid_signature") from None
    try:
        claims = LicenseClaims.model_validate(json_object(_decode(parts[1])))
    except (ValidationError, ValueError, OverflowError):
        raise LicenseError("invalid_claims") from None
    if claims.deployment_id != deployment_id:
        raise LicenseError("wrong_deployment")
    return claims
