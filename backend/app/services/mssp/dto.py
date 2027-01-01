"""Server-owned configuration and strict service messages. No customer DSNs in the protocol."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr

from app.services.evidence.control import Runtime as EvidenceRuntime


def require(ok, code=409):
    if not ok:
        raise HTTPException(
            code, "service_unavailable" if code == 503 else "service_refused"
        )


@dataclass(frozen=True)
class Connection:
    link: UUID
    customer: UUID
    installation: UUID
    incarnation: UUID
    epoch: int
    pin: str
    until: datetime
    profile: int = 1


@dataclass(frozen=True)
class Host:
    evidence: EvidenceRuntime
    mode: Literal["provider", "customer"]
    provider: UUID
    incarnation: UUID
    epoch: int
    peers: tuple[Connection, ...]
    # The isolated host must supply an independent live inventory and restore fence.
    inventory: object
    channel: object | None = None
    retirement: object | None = None

    def __post_init__(self):
        if (
            self.mode not in ("provider", "customer")
            or self.epoch < 1
            or not callable(self.inventory)
        ):
            raise ValueError("Invalid service host")
        if self.mode == "customer" and (
            len(self.peers) != 1
            or self.peers[0].installation != self.evidence.installation
            or self.incarnation != self.peers[0].incarnation
        ):
            raise ValueError("Local registration required")
        if any(
            len({getattr(p, k) for p in self.peers}) != len(self.peers)
            for k in ("pin", "link", "customer", "installation")
        ):
            raise ValueError("Ambiguous binding")

    def peer(self, ref):
        found = [p for p in self.peers if p.link == ref]
        require(len(found) == 1, 404)
        return found[0]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Proposal(Strict):
    key: UUID
    op: Literal[
        "register",
        "offer",
        "confirm",
        "reserve",
        "assign",
        "enroll",
        "bind",
        "request",
        "approve",
        "accept",
        "revoke",
        "suspend",
        "resume",
        "isolate",
        "terminate",
        "transfer",
        "release",
        "rotate",
    ]
    link: UUID
    version: int = Field(ge=0, strict=True)
    ref: UUID | None = None
    person: UUID | None = None
    email: str | None = Field(
        default=None, max_length=254, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$"
    )
    team: UUID | None = None
    incident: UUID | None = None
    purpose: Literal["review", "urgent", "maintenance", "security", "end"] = "review"
    permission: Literal["supervisor", "operator"] = "operator"
    minutes: int = Field(default=30, ge=1, le=60, strict=True)
    until: AwareDatetime | None = None


class Apply(Strict):
    command: Proposal
    preview: UUID


class Confirmation(Apply):
    password: SecretStr
    code: SecretStr


class Exchange(Strict):
    grant: UUID
    code: SecretStr | None = None


class Event(Strict):
    id: UUID
    seq: int = Field(ge=1, strict=True)
    kind: Literal[
        "confirm",
        "activate",
        "connected",
        "assign",
        "approve",
        "accepted",
        "revoke",
        "suspend",
        "terminate",
        "resume",
        "isolate",
        "transfer",
    ]
    request: UUID | None = None
    operator: UUID | None = None
    purpose: Literal["review", "urgent"] | None = None
    starts: AwareDatetime | None = None
    ends: AwareDatetime | None = None
    minutes: int | None = Field(default=None, ge=1, le=60, strict=True)


class Envelope(Strict):
    binding: tuple[UUID, UUID, UUID, UUID, int] | None = None
    link: UUID
    epoch: int = Field(ge=1, strict=True)
    nonce: UUID
    grant: UUID | None = None
    session: UUID | None = None
    token: SecretStr | None = None
    event: Event | None = None
    ack: UUID | None = None


class Answer(Strict):
    nonce: UUID
    epoch: int
    link: UUID
    grant: UUID | None = None
    session: UUID | None = None
    expires: AwareDatetime | None = None
    event: Event | None = None
    ack: UUID | None = None
    presented: bool | None = Field(strict=True, default=None)
    allowed: bool = Field(strict=True, default=False)
