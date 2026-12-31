"""Closed request vocabulary. Inputs contain references, never a caller or installation."""

from datetime import timedelta
from typing import Literal, Annotated
from uuid import UUID
import re
import unicodedata

from fastapi import HTTPException
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

Kind = Literal["findings", "breaches", "phishing", "dns", "exposure"]
Action = Literal[
    "read",
    "create",
    "work",
    "coordinate",
    "prioritize",
    "verify",
    "risk",
    "export",
    "metrics",
    "sensitive",
]
Priority = Annotated[int, Field(strict=True, ge=1, le=4)]
Duration = Annotated[int, Field(strict=True, ge=1, le=31536000)]
Version = Annotated[int, Field(strict=True, ge=1)]
Code = Annotated[str, Field(pattern="^[a-z][a-z0-9_]{0,39}$")]
Digest = Annotated[str, Field(pattern="^[a-f0-9]{64}$")]


def require(ok: object, status: int = 409) -> None:
    if not ok:
        raise HTTPException(
            status,
            "operations_unavailable"
            if status in (403, 404, 503)
            else "operation_conflict",
        )


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Signal(Strict):
    kind: Kind
    id: UUID
    version: Digest


class Target(Strict):
    id: UUID
    version: Version


class Query(Strict):
    start: AwareDatetime | None = None
    end: AwareDatetime | None = None
    code: str | None = Field(None, pattern="^EO-[A-F0-9]{1,32}$")
    phase: Code | None = None
    priority: Priority | None = None
    asset: UUID | None = None
    team: UUID | None = None
    mine: bool = False
    overdue: bool = False
    review: bool = False
    archived: bool = False
    kind: Kind | None = None
    cursor: str | None = Field(None, max_length=512)
    size: int = Field(25, ge=1, le=100)
    audience: Literal["technical", "management"] = "management"

    @model_validator(mode="after")
    def span(self):
        if (self.start is None) != (self.end is None) or (
            self.start
            and self.end
            and not timedelta(0) < self.end - self.start <= timedelta(days=90)
        ):
            raise ValueError("invalid period")
        return self


class Classification(Strict):
    impact: Literal["high", "medium", "low"]
    urgency: Literal["immediate", "soon", "routine"]
    priority: Priority
    reason: Code


class Declare(Classification):
    signals: list[Signal] = Field(min_length=1, max_length=50)
    team: UUID


class Change(Strict):
    version: Version
    kind: Literal[
        "ack",
        "start",
        "wait",
        "pause",
        "resume",
        "submit",
        "comment",
        "edit",
        "propose",
        "escalate",
        "new_observation",
        "create",
        "take",
        "block",
        "complete",
        "return",
        "cancel",
        "dependency",
    ]
    reason: Code
    proof: UUID | None = None
    note: str | None = Field(None, min_length=1, max_length=2000)
    next_check: AwareDatetime | None = None
    outcome: Literal["false_positive", "duplicate"] | None = None
    canonical: UUID | None = None
    task_version: Version | None = None
    parent: UUID | None = None
    dependency: UUID | None = None
    required: bool = True
    due: AwareDatetime | None = None

    @field_validator("note")
    @classmethod
    def note_text(cls, v):
        if v is not None:
            v = unicodedata.normalize("NFKC", v).strip()
            if (
                not v
                or len(v) > 2000
                or any(unicodedata.category(c).startswith("C") for c in v)
                or re.search(r"[<>@/\\]|\w+:|\w[.]\w", v)
            ):
                raise ValueError("plain text required")
        return v


class Plan(Strict):
    kind: Literal[
        "assign",
        "priority",
        "link",
        "resolve_conflict",
        "reject",
        "verify_and_close",
        "risk_propose",
        "accept_risk",
        "accept_duplicate",
        "accept_false_positive",
        "deny",
        "reconsider",
        "reopen",
        "archive",
        "unarchive",
        "sla_version",
        "grant",
        "revoke",
        "csv",
        "freeze",
        "reconcile",
        "replay",
    ]
    targets: list[Target] = Field(default_factory=list, max_length=50)
    reason: Code
    person: UUID | None = None
    team: UUID | None = None
    task: Target | None = None
    rating: Classification | None = None
    signals: list[Signal] = Field(default_factory=list, max_length=50)
    proof: UUID | None = None
    until: AwareDatetime | None = None
    levels: list[tuple[Duration, Duration, Duration, Duration]] | None = Field(
        None, min_length=4, max_length=4
    )
    actions: list[Action] = Field(default_factory=list, max_length=10)
    assets: list[UUID] = Field(default_factory=list, max_length=5000)
    query: Query | None = None
    coordinators: list[UUID] = Field(default_factory=list, max_length=2)

    @model_validator(mode="after")
    def shape(self):
        kind = self.kind
        extra = {
            "assign": "person team task",
            "priority": "rating",
            "link": "signals",
            "resolve_conflict": "proof",
            "reject": "proof",
            "verify_and_close": "proof",
            "risk_propose": "until",
            "sla_version": "levels coordinators",
            "grant": "person actions assets",
            "revoke": "person actions assets",
            "csv": "query",
            "reconcile": "proof",
            "replay": "proof",
        }
        if (
            self.model_fields_set
            - {"kind", "reason", "targets"}
            - set(extra.get(kind, "").split())
        ):
            raise ValueError("invalid parameters")
        if len(self.targets) != len({row.id for row in self.targets}):
            raise ValueError("duplicate")
        if kind in {
            "grant",
            "revoke",
            "sla_version",
            "csv",
            "freeze",
            "reconcile",
            "replay",
        }:
            if self.targets:
                raise ValueError("unexpected targets")
        elif not self.targets or (
            len(self.targets) > 1 and (kind not in {"assign", "priority"} or self.task)
        ):
            raise ValueError("invalid targets")
        if self.levels:
            if any(a > s or s > f for a, s, f, v in self.levels) or any(
                list(col) != sorted(col) for col in zip(*self.levels)
            ):
                raise ValueError("invalid SLA")
        return self


class Apply(Strict):
    ref: UUID
    digest: Digest


def family(p: Plan) -> str:
    if len(p.targets) > 1:
        return "batches"
    return {
        "assign": "assignments",
        "link": "links",
        "resolve_conflict": "links",
        "priority": "priorities",
        "archive": "cycles",
        "unarchive": "cycles",
        "reopen": "cycles",
        "sla_version": "policies",
        "grant": "access",
        "revoke": "access",
        "csv": "exports",
        "freeze": "recovery",
        "reconcile": "recovery",
        "replay": "recovery",
    }.get(p.kind, "decisions")
