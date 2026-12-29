"""Pure, closed-composition session policy decisions.

Authentication evidence and session limits never confer resource grants.
The caller must establish the identity, the current family and authorization.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Iterable


class Factor(StrEnum):
    LOCAL_TOTP = "local_totp"
    VERIFIED_IDP = "verified_idp"


class SessionStatus(StrEnum):
    ACTIVE = "active"
    FACTOR_REQUIRED = "factor_required"
    REAUTH_REQUIRED = "reauthentication_required"
    IDLE_EXPIRED = "idle_expired"
    ABSOLUTE_EXPIRED = "absolute_expired"
    REVOKED = "revoked"


def utc(value: datetime) -> datetime:
    # SQLite's timestamp adapter returns naive UTC. External input must be
    # validated separately before it can enter this model.
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


@dataclass(frozen=True)
class Limits:
    idle_minutes: int
    absolute_hours: int
    proof_minutes: int
    factors: frozenset[Factor]
    operations: frozenset[str]

    def __post_init__(self) -> None:
        if (
            not 5 <= self.idle_minutes <= 60
            or not 1 <= self.absolute_hours <= 24
            or not 1 <= self.proof_minutes <= 15
            or self.idle_minutes >= self.absolute_hours * 60
        ):
            raise ValueError("invalid_session_policy_limits")

    def intersect(self, other: "Limits") -> "Limits":
        return Limits(
            min(self.idle_minutes, other.idle_minutes),
            min(self.absolute_hours, other.absolute_hours),
            min(self.proof_minutes, other.proof_minutes),
            self.factors & other.factors,
            self.operations | other.operations,
        )


def effective_limits(current: Iterable[Limits], previous: Limits | None = None) -> Limits | None:
    """Retain the strongest floor of a live family on membership/policy change."""
    result = previous
    for rule in current:
        result = rule if result is None else result.intersect(rule)
    return result


@dataclass(frozen=True)
class Evidence:
    factor: Factor
    verified_at: datetime
    valid_until: datetime | None = None

    def valid(self, at: datetime, limits: Limits, *, privileged: bool) -> bool:
        instant = utc(at)
        verified = utc(self.verified_at)
        if self.factor not in limits.factors or verified > instant:
            return False
        if self.valid_until is not None and instant >= utc(self.valid_until):
            return False
        return not privileged or instant < verified + timedelta(minutes=limits.proof_minutes)


@dataclass(frozen=True)
class Decision:
    status: SessionStatus
    idle_until: datetime
    absolute_until: datetime

    @property
    def allowed(self) -> bool:
        return self.status is SessionStatus.ACTIVE


def decide_session(
    *,
    at: datetime,
    created_at: datetime,
    last_activity: datetime,
    limits: Limits,
    evidence: Evidence | None,
    revoked: bool = False,
    operation: str | frozenset[str] | None = None,
    absolute_floor: datetime | None = None,
) -> Decision:
    instant = utc(at)
    created = utc(created_at)
    idle = utc(last_activity) + timedelta(minutes=limits.idle_minutes)
    absolute = created + timedelta(hours=limits.absolute_hours)
    if absolute_floor is not None:
        absolute = min(absolute, utc(absolute_floor))
    if revoked or created > instant or utc(last_activity) > instant:
        status = SessionStatus.REVOKED
    elif instant >= absolute:
        status = SessionStatus.ABSOLUTE_EXPIRED
    elif instant >= idle:
        status = SessionStatus.IDLE_EXPIRED
    elif evidence is None or not evidence.valid(instant, limits, privileged=False):
        status = SessionStatus.FACTOR_REQUIRED
    elif (operation is not None
          and limits.operations.intersection(operation if isinstance(operation, frozenset) else {operation})
          and not evidence.valid(instant, limits, privileged=True)):
        status = SessionStatus.REAUTH_REQUIRED
    else:
        status = SessionStatus.ACTIVE
    return Decision(status, idle, absolute)


# This is a server-owned operation catalogue. No caller may invent a
# privileged class or claim its own activity through a client header.
PRIVILEGED_OPERATIONS = frozenset({
    "policy", "identity", "credentials", "grant", "delegation", "review",
    "sensitive", "export", "restricted_report",
})
