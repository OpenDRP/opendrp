"""Strict, internal DTOs for the session policy draft transaction."""
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.session_policy import Factor, Limits, PRIVILEGED_OPERATIONS


class PolicyDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    selector: Literal["installation", "managed", "legacy_role", "manual_group", "user"]
    selector_id: UUID | None = None
    role: Literal["admin", "analyst", "viewer"] | None = None
    idle_minutes: int = Field(ge=5, le=60)
    absolute_hours: int = Field(ge=1, le=24)
    proof_minutes: int = Field(ge=1, le=15)
    factors: frozenset[Factor] = Field(min_length=1)
    operations: frozenset[str] = Field(min_length=1)
    effective_at: datetime
    transition_end: datetime

    @model_validator(mode="after")
    def validate_draft(self):
        expects_id = self.selector in ("manual_group", "user")
        if expects_id != (self.selector_id is not None):
            raise ValueError("invalid_policy_selector")
        if (self.selector == "legacy_role") != (self.role is not None):
            raise ValueError("invalid_policy_role")
        if not self.operations <= PRIVILEGED_OPERATIONS:
            raise ValueError("unknown_session_policy_operation")
        Limits(self.idle_minutes, self.absolute_hours, self.proof_minutes,
               self.factors, self.operations)
        if self.effective_at.tzinfo is None or self.transition_end.tzinfo is None:
            raise ValueError("policy_time_requires_timezone")
        self.effective_at = self.effective_at.astimezone(timezone.utc)
        self.transition_end = self.transition_end.astimezone(timezone.utc)
        if not self.effective_at <= self.transition_end <= self.effective_at + timedelta(days=7):
            raise ValueError("invalid_policy_transition")
        return self


class DraftPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    command: PolicyDraft


class DraftApply(DraftPreview):
    expiry: datetime
    digest: str = Field(pattern="^[0-9a-f]{64}$")



class ProviderProfileCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=0)
    enabled: bool
    accepted_acr: frozenset[str] = Field(min_length=1, max_length=16)
    required_amr: frozenset[str] = Field(min_length=2, max_length=16)
    max_age_seconds: int = Field(ge=1, le=900)

    @model_validator(mode="after")
    def validate_semantics(self):
        from app.services.session_policies import distinct_amr_factors

        if (any(not value or len(value) > 128 or any(c.isspace() or ord(c) < 32 for c in value)
                for value in self.accepted_acr | self.required_amr)
                or not distinct_amr_factors(list(self.required_amr))):
            raise ValueError("invalid_assurance_context")
        return self


class ProviderProfilePreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    command: ProviderProfileCommand


class ProviderProfileApply(ProviderProfilePreview):
    expiry: datetime
    digest: str = Field(pattern="^[0-9a-f]{64}$")



class PolicyTransition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UUID
    expected_version: int = Field(ge=1)
    operation: Literal["schedule", "retire"]
    effective_at: datetime | None = None
    transition_end: datetime | None = None

    @model_validator(mode="after")
    def validate_period(self):
        if self.operation == "retire":
            if self.effective_at is not None or self.transition_end is not None:
                raise ValueError("unexpected_policy_period")
            return self
        if (self.effective_at is None or self.transition_end is None
                or self.effective_at.tzinfo is None or self.transition_end.tzinfo is None):
            raise ValueError("policy_time_requires_timezone")
        self.effective_at = self.effective_at.astimezone(timezone.utc)
        self.transition_end = self.transition_end.astimezone(timezone.utc)
        if not self.effective_at <= self.transition_end <= self.effective_at + timedelta(days=7):
            raise ValueError("invalid_policy_transition")
        return self


class PolicyTransitionPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    command: PolicyTransition


class PolicyTransitionApply(PolicyTransitionPreview):
    expiry: datetime
    digest: str = Field(pattern="^[0-9a-f]{64}$")
