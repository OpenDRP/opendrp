"""Commands for the isolated, single-installation delegation API."""
from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Period(Strict):
    starts_at: datetime | None
    ends_at: datetime
    basis: str = Field(min_length=1, max_length=240)

    @field_validator("starts_at", "ends_at", mode="before")
    @classmethod
    def explicit_time(cls, value):
        if value is None:
            return value
        if not isinstance(value, (str, datetime)) or (isinstance(value, str) and "T" not in value):
            raise ValueError("Explicit UTC date and time required")
        return value

    @field_validator("basis")
    @classmethod
    def reason(cls, value):
        if not value.strip() or not value.isprintable():
            raise ValueError("Provide a reason")
        return value.strip()

    @model_validator(mode="after")
    def ordered(self):
        if (self.ends_at.utcoffset() != timedelta(0) or (self.starts_at is not None
                and (self.starts_at.utcoffset() != timedelta(0) or self.starts_at >= self.ends_at))):
            raise ValueError("Expected a nonempty UTC interval")
        return self


class Approve(Period):
    starts_at: datetime
    kind: Literal["approve"]
    delegate_id: UUID
    role_id: UUID
    people_id: UUID
    scope_id: UUID
    max_seconds: int = Field(strict=True, gt=0, le=315537897599)


class Issue(Period):
    kind: Literal["issue"]
    limit_id: UUID
    recipient_id: UUID


class Withdraw(Strict):
    kind: Literal["withdraw", "revoke"]
    target_id: UUID
    version: int = Field(strict=True, gt=0)
    reason: Literal["access_removed", "replaced", "incorrect"]


class Preview(Strict):
    revision: int = Field(strict=True, gt=0)
    change: Annotated[Approve | Issue | Withdraw, Field(discriminator="kind")]


class Apply(Preview):
    target_id: UUID
    request_id: UUID
    valid_until: datetime
    preview_digest: str = Field(pattern="^[a-f0-9]{64}$")

    @field_validator("valid_until")
    @classmethod
    def explicit_deadline(cls, value):
        if value.utcoffset() != timedelta(0):
            raise ValueError("UTC required")
        return value
