"""Closed review commands. Actors and installation are always server-derived."""
from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.schemas.delegation import Strict


class OpenReview(Strict):
    kind: Literal["open"]
    target: Literal["assignment", "grant", "limit"]
    target_id: UUID
    reviewer_id: UUID
    due_at: datetime

    @field_validator("due_at", mode="before")
    @classmethod
    def absolute(cls, value):
        if isinstance(value, datetime) or isinstance(value, str) and "T" in value:
            return value
        raise ValueError("Explicit UTC deadline required")

    @field_validator("due_at")
    @classmethod
    def utc(cls, value):
        if value.utcoffset() != timedelta(0):
            raise ValueError("UTC required")
        return value


class Resolve(Strict):
    kind: Literal["keep", "revoke"]
    reviews: list[UUID] = Field(min_length=1, max_length=20)
    reason: Literal["required", "no_longer_required", "incorrect"]

    @model_validator(mode="after")
    def valid(self):
        if len(set(self.reviews)) != len(self.reviews):
            raise ValueError("Select each review once")
        if (self.kind == "keep") != (self.reason == "required") or self.kind == "keep" and len(self.reviews) != 1:
            raise ValueError("Confirm one review or revoke a selection")
        return self


class ReviewPreview(Strict):
    revision: int = Field(strict=True, gt=0)
    change: Annotated[OpenReview | Resolve, Field(discriminator="kind")]


class ReviewApply(ReviewPreview):
    request_id: UUID
    valid_until: datetime
    preview_digest: str = Field(pattern="^[0-9a-f]{64}$")

    @field_validator("valid_until")
    @classmethod
    def utc(cls, value):
        if value.utcoffset() != timedelta(0):
            raise ValueError("UTC required")
        return value
