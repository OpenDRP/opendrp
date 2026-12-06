from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import PaginatedResponse

SuppressionScope = Literal["phishing", "brand_abuse", "all"]
SuppressionMatchType = Literal[
    "exact_domain",
    "domain_suffix",
    "ip_cidr",
    "official_handle",
    "official_app_id",
]


class SuppressionRuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: SuppressionScope = "phishing"
    match_type: SuppressionMatchType
    pattern: str = Field(..., min_length=1, max_length=512)
    reason: str | None = Field(default=None, max_length=500)
    apply_to_existing: bool = True


class SuppressionRuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool | None = None
    reason: str | None = Field(default=None, max_length=500)


class SuppressionRuleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scope: str
    match_type: str
    pattern: str
    reason: str | None = None
    is_active: bool
    created_by: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime


class SuppressionListResponse(PaginatedResponse[SuppressionRuleResponse]):
    pass


class SuppressionCreateResponse(BaseModel):
    rule: SuppressionRuleResponse
    suppressed_existing: int = 0
