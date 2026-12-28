"""Validated internal commands for versioned access management."""
from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from app.core.access import Action, action_requirements


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: UUID


class NamedChange(Command):
    create: StrictBool
    name: Annotated[str, Field(min_length=1, max_length=120)]
    description: Annotated[str | None, Field(max_length=2000)] = None
    is_active: StrictBool = True

    @field_validator("name", mode="before")
    @classmethod
    def normalize_name(cls, value):
        if isinstance(value, str):
            value = value.strip()
            if any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise ValueError("Control characters are forbidden")
        return value


class RoleChange(NamedChange):
    kind: Literal["role"]
    actions: Annotated[tuple[Action, ...], Field(max_length=len(Action))]

    @field_validator("actions")
    @classmethod
    def validate_actions(cls, actions):
        chosen = set(actions)
        if len(chosen) != len(actions):
            raise ValueError("Duplicate action")
        if any(not action_requirements(action) <= chosen for action in chosen):
            raise ValueError("Missing action prerequisite")
        return tuple(sorted(chosen, key=lambda action: action.value))


class GroupChange(NamedChange):
    kind: Literal["user_group", "asset_group"]
    members: Annotated[tuple[UUID, ...], Field(max_length=1000)]

    @field_validator("members")
    @classmethod
    def validate_members(cls, members):
        if len(set(members)) != len(members):
            raise ValueError("Duplicate member")
        return tuple(sorted(members))


class AssignmentChange(Command):
    kind: Literal["assignment"]
    create: StrictBool
    user_id: UUID | None = None
    user_group_id: UUID | None = None
    role_id: UUID
    asset_group_id: UUID
    is_active: StrictBool = True

    starts_at: datetime | None = None
    ends_at: datetime | None = None
    basis: str | None = Field(default=None, min_length=1, max_length=240)

    @model_validator(mode="after")
    def validate_subject(self):
        if self.starts_at is not None or self.ends_at is not None or self.basis is not None:
            if (not self.create or not self.starts_at or not self.ends_at or not self.basis
                    or not self.basis.strip() or not self.basis.isprintable() or self.starts_at.utcoffset() != timedelta(0)
                    or self.ends_at.utcoffset() != timedelta(0) or self.starts_at >= self.ends_at):
                raise ValueError("A new temporary assignment needs UTC boundaries and a reason")
        if (self.user_id is None) == (self.user_group_id is None):
            raise ValueError("Exactly one assignment subject is required")
        return self


class RemoveChange(Command):
    kind: Literal["remove"]
    target: Literal["role", "user_group", "asset_group", "assignment"]


class ModeChange(Command):
    """Explicit conversion; no new-account enrollment operation exists."""
    kind: Literal["convert"]


AccessChange = Annotated[
    RoleChange | GroupChange | AssignmentChange | RemoveChange | ModeChange,
    Field(discriminator="kind"),
]


class PreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    revision: Annotated[int, Field(strict=True, ge=1)]
    change: AccessChange


class ApplyRequest(PreviewRequest):
    preview_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
