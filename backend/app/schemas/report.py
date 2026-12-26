import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.common import PaginatedResponse

ReportStatus = Literal["pending", "generating", "completed", "failed"]
ReportTemplate = Literal["standard", "executive_v1"]
ReportSection = Literal["assets", "phishing", "breaches", "exposure"]
EXECUTIVE_SECTIONS: tuple[ReportSection, ...] = ("assets", "phishing", "breaches", "exposure")


class ReportBase(BaseModel):
    report_name: str
    status: ReportStatus


class ReportCreate(BaseModel):
    report_name: str | None = Field(default=None, max_length=255)
    template: ReportTemplate = "standard"
    sections: list[ReportSection] | None = Field(default=None, max_length=4)

    @model_validator(mode="before")
    @classmethod
    def check_template_options(cls, value):
        if isinstance(value, dict):
            if value.get("template", "standard") == "standard" and "sections" in value:
                raise ValueError("standard reports do not accept sections")
            if value.get("template") == "executive_v1":
                if set(value) - {"report_name", "template", "sections"}:
                    raise ValueError("unexpected executive report option")
                if "sections" in value and not isinstance(value["sections"], list):
                    raise ValueError("sections must be an array")
        return value

    @model_validator(mode="after")
    def normalize_sections(self):
        if self.template == "executive_v1":
            if self.sections is None:
                self.sections = list(EXECUTIVE_SECTIONS)
            else:
                if len(set(self.sections)) != len(self.sections):
                    raise ValueError("duplicate report section")
                self.sections = [section for section in EXECUTIVE_SECTIONS if section in self.sections]
        return self

    @field_validator("report_name")
    @classmethod
    def normalize_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = " ".join(value.split()).strip()
        return cleaned or None


class ReportResponse(ReportBase):
    id: uuid.UUID
    template: ReportTemplate = "standard"
    sections: list[ReportSection] | None = None
    created_by: uuid.UUID | None = None
    created_by_email: str | None = None
    file_path: str
    # ``False`` means the row says ``completed`` but the artifact is gone from
    # the report store (deleted out-of-band, or a rotated store volume). The UI
    # uses it to stop offering a download that can only 404.
    file_available: bool | None = None
    is_truncated: bool = False
    truncation_metadata: dict | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ReportListResponse(PaginatedResponse):
    items: list[ReportResponse]


class ReportQueued(BaseModel):
    """What `POST /reports/generate` answers once the worker has the job (202).

    Both words are literals rather than free strings: `status` is the report row's
    state and `queue_state` is the broker's, and the page shows them as two halves of
    one answer — a report that exists but is not scheduled answers 503 instead, with
    the job marked failed, so there is no third spelling to model. The ids stay
    strings because that is what the response has always sent.
    """

    status: Literal["scheduled"]
    queue_state: Literal["queued"]
    report_id: str
    job_id: str
