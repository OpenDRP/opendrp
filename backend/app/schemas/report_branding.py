"""Minimal report-management API contracts."""

from pydantic import BaseModel, ConfigDict, Field

from app.models.report_branding import MAX_BRANDING_LOGO_BYTES

MAX_ENCODED_LOGO = 4 * ((MAX_BRANDING_LOGO_BYTES + 2) // 3)
MAX_BRANDING_BODY = MAX_ENCODED_LOGO + 8192


class ReportCapabilities(BaseModel):
    can_generate_standard: bool
    can_generate_executive: bool
    can_manage_branding: bool
    executive_denial: str | None


class BrandingResponse(BaseModel):
    version: int
    display_name: str
    accent_color: str
    has_logo: bool


class BrandingInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    expected_version: int = Field(ge=1, le=2**53 - 1)
    display_name: str = Field(max_length=120)
    accent_color: str = Field(max_length=7)
    logo_png_b64: str | None = Field(default=None, max_length=MAX_ENCODED_LOGO)
