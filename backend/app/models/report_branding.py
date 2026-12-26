"""Immutable report presentation snapshots and the installation's current version."""

from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Integer, LargeBinary, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

DEFAULT_BRANDING_NAME = "OpenDRP"
DEFAULT_BRANDING_COLOR = "#16A34A"
MAX_BRANDING_LOGO_BYTES = 512 * 1024
MAX_BRANDING_VERSIONS = 128


class ReportBrandingVersion(Base):
    __tablename__ = "report_branding_versions"
    __table_args__ = (
        CheckConstraint("version >= 1", name="ck_report_branding_version_positive"),
        CheckConstraint("length(display_name) BETWEEN 1 AND 120", name="ck_report_branding_name_length"),
        CheckConstraint("length(accent_color) = 7", name="ck_report_branding_color_length"),
        CheckConstraint(
            "logo_png IS NULL OR length(logo_png) BETWEEN 1 AND 524288",
            name="ck_report_branding_logo_size",
        ),
    )

    version: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    accent_color: Mapped[str] = mapped_column(String(7), nullable=False)
    logo_png: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ReportBrandingProfile(Base):
    __tablename__ = "report_branding_profile"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_report_branding_profile_singleton"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    current_version: Mapped[int] = mapped_column(
        BigInteger,
        ForeignKey("report_branding_versions.version", name="fk_branding_profile_version", ondelete="RESTRICT"),
        nullable=False,
    )
