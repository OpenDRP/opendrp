"""The installation identity and the last accepted commercial document."""

from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class InstallationLicense(Base):
    __tablename__ = "installation_license"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_installation_license_singleton"),
        CheckConstraint("version >= 1 AND sequence >= 0", name="ck_installation_license_version"),
        CheckConstraint(
            "(document IS NULL AND fingerprint IS NULL AND sequence = 0) OR "
            "(document IS NOT NULL AND fingerprint IS NOT NULL AND sequence > 0)",
            name="ck_installation_license_document",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    deployment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    document: Mapped[str | None] = mapped_column(Text, nullable=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
