"""Schema-parity and Celery task-discovery gates (Plan 046 Stage 1).

PostgreSQL + asyncpg rejects timezone-aware instants bound against naive
``TIMESTAMP WITHOUT TIME ZONE`` columns, while the unit suite's SQLite
engine silently ignores ``DateTime(timezone=...)``. These checks pin every
ORM DateTime column, the baseline Alembic migration, and Celery's explicit
task-include list so the mismatch class cannot creep back in.
"""

from __future__ import annotations

import re
from pathlib import Path

from sqlalchemy import DateTime

import app.models  # noqa: F401 — ensure all mapped tables register on Base.metadata
from app.core.celery_app import celery_app
from app.core.database import Base

_BACKEND_ROOT = Path(__file__).resolve().parents[1]
_BASELINE_MIGRATION = _BACKEND_ROOT / "alembic" / "versions" / "0001_initial_schema.py"


def test_all_orm_datetime_columns_are_timezone_aware() -> None:
    naive_columns = [
        f"{table.name}.{col.name}"
        for table in Base.metadata.sorted_tables
        for col in table.columns
        if isinstance(col.type, DateTime) and col.type.timezone is not True
    ]
    assert not naive_columns, f"ORM DateTime columns missing timezone=True: {naive_columns}"


def test_baseline_migration_datetime_columns_are_timezone_aware() -> None:
    text = _BASELINE_MIGRATION.read_text(encoding="utf-8")
    naive_lines = [
        f"L{lineno}: {line.strip()}"
        for lineno, line in enumerate(text.splitlines(), start=1)
        if re.search(r"\bDateTime\(", line) and "timezone=True" not in line
    ]
    assert not naive_lines, f"Baseline migration DateTime columns missing timezone=True: {naive_lines}"


def test_celery_include_lists_integrity_tasks() -> None:
    assert "app.tasks.integrity_tasks" in (celery_app.conf.include or [])
