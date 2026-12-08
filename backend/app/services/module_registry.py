"""Module registry — reading and writing the module set as data.

The set of modules used to be a constant in core code, which meant a new data
source needed a core release. It is now a table: this service loads it, validates
new definitions and hands callers :class:`~app.services.connector_manifest.ModuleSpec`
objects.

Reads deliberately hit the database instead of a process cache. The registry is a
handful of rows, read once per registration or submission batch (not per
finding), and a stale cache would mean a freshly declared module is rejected or —
worse — a disabled one keeps accepting findings.
"""

from __future__ import annotations

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import BadRequestException, NotFoundException
from app.models import Module
from app.services.module_aliases import canonical_module_id
from app.services.connector_manifest import (
    GENERIC_ADAPTER,
    ModuleSpec,
    normalize_asset_types,
    normalize_declared_fields,
    normalize_dedup_fields,
    normalize_finding_kind,
    normalize_module_id,
)

log = structlog.get_logger()

#: Storage block written for every module an operator declares: the generic
#: writer, storing the validated payload as JSON.
GENERIC_STORAGE: dict[str, str] = {"kind": "generic", "adapter": GENERIC_ADAPTER}

#: The modules this platform ships with. The baseline migration seeds the same
#: definitions (a migration must describe *its* revision rather than import
#: application code), and ``tests/test_module_registry.py`` asserts the two stay
#: in agreement. They are also what a freshly created schema is seeded with, so
#: ``create_all`` databases (dev, tests) behave like migrated ones.
BUILTIN_MODULE_DEFINITIONS: tuple[dict, ...] = (
    {
        "id": "exposure", "label": "Exposure", "description": "Provider-observed external services; not a vulnerability verification.",
        "finding_kind": "exposure", "asset_types": ["domain", "ip_address"], "fields": {}, "dedup_fields": [], "title_field": None,
        "storage": {"kind": "table", "table": "source_observations", "adapter": "exposure"},
    },
    {
        "id": "phishing",
        "label": "Phishing",
        "description": "Look-alike and malicious domains impersonating your assets.",
        "finding_kind": "phishing",
        "asset_types": ["domain"],
        "fields": {},
        "dedup_fields": ["phishing_domain"],
        "title_field": "phishing_domain",
        "storage": {"kind": "table", "table": "drp_phishing_domains", "adapter": "phishing"},
    },
    {
        "id": "breaches",
        "label": "Credential breaches",
        "description": "Credential exposures affecting your monitored accounts and domains.",
        "finding_kind": "breach",
        "asset_types": ["email_account", "domain"],
        "fields": {},
        "dedup_fields": ["breach_name"],
        "title_field": "breach_name",
        "storage": {"kind": "table", "table": "drp_breaches", "adapter": "breach"},
    },
    {
        "id": "dns",
        "label": "DNS Security",
        "description": "Current DNS records, registration data, certificate history, and threat-intelligence observations for monitored domains.",
        "finding_kind": "dns_observation",
        "asset_types": ["domain"],
        "fields": {},
        "dedup_fields": [],
        "title_field": None,
        "storage": {"kind": "table", "table": "dns_security_observations", "adapter": "dns_observation"},
    },
    {
        "id": "threat_feeds",
        "label": "Threat Feeds",
        "description": "Zero-key community threat intelligence and ransomware leak-site matches against monitored assets.",
        "finding_kind": "threat_feed_match",
        "asset_types": ["domain", "ip_address", "brand_name", "keyword_domain"],
        "fields": {
            "feed": {"type": "str", "required": True, "label": "Feed"},
            "indicator": {"type": "str", "required": True, "label": "Indicator"},
            "category": {"type": "str", "required": True, "label": "Category"},
            "reference_url": {"type": "str", "required": False, "label": "Reference URL"},
            "summary": {"type": "text", "required": False, "label": "Summary"},
        },
        "dedup_fields": ["feed", "indicator"],
        "title_field": "indicator",
        "storage": {"kind": "generic", "adapter": "generic"},
    },
    {
        "id": "leaks",
        "label": "Code & Secret Leaks",
        "description": "Public repository, gist, and channel leak matches mentioning monitored assets alongside secret or config patterns.",
        "finding_kind": "secret_leak",
        "asset_types": ["domain", "keyword_domain"],
        "fields": {
            "repo_full_name": {"type": "str", "required": True, "label": "Source / Repository"},
            "file_path": {"type": "str", "required": True, "label": "Path / Channel"},
            "html_url": {"type": "str", "required": True, "label": "Source URL"},
            "secret_pattern": {"type": "str", "required": True, "label": "Matched Pattern"},
            "snippet_redacted": {"type": "text", "required": False, "label": "Redacted Snippet"},
        },
        "dedup_fields": ["repo_full_name", "file_path"],
        "title_field": "repo_full_name",
        "storage": {"kind": "generic", "adapter": "generic"},
    },
    {
        "id": "brand_abuse",
        "label": "Brand Protection",
        "description": "Impersonating mobile apps, social accounts, channels, and ads targeting your brand across app stores and social platforms.",
        "finding_kind": "brand_abuse",
        "asset_types": ["brand_name", "keyword_title", "domain"],
        "fields": {
            "platform": {"type": "str", "required": True, "label": "Platform"},
            "external_id": {"type": "str", "required": True, "label": "External ID"},
            "handle_or_app_id": {"type": "str", "required": True, "label": "Handle / App ID"},
            "display_name": {"type": "str", "required": True, "label": "Display Name"},
            "publisher_or_owner": {"type": "str", "required": False, "label": "Publisher / Owner"},
            "url": {"type": "str", "required": True, "label": "URL"},
            "report_url": {"type": "str", "required": False, "label": "Abuse Report URL"},
            "summary": {"type": "text", "required": False, "label": "Summary"},
        },
        "dedup_fields": ["platform", "external_id"],
        "title_field": "display_name",
        "storage": {"kind": "generic", "adapter": "generic"},
    },
)


async def ensure_builtin_modules(db: AsyncSession) -> int:
    """Insert the platform's own modules if they are missing. Returns how many.

    Idempotent and never destructive: an existing row is left exactly as it is,
    so an admin renaming or disabling a built-in module stays in effect.
    """
    present = set((await db.execute(select(Module.id))).scalars().all())
    added = 0
    for definition in BUILTIN_MODULE_DEFINITIONS:
        if definition["id"] in present:
            continue
        db.add(Module(**definition, enabled=True, builtin=True))
        added += 1
    if added:
        await db.commit()
    return added


def spec_from_row(row: Module) -> ModuleSpec:
    """Turn a stored row into the immutable spec the rest of the core uses."""
    return ModuleSpec(
        id=str(row.id),
        label=str(row.label),
        description=str(row.description or ""),
        finding_kind=str(row.finding_kind),
        asset_types=tuple(str(item) for item in (row.asset_types or [])),
        fields={str(name): dict(spec) for name, spec in (row.fields or {}).items()},
        dedup_fields=tuple(str(name) for name in (row.dedup_fields or [])),
        title_field=str(row.title_field) if row.title_field else None,
        storage=dict(row.storage or {}),
        enabled=bool(row.enabled),
        builtin=bool(row.builtin),
    )


async def load_modules(db: AsyncSession) -> dict[str, ModuleSpec]:
    """Every registered module, including disabled ones, keyed by id."""
    rows = (await db.execute(select(Module))).scalars().all()
    return {str(row.id): spec_from_row(row) for row in rows}


async def get_module(db: AsyncSession, module_id: str) -> ModuleSpec | None:
    row = await db.get(Module, canonical_module_id(module_id))
    return spec_from_row(row) if row is not None else None


async def require_module(db: AsyncSession, module_id: str) -> ModuleSpec:
    """Load a module or fail with the list of modules that do exist."""
    spec = await get_module(db, module_id)
    if spec is None:
        known = sorted((await load_modules(db)).keys())
        raise BadRequestException(
            f"unknown module '{module_id}': this platform has {known}"
        )
    return spec


async def require_enabled_module(db: AsyncSession, module_id: str) -> ModuleSpec:
    """Load a module a connector may register against (enabled only)."""
    spec = await require_module(db, module_id)
    if not spec.enabled:
        raise BadRequestException(f"module '{spec.id}' is disabled")
    return spec


async def create_module(
    db: AsyncSession,
    *,
    module_id: str,
    label: str,
    description: str | None = None,
    fields: dict | None = None,
    dedup_fields: list | None = None,
    title_field: str | None = None,
    asset_types: list | None = None,
    commit: bool = True,
) -> ModuleSpec:
    """Declare a new module backed by generic storage.

    A declared module must say how its findings are identified (at least one
    dedup field) and validated (its field specification), because that is what
    makes accepting a new data source possible without a core change.
    """
    clean_id = normalize_module_id(module_id)
    clean_label = str(label or "").strip()
    if not clean_label or len(clean_label) > 120:
        raise BadRequestException("module label must be 1-120 characters")

    existing = await get_module(db, clean_id)
    if existing is not None:
        raise BadRequestException(f"module '{clean_id}' already exists")

    declared_fields = normalize_declared_fields(fields)
    if not declared_fields:
        raise BadRequestException("a module must declare the fields its findings carry")
    clean_dedup = normalize_dedup_fields(dedup_fields, declared=declared_fields)
    if not clean_dedup:
        raise BadRequestException(
            "a module must declare at least one dedup field: without it the same "
            "finding would be stored on every submission"
        )
    clean_title = str(title_field or "").strip() or clean_dedup[0]
    if clean_title not in declared_fields:
        raise BadRequestException(f"title_field '{clean_title}' is not a declared field")
    # Each module owns exactly one finding kind: submissions are validated
    # against the module whose kind the connector declared.
    finding_kind = normalize_finding_kind(clean_id)
    clash = (
        await db.execute(select(Module.id).where(Module.finding_kind == finding_kind))
    ).scalars().first()
    if clash is not None:
        raise BadRequestException(
            f"finding kind '{finding_kind}' is already used by module '{clash}'"
        )

    row = Module(
        id=clean_id,
        label=clean_label,
        description=(str(description).strip()[:2000] or None) if description else None,
        finding_kind=finding_kind,
        asset_types=normalize_asset_types(asset_types),
        fields=declared_fields,
        dedup_fields=clean_dedup,
        title_field=clean_title,
        storage=dict(GENERIC_STORAGE),
        enabled=True,
        builtin=False,
    )
    db.add(row)
    await db.flush()
    if commit:
        await db.commit()
        await db.refresh(row)
    spec = spec_from_row(row)
    log.info(
        "module_declared",
        module=spec.id,
        finding_kind=spec.finding_kind,
        fields=len(spec.fields),
    )
    return spec


async def set_module_enabled(db: AsyncSession, module_id: str, *, enabled: bool, commit: bool = True) -> ModuleSpec:
    """Enable or disable a module.

    Disabling cancels pending jobs and denies further provider requests.
    An already-sent passive request may finish and submit its evidence.
    """
    row = await db.get(Module, normalize_module_id(module_id))
    if row is None:
        raise NotFoundException("Module not found")
    row.enabled = bool(enabled)
    if not enabled:
        from datetime import datetime, timezone
        from app.models import Connector, Job, JobStatus
        from app.services.scan_admission import release
        connectors = list((await db.execute(select(Connector).where(Connector.connector_type == row.id))).scalars())
        for connector in connectors:
            pending = list((await db.execute(select(Job).where(Job.job_type == connector.default_job_type, Job.status == JobStatus.pending))).scalars())
            for job in pending:
                job.status = JobStatus.cancelled
                job.finished_at = datetime.now(timezone.utc)
                job.error_message = "Module disabled by administrator"
                await release(connector.name, (job.params if isinstance(job.params, dict) else {}).get("scan_admission_token"))
    await db.flush()
    if commit:
        await db.commit()
        await db.refresh(row)
    log.info("module_toggled", module=row.id, enabled=row.enabled)
    return spec_from_row(row)


async def update_module_metadata(
    db: AsyncSession,
    module_id: str,
    *,
    label: str | None = None,
    description: str | None = None,
    commit: bool = True,
) -> ModuleSpec:
    """Rename/redescribe a module. Fields are immutable: findings already stored
    against the previous specification would otherwise silently change shape."""
    row = await db.get(Module, normalize_module_id(module_id))
    if row is None:
        raise NotFoundException("Module not found")
    if label is not None:
        clean = str(label).strip()
        if not clean or len(clean) > 120:
            raise BadRequestException("module label must be 1-120 characters")
        row.label = clean
    if description is not None:
        row.description = str(description).strip()[:2000] or None
    await db.flush()
    if commit:
        await db.commit()
        await db.refresh(row)
    return spec_from_row(row)


__all__ = [
    "BUILTIN_MODULE_DEFINITIONS",
    "GENERIC_STORAGE",
    "create_module",
    "ensure_builtin_modules",
    "get_module",
    "load_modules",
    "require_enabled_module",
    "require_module",
    "set_module_enabled",
    "spec_from_row",
    "update_module_metadata",
]
