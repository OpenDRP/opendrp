"""Internal managed queries. No router, work queue, global cache or file store."""
import csv
import io
import ipaddress
import re
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import func, or_, select, true, update
from sqlalchemy.engine import ScalarResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.access import Action
from app.core.audit import AuditLogger
from app.core.exceptions import ForbiddenException, NotFoundException
from app.licensing.service import LicenseService
from app.models.breach import Breach
from app.services.access_lifecycle import AuthorizedUse, authorized_collection
from app.services.access_policy import event_context
from app.services.access_projection import HOST, MODELS, projection
from app.services.access_sessions import SessionBinding

Dataset = Literal["assets", "breaches", "dns", "phishing", "exposure", "findings"]
_EXPORTS = {"assets", "breaches", "dns", "phishing"}
_TRIAGE = {
    "findings": {"active", "investigating", "resolved"},
    "breaches": {"active", "investigating", "resolved", "takedown_requested", "taken_down"},
    "exposure": {"observed", "investigating", "resolved"},
}
_CLASSES = {"Email addresses", "Passwords", "Names", "Phone numbers", "IP addresses", "Usernames"}


class Query(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    dataset: Dataset
    related: UUID | None = None
    search: str = Field(default="", max_length=128)
    status: str | None = Field(default=None, max_length=32)
    order: Literal["created_at", "kind", "status", "label"] = "created_at"
    descending: bool = True
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=100000)
    revision: int | None = Field(default=None, ge=1)
    sensitive: bool = False

    @model_validator(mode="after")
    def check_context(self) -> "Query":
        if self.related is not None and self.dataset == "assets":
            raise ValueError("Unexpected asset relation")
        if self.offset and self.revision is None:
            raise ValueError("Continuation requires a policy revision")
        if "\x00" in self.search or "\x00" in (self.status or ""):
            raise ValueError("Invalid filter")
        return self


class Page(BaseModel):
    revision: int
    total: int
    items: list[dict[str, Any]]


class Triage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    dataset: Literal["findings", "breaches", "exposure"]
    ids: tuple[UUID, ...] = Field(min_length=1, max_length=100)
    status: str
    revision: int = Field(ge=1)

    @model_validator(mode="after")
    def check_batch(self) -> "Triage":
        if self.status not in _TRIAGE[self.dataset] or len(set(self.ids)) != len(self.ids):
            raise ValueError("Invalid triage request")
        return self


def _contact(value: str) -> str | None:
    if re.fullmatch(HOST, value) or re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,63}@" + HOST[1:], value):
        return value
    if "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return None


def _origin(value: str) -> str | None:
    try:
        url = urlsplit(value)
        if url.scheme in ("https", "http") and url.hostname and re.fullmatch(HOST, url.hostname):
            return f"{url.scheme}://{url.hostname}"
    except ValueError:
        pass
    return None


def _dto(row: Any) -> dict[str, Any]:
    # Both SQL and the output schema are allowlists. No ORM dump or user-defined keys.
    result = {k: row[k] for k in ("id", "created_at", "kind", "status", "label", "level",
                                  "score", "record_type", "date", "can_triage") if k in row and row[k] is not None}
    if row.get("contact") and (contact := _contact(row["contact"])):
        result["contact"] = contact
    if row.get("url") and (origin := _origin(row["url"])):
        result["origin"] = origin
    if isinstance(row.get("classes"), list):
        result["classes"] = sorted(_CLASSES.intersection(x for x in row["classes"] if isinstance(x, str)))
    return result


def _render(rows: list[dict[str, Any]]) -> str:
    output = io.StringIO(newline="")
    columns = ["id", "created_at", "kind", "label", "status", "date", "score", "record_type",
               "level", "contact", "origin", "classes"]
    if any("attribution" in row for row in rows):
        columns.append("attribution")
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    for row in rows:
        writer.writerow({k: " | ".join(v) if isinstance(v, list) else str(v) for k, v in row.items()})
    return output.getvalue()


def export_confirmation_target(query: Query, output: str) -> str:
    from app.services.session_receipts import request_digest

    return request_digest("access.export", {"query": query.model_dump(mode="json"), "output": output})


def sensitive_confirmation_target(operation: str, query: Query, item: UUID | None = None) -> str:
    from app.services.session_receipts import request_digest

    if operation == "detail":
        query = Query(dataset=query.dataset, sensitive=query.sensitive, revision=query.revision, related=query.related)
    return request_digest("access.sensitive." + operation, {
        "query": query.model_dump(mode="json"), "item": str(item) if item else None,
    })


class ScopedData:
    """One live decision per operation. Results leave only after audit commit."""

    def __init__(self, db: AsyncSession, binding: SessionBinding, *, license_service: LicenseService | None = None):
        self.db = db
        self.binding = binding
        self.license = license_service
        self.postgres = db.get_bind().dialect.name == "postgresql"

    def _use(self, query: Query, *, target: UUID | None = None, action: Action | None = None,
             receipt_token: str | None = None, receipt_target: str | None = None) -> Any:
        primary = Action.ASSETS_READ if query.dataset == "assets" else Action.FINDINGS_READ
        return authorized_collection(
            self.db, self.binding, action or primary,
            additional=frozenset({primary}), expected_revision=query.revision,
            target_id=target or query.related or self.binding.user_id,
            sensitive=query.sensitive, license_service=self.license,
            receipt_token=receipt_token, receipt_target=receipt_target,
        )

    @staticmethod
    def _require_related(use: AuthorizedUse, query: Query) -> None:
        if query.related is not None and query.related not in use.scope.asset_ids:
            raise NotFoundException("access_object_not_found")

    def _rows(self, use: AuthorizedUse, q: Query, *, credit: bool = False, interactive: bool = False) -> Any:
        self._require_related(use, q)
        triage = use.triage_ids if interactive and q.dataset in _TRIAGE and use.triage_ids else None
        permitted = projection(q.dataset, use.scope, self.postgres, related=q.related, triage=triage)
        if credit and q.dataset == "breaches":
            permitted = permitted.add_columns((Breach.source_id == "hibp").label("hibp"))
        rows = permitted.subquery()
        stmt = select(rows)
        if q.status is not None:
            stmt = stmt.where(rows.c.status == q.status)
        if q.search:
            # Only public projections may influence matching, even for sensitive reads.
            stmt = stmt.where(or_(*(func.lower(col).contains(q.search.lower(), autoescape=True)
                                    for col in (rows.c.label, rows.c.kind, rows.c.status))))
        return stmt.subquery()

    async def page(self, query: Query, *, receipt_token: str | None = None) -> Page:
        async with self._use(query, receipt_token=receipt_token,
                             receipt_target=sensitive_confirmation_target("page", query)) as use:
            # One statement and snapshot, even when the requested page is empty.
            rows = select(self._rows(use, query, interactive=True)).cte("permitted")
            count = select(func.count().label("total")).select_from(rows).subquery()
            column = rows.c[query.order]
            order = column.desc() if query.descending else column.asc()
            page = select(rows).order_by(order, rows.c.id).limit(query.limit).offset(query.offset).subquery()
            column = page.c[query.order]
            order = column.desc() if query.descending else column.asc()
            stmt = select(count.c.total, page).select_from(count.outerjoin(page, true())).order_by(order, page.c.id)
            results = (await self.db.execute(stmt)).mappings().all()
            return Page(revision=use.revision, total=results[0]["total"],
                        items=[_dto(row) for row in results if row["id"] is not None])

    async def detail(self, dataset: Dataset, item: UUID, *, sensitive: bool = False,
                     revision: int | None = None, related: UUID | None = None,
                     receipt_token: str | None = None) -> dict[str, Any]:
        query = Query(dataset=dataset, sensitive=sensitive, revision=revision, related=related)
        async with self._use(query, target=item, receipt_token=receipt_token,
                             receipt_target=sensitive_confirmation_target("detail", query, item)) as use:
            rows = self._rows(use, query, interactive=True)
            row = (await self.db.execute(select(rows).where(rows.c.id == item))).mappings().one_or_none()
            if row is None:
                raise NotFoundException("access_object_not_found")
            return _dto(row)

    async def facets(self, query: Query, *, receipt_token: str | None = None) -> dict[str, Any]:
        async with self._use(query, receipt_token=receipt_token,
                             receipt_target=sensitive_confirmation_target("facets", query)) as use:
            rows = self._rows(use, query)
            stats = await self.db.execute(select(rows.c.status, func.count()).group_by(rows.c.status))
            labels: ScalarResult[str] = await self.db.scalars(select(rows.c.label).distinct().order_by(rows.c.label).limit(25))
            return {"revision": use.revision, "statuses": dict(stats.all()), "suggestions": list(labels)}

    async def dashboard(self) -> dict[str, Any]:
        async with self._use(Query(dataset="assets"), action=Action.DASHBOARD_READ) as use:
            modules = {}
            for dataset in MODELS:
                rows = projection(dataset, use.scope, self.postgres).subquery()
                day = func.date(rows.c.created_at)
                series = await self.db.execute(
                    select(day, rows.c.status, func.count()).group_by(day, rows.c.status).order_by(day, rows.c.status)
                )
                groups: list[dict[str, Any]] = [{"day": str(d), "status": s, "count": n} for d, s, n in series]
                modules[dataset] = {"total": sum(g["count"] for g in groups), "series": groups}
            return {"revision": use.revision, "modules": modules}

    async def export(self, query: Query, *, output: Literal["json", "csv"] = "json",
                     receipt_token: str | None = None) -> str:
        """Bounded inline export only. No stored artifact or deferred delivery."""
        target = export_confirmation_target(query, output)
        async with self._use(query, action=Action.EXPORTS_CREATE,
                             receipt_token=receipt_token, receipt_target=target) as use:
            if query.dataset not in _EXPORTS or query.offset or output not in ("csv", "json"):
                raise ForbiddenException("access_unsupported_export")
            rows = self._rows(use, query, credit=output == "csv")
            keys = rows.c[query.order]
            order = keys.desc() if query.descending else keys.asc()
            result = await self.db.execute(select(rows).order_by(order, rows.c.id).limit(1001))
            items = []
            for row in result.mappings():
                item = _dto(row)
                if row.get("hibp"):
                    item["attribution"] = "Have I Been Pwned https://haveibeenpwned.com/"
                items.append(item)
            if len(items) > 1000:
                raise HTTPException(422, "access_export_limit")
            body = (_render(items) if output == "csv" else
                    Page(revision=use.revision, total=len(items), items=items).model_dump_json())
            await AuditLogger.emit(
                self.db, user_id=self.binding.user_id, action="access.export", ip_address=None,
                details={**await event_context(self.db, self.binding.user_id), "method": self.binding.method,
                         "target_id": str(query.related or self.binding.user_id), "dataset": query.dataset,
                         "operation": Action.EXPORTS_CREATE.value, "format": output, "count": len(items),
                         "revision": use.revision, "result": "allowed"},
                require_persistence=True, commit=False,
            )
            return body

    async def triage(self, request: Triage) -> int:
        """One set-based write. Refuse and roll back every row on any mismatch."""
        query = Query(dataset=request.dataset, revision=request.revision)
        async with self._use(query, target=request.ids[0], action=Action.FINDINGS_TRIAGE) as use:
            model = MODELS[request.dataset]
            rows = self._rows(use, query)
            eligible = select(rows.c.id).where(rows.c.id.in_(request.ids))
            locked = await self.db.execute(
                select(model.id, model.status).where(model.id.in_(eligible)).order_by(model.id).with_for_update()
            )
            previous = {row.id: row.status for row in locked}
            if set(previous) != set(request.ids):
                raise NotFoundException("access_object_not_found")
            changed = await self.db.scalars(
                update(model).where(model.id.in_(eligible)).values(status=request.status)
                .returning(model.id).execution_options(synchronize_session=False)
            )
            if set(changed) != set(request.ids):
                raise NotFoundException("access_object_not_found")
            context = await event_context(self.db, self.binding.user_id)
            for item in request.ids:
                old = previous[item]
                await AuditLogger.emit(
                    self.db, user_id=self.binding.user_id, action="access.triage", ip_address=None,
                    details={**context, "method": self.binding.method, "target_id": str(item),
                             "operation": Action.FINDINGS_TRIAGE.value, "dataset": request.dataset,
                             "previous_status": old if old in _TRIAGE[request.dataset] else "unknown",
                             "changed_fields": ["status"] if old != request.status else [],
                             "status": request.status, "revision": use.revision, "result": "allowed"},
                    require_persistence=True, commit=False,
                )
            return len(request.ids)
