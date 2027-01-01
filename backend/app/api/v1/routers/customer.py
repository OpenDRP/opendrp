"""HTTP surface for an explicitly attached customer installation."""

from uuid import UUID, uuid4
from hashlib import sha256
from typing import Literal
from fastapi import APIRouter, HTTPException, Request, Response, Query, Header
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select, func
from app.api.v1.routers.access import Binding, DB, PrivateRoute, ReceiptHeader
from app.core import database
from app.core.exceptions import NotFoundException
from app.models import customer as c
from app.models.evidence import now
from app.services.customer_experience import (
    admin,
    security as s,
    publications as pub,
    support as t,
)
from app.services.mssp.dto import require
from app.services.session_receipts import request_digest
from app.services.access_reports import Archive


class CustomerRoute(PrivateRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request: Request):
            try:
                allowed = {field.alias for field in self.dependant.query_params}
                params = request.query_params
                require(
                    set(params) <= allowed and len(params) == len(params.multi_items()),
                    422,
                )
                if request.method == "POST":
                    limit = (
                        786432
                        if request.url.path.endswith(("/admin/preview", "/admin/apply"))
                        else 16384
                    )
                    chunks = bytearray()
                    async for chunk in request.stream():
                        require(len(chunks) + len(chunk) <= limit, 413)
                        chunks.extend(chunk)
                    request._body = bytes(chunks)
                response = await original(request)
            except (RequestValidationError, HTTPException, NotFoundException) as error:
                status = (
                    error.status_code
                    if isinstance(error, HTTPException)
                    else (404 if isinstance(error, NotFoundException) else 422)
                )
                binding = getattr(request.state, "access_session", None)
                if binding:
                    async with database.AsyncSessionLocal() as db:
                        await s.audit(
                            db, "denied", binding.user_id, binding.family_id, "request"
                        )
                        await db.commit()
                response = JSONResponse(
                    dict(code="customer_refused", requestId=str(uuid4())),
                    status_code=status,
                )
            response.headers.update(
                {
                    "Cache-Control": "private, no-store",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                }
            )
            return response

        return handle


class Page(t.Strict):
    limit: int = Field(default=50, ge=1, le=50, strict=True)
    cursor: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")


class Cards(Page):
    kind: Literal["asset", "finding", "case"]
    state: Literal["active", "review"] | None = None


def page_token(ctx, ref, kind, window, limit):
    return ctx.target("page", dict(ref=str(ref), kind=kind, window=window, limit=limit))


def page(ctx, items, params, kind):
    minute = int(now().timestamp()) // 60

    def cursor(item, window):
        return page_token(ctx, item["ref"], kind, window, params.limit)

    start = 0
    if params.cursor:
        start = next(
            (
                i + 1
                for i, item in enumerate(items)
                if params.cursor in (cursor(item, minute), cursor(item, minute - 1))
            ),
            0,
        )
        require(start, 409)
    results = items[start : start + params.limit]
    return dict(
        items=results,
        next=cursor(results[-1], minute) if start + len(results) < len(items) else None,
    )


async def result(ctx, body, op, ref=None):
    await ctx.finish("view", ref or ctx.period.id, op)
    return body


async def appearance(ctx, slot=None):
    if ctx.period.theme_version is None and not slot:
        return dict(name="OpenDRP", palette="ocean", slots=[])
    theme = await ctx.db.scalar(
        select(c.Theme).where(
            c.Theme.period == ctx.period.id, c.Theme.version == ctx.period.theme_version
        )
    )
    if not theme and not slot:
        return dict(name="OpenDRP", palette="ocean", slots=[])
    require(theme, 404)
    slots = []
    for key, mid in (("brand", theme.mandate), ("client", theme.client_mandate)):
        data = getattr(theme, key)
        if data:
            right = await pub.mandate(ctx, mid, "brand")
            require(
                right.digest
                == sha256(data).hexdigest()
                == getattr(theme, key + "_hash"),
                404,
            )
            slots.append(key)
    if slot:
        require(slot in slots, 404)
        return Response(getattr(theme, slot), media_type="image/png")
    return dict(name=theme.safe_name, palette=theme.palette, slots=slots)


async def process(ctx, cmd, ref=None, receipt=None, preview=False):
    op = "transition" if ref else "create"
    digest = request_digest(
        "customer." + op, dict(ref=str(ref), body=cmd.model_dump(mode="json"))
    )
    stmt = select(c.Command).where(
        c.Command.actor == ctx.actor.id,
        c.Command.key == cmd.key,
        c.Command.generation == ctx.period.id,
    )
    prior = await ctx.db.scalar(stmt.with_for_update())
    if prior:
        require(prior.digest == digest and prior.family == ctx.g.binding.family_id)
        ticket = await t.ticket_for(ctx, prior.result_ref)
    else:
        target = ctx.target(op, {"body": digest})
        if ref:
            ticket = await t.ticket_for(ctx, ref)
            require(ticket.version == cmd.expectedVersion)
            if preview:
                return await result(
                    ctx, dict(challenge=target, purpose="identity"), "preview", ref
                )
            await ctx.g.confirm("identity", target, receipt)
            await t.advance(ctx, ticket, cmd)
        else:
            ticket = await t.create(ctx, cmd)
        ctx.db.add(
            c.Command(
                actor=ctx.actor.id,
                key=cmd.key,
                generation=ctx.period.id,
                family=ctx.g.binding.family_id,
                digest=digest,
                action=op,
                version=ticket.version,
                result_ref=ticket.ref,
                audit_ref=uuid4(),
                expires=now(),
                applied=now(),
            )
        )
        ctx.state.journal_high += 1
    await ctx.finish("support", ticket.id, op)
    return dict(ref=ticket.ref, version=ticket.version, repeated=bool(prior))


def attach_customer_experience(app, workspace):
    if (
        getattr(app.state, "mssp", None) is not workspace.host
        or workspace.host.mode != "customer"
        or hasattr(app.state, "customer_endpoints")
    ):
        raise RuntimeError("Isolated customer composition required")
    workspace.check()
    router = APIRouter(
        prefix="/api/v1/customer",
        route_class=CustomerRoute,
        tags=["Customer workspace"],
    )
    enter = s.enter

    @router.get("/me")
    async def me(db: DB, b: Binding):
        ctx = await enter(db, b, workspace, history=True)
        return await result(
            ctx,
            dict(
                screen=ctx.target("screen", {}),
                version=ctx.state.revision,
                role=ctx.member.kind,
                until=min(ctx.g.deadlines),
                online=ctx.observation.connected,
                package=ctx.package.code,
            ),
            "me",
        )

    @router.get("/overview")
    async def overview(db: DB, b: Binding):
        ctx = await s.read_context(db, b, workspace, history=False)
        require(ctx.member.kind == "member", 403)
        kinds = ("asset", "case", "finding")
        # Absence is safe to short-circuit under the CX state lock.
        # Presence never grants access. Recheck every source and mandate.
        addressed = await db.scalar(
            select(c.Recipient.member)
            .where(
                c.Recipient.period == ctx.period.id,
                c.Recipient.member == ctx.member.id,
                c.Recipient.ended.is_(None),
            )
            .limit(1)
        )
        counts = {k: len(await pub.listing(ctx, k)) if addressed else 0 for k in kinds}
        return await result(
            ctx,
            dict(
                counts=counts,
                outcomes=await t.outcomes(ctx)
                if ctx.package.code == "support"
                else None,
                asOf=ctx.observation.as_of,
                partial=True,
                contact=ctx.period.contact_code,
            ),
            "overview",
        )

    @router.get("/appearance")
    async def theme(db: DB, b: Binding):
        ctx = await enter(db, b, workspace)
        return await result(ctx, await appearance(ctx), "appearance")

    @router.get("/appearance/{slot}")
    async def logo(db: DB, b: Binding, slot: Literal["brand", "client"]):
        ctx = await enter(db, b, workspace)
        return await result(ctx, await appearance(ctx, slot), "logo")

    @router.post("/cards/query")
    async def cards(db: DB, b: Binding, body: Cards):
        ctx = await enter(db, b, workspace)
        items = await pub.listing(ctx, body.kind)
        if body.state:
            items = [
                x
                for x in items
                if body.state in (x.get("level"), x.get("monitoring"), x.get("stage"))
            ]
        return await result(
            ctx, page(ctx, items, body, [body.kind, body.state]), "cards"
        )

    @router.get("/cards/{ref}")
    async def card(db: DB, b: Binding, ref: UUID):
        ctx = await enter(db, b, workspace)
        p, fields, _ = await pub.visible(ctx, ref)
        require(p.kind != "report", 404)
        return await result(ctx, fields, "card", ref)

    @router.post("/reports/query")
    async def reports(db: DB, b: Binding, body: Page):
        ctx = await enter(db, b, workspace)
        return await result(
            ctx, page(ctx, await pub.listing(ctx, "report"), body, "report"), "reports"
        )

    @router.post("/reports/{ref}/download")
    async def download(
        db: DB,
        b: Binding,
        ref: UUID,
        request: Request,
        receipt: ReceiptHeader = None,
        preview: bool = False,
    ):
        require("range" not in request.headers, 416)
        ctx = await enter(db, b, workspace)
        p, _, payload = await pub.visible(ctx, ref)
        require(p.kind == "report" and payload, 404)
        target = ctx.target(
            "download",
            dict(file=p.source_digest, publication=str(p.id), version=p.revision),
        )
        if preview:
            return await result(
                ctx, dict(challenge=target, purpose="restricted_report"), "preview", ref
            )
        await ctx.g.confirm("restricted_report", target, receipt)
        await Archive(db)._audit(
            b.user_id, p.object_ref, "download", ctx.g.policy.revision
        )
        return await result(
            ctx,
            Response(
                payload,
                media_type="application/pdf",
                headers={"Content-Disposition": 'attachment; filename="report.pdf"'},
            ),
            "download",
            ref,
        )

    @router.get("/tickets")
    async def tickets(
        db: DB,
        b: Binding,
        limit: int = Query(50, ge=1, le=50),
        cursor: str | None = Query(None, pattern="^[a-f0-9]{64}$"),
    ):
        ctx = await s.read_context(db, b, workspace, history=True)
        field = c.Ticket.author if ctx.member.kind == "member" else c.Ticket.coordinator
        items: list[dict] = []
        # Skipped publications do not disclose either a count or a next page.
        # Fetch at most a window at a time, always inside the locked context.
        stmt = (
            select(
                c.Ticket.ref,
                c.Ticket.category,
                c.Ticket.version,
                c.Ticket.state,
                c.Ticket.period,
                c.Ticket.author,
                c.Ticket.coordinator,
                c.Ticket.publication,
            )
            .where(c.Ticket.period == ctx.period.id, field == ctx.member.id)
            .order_by(c.Ticket.created.desc(), c.Ticket.ref)
        )
        offset = 0
        size = 500 if cursor else limit + 1
        minute = int(now().timestamp()) // 60
        while len(items) <= limit:
            batch = (await db.execute(stmt.limit(size).offset(offset))).all()
            for x in await t.visible_tickets(ctx, batch):
                if cursor:
                    if any(
                        cursor == page_token(ctx, x.ref, "tickets", window, limit)
                        for window in (minute, minute - 1)
                    ):
                        cursor = None
                    continue
                items.append(
                    dict(
                        ref=str(x.ref),
                        category=x.category,
                        version=x.version,
                        status=x.state,
                    )
                )
                if len(items) > limit:
                    break
            if len(batch) < size:
                break
            offset += size
        require(not cursor, 409)
        params = Page(limit=limit)
        return JSONResponse(
            await result(ctx, page(ctx, items, params, "tickets"), "tickets")
        )

    @router.get("/tickets/{ref}")
    async def ticket(db: DB, b: Binding, ref: UUID):
        ctx = await enter(db, b, workspace, history=True)
        return await result(
            ctx, await t.detail(ctx, await t.ticket_for(ctx, ref)), "ticket", ref
        )

    @router.post("/tickets")
    async def submit(db: DB, b: Binding, body: t.Request, response: Response):
        data = await process(await enter(db, b, workspace), body)
        if not data["repeated"]:
            response.status_code = 201
        return data

    @router.post("/tickets/{ref}/actions")
    async def action(
        db: DB,
        b: Binding,
        body: t.Action,
        ref: UUID,
        receipt: ReceiptHeader = None,
        preview: bool = False,
    ):
        return await process(await enter(db, b, workspace), body, ref, receipt, preview)

    @router.get("/notifications")
    async def notifications(db: DB, b: Binding):
        from app.services.customer_experience.jobs import page_notices

        ctx = await enter(db, b, workspace)
        rows = await db.execute(
            select(c.Inbox, c.Intent, c.Ticket)
            .select_from(c.Inbox)
            .join(c.Intent, c.Intent.id == c.Inbox.intent)
            .outerjoin(c.Event, c.Event.id == c.Intent.event_id)
            .outerjoin(c.Goal, c.Goal.id == c.Intent.goal_id)
            .join(c.Ticket, c.Ticket.id == func.coalesce(c.Event.ticket, c.Goal.ticket))
            .where(
                c.Intent.recipient == ctx.member.id,
                c.Intent.period == ctx.period.id,
                c.Inbox.seen.is_(None),
                c.Inbox.period == ctx.period.id,
                c.Ticket.period == ctx.period.id,
                c.Intent.epoch == ctx.state.epoch,
                (
                    c.Ticket.author
                    if ctx.member.kind == "member"
                    else c.Ticket.coordinator
                )
                == ctx.member.id,
            )
            .order_by(c.Inbox.delivered.desc())
            .limit(50)
        )
        items = await page_notices(ctx, rows.all())
        return await result(ctx, items, "notifications")

    @router.post("/notifications/{ref}/seen", status_code=204)
    async def seen(db: DB, b: Binding, ref: UUID):
        from app.services.customer_experience.jobs import notice

        ctx = await enter(db, b, workspace)
        inbox = await s.mf.locked(db, c.Inbox, ref)
        require(await notice(ctx, inbox, await db.get(c.Intent, inbox.intent)), 404)
        if not inbox.seen:
            inbox.seen = now()
        await ctx.finish("view", ref, "seen")
        return Response(status_code=204)

    @router.post("/confirm")
    async def confirm(db: DB, b: Binding, body: admin.Confirm, control: bool = False):
        ctx = await enter(
            db, b, workspace, admin=control, safety=control, setup=control
        )
        token, expires = await admin.confirm(ctx, body)
        return dict(receipt=token, expires=expires)

    @router.post("/admin/query")
    async def query(db: DB, b: Binding):
        ctx = await enter(db, b, workspace, admin=True, safety=True, setup=True)
        period = ctx.period
        people = []
        routing = []
        if period:
            people = [
                dict(ref=m.id, kind=m.kind, ends=m.ends)
                for m in await db.scalars(
                    select(c.Member)
                    .where(c.Member.period == period.id, c.Member.revoked.is_(None))
                    .limit(50)
                )
            ]
            routing = [
                dict(ref=x.ref, status=x.state, version=x.version)
                for x in await db.scalars(
                    select(c.Ticket)
                    .where(c.Ticket.period == period.id, c.Ticket.state != "accepted")
                    .limit(50)
                )
            ]
        alerts = await t.routing_alerts(ctx) if period else 0
        await ctx.finish("control", ctx.state.installation, "query")
        return dict(
            version=ctx.state.revision,
            frozen=ctx.state.frozen,
            period=period.id if period else None,
            members=people,
            routing=routing,
            overdueUnassigned=alerts,
        )

    @router.post("/admin/preview")
    async def preview(db: DB, b: Binding, body: admin.Command):
        return await admin.execute(db, b, workspace, body)

    @router.post("/admin/apply")
    async def apply(
        db: DB,
        b: Binding,
        body: admin.Apply,
        receipt: ReceiptHeader = None,
        match: str | None = Header(None, alias="If-Match"),
    ):
        require(not match or match == f'"{body.command.version}"', 412)
        return await admin.execute(
            db, b, workspace, body.command, body.preview, receipt
        )

    @router.post("/admin/isolate")
    async def isolate(db: DB, b: Binding):
        ctx = await enter(db, b, workspace, admin=True, safety=True)
        ctx.state.frozen = True
        await s.bump(ctx)
        await ctx.finish("recovery", ctx.period.id, "isolate")
        return dict(code="isolated")

    app.state.customer_endpoints = tuple(r.endpoint for r in router.routes)
    app.include_router(router)
    app.openapi_schema = None
