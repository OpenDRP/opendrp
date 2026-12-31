"""Local human operations only. The mTLS listener is not mounted here."""

from uuid import UUID
from fastapi import APIRouter, Request, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select
from app.api.v1.routers.access import DB, Binding, PrivateRoute, ReceiptHeader
from app.core import database
from app.core.access import Capability, decide_legacy, legacy_subject
from app.core.config import settings
from app.models import mssp as m
from app.models.evidence import now
from app.services.mssp import commands, security as s, sessions
from app.services.mssp.dto import require, Proposal, Apply, Exchange, Confirmation, Host


class ServiceRoute(PrivateRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request: Request):
            try:
                if request.method == "POST":
                    parts = bytearray()
                    async for chunk in request.stream():
                        require(len(parts) + len(chunk) <= 32768, 413)
                        parts.extend(chunk)
                    request._body = bytes(parts)
                response = await original(request)
            except (HTTPException, RequestValidationError) as exc:
                status = exc.status_code if isinstance(exc, HTTPException) else 422
                b = getattr(request.state, "access_session", None)
                if b:
                    async with database.AsyncSessionLocal() as db:
                        await s.event(
                            db, "denied", b.family_id, b.user_id, "denied", "denied"
                        )
                        await db.commit()
                response = JSONResponse(
                    {"detail": "service_refused"}, status_code=status
                )
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        return handle


def attach_mssp(app, host: Host):
    if (
        settings.APP_ENV not in ("test", "integration")
        or hasattr(app.state, "mssp")
        or getattr(app.state, "operations", None) != host.evidence
    ):
        raise RuntimeError("isolated operations composition required")
    s.fence(host)
    api, endpoints = inventory(host, host.mode == "provider")
    app.state.mssp_endpoints = endpoints
    app.state.mssp = host
    app.include_router(api)
    app.openapi_schema = None


def inventory(host, provider):
    endpoints = ()
    prefix = "/provider" if provider else "/service-link"
    api = APIRouter(
        prefix="/api/v1", route_class=ServiceRoute, tags=["Service administration"]
    )

    @api.post(prefix + "/preview")
    async def preview(db: DB, b: Binding, body: Proposal):
        return await commands.preview_or_apply(db, b, host, body)

    @api.post(prefix + "/confirm")
    async def confirm(db: DB, b: Binding, body: Confirmation):
        return await commands.preview_or_apply(
            db, b, host, body.command, body.preview, reauth=body
        )

    @api.post(prefix + "/apply")
    async def apply(db: DB, b: Binding, body: Apply, receipt: ReceiptHeader = None):
        return await commands.preview_or_apply(
            db, b, host, body.command, body.preview, receipt
        )

    async def directory(db, b, ref=None, limit=50, cursor=None):
        from app.models.access import (
            AccessUserGroupMember as Member,
            AccessUserGroup as Group,
        )
        from app.services.session_receipts import request_digest

        from app.models.user import User

        actor = await db.get(User, b.user_id, populate_existing=True)
        require(actor and not actor.mf_only, 403)
        if b.method == "password" and decide_legacy(
            legacy_subject(actor), Capability.ADMINISTER
        ).allowed:
            actor, policy, r = await s.local_status_admin(db, b, host)
        else:
            g, r, _ = await s.human(db, b, host, safety=True)
            actor, policy = g.actor, g.policy
            require(not actor.mf_only, 403)
        stmt = select(m.Link, m.Customer.code).join(
            m.Customer, m.Customer.id == m.Link.customer
        )
        if not decide_legacy(legacy_subject(actor), Capability.ADMINISTER).allowed:
            await s.runtime(db, host)
            await s.license_state(db, host)
            stmt = (
                stmt.join(m.Assignment, m.Assignment.link == m.Link.id)
                .join(Group, Group.id == m.Assignment.team)
                .join(Member, Member.group_id == Group.id)
                .where(
                    Group.is_active,
                    Member.user_id == b.user_id,
                    m.Assignment.person == b.user_id,
                    m.Assignment.employment == b.version,
                    m.Assignment.starts <= now(),
                    m.Assignment.ends > now(),
                    m.Assignment.revoked.is_(None),
                )
            )
        if ref:
            stmt = stmt.where(m.Link.id == ref)

        def marker(row):
            return request_digest(
                "mf.page",
                {
                    "actor": str(b.user_id),
                    "rev": r.revision,
                    "last": str(row.id),
                    "policy": policy.revision,
                },
            )

        if cursor:
            # Opaque markers resolve only against the current authorized set.
            last = next(
                (x.id for x in await db.scalars(stmt) if marker(x) == cursor), None
            )
            require(last, 409)
            stmt = stmt.where(m.Link.id > last)
        rows = list(await db.execute(stmt.order_by(m.Link.id).limit(limit + 1)))
        if ref:
            require(rows, 404)
        contacts = {
            p.link: p.seen
            for p in await db.scalars(
                select(m.Peer).where(
                    m.Peer.link.in_([link.id for link, _ in rows]),
                    m.Peer.status == "active",
                )
            )
        }
        return dict(
            items=[
                dict(
                    ref=link.id,
                    code=code,
                    state=link.status,
                    version=link.version,
                    contact=contacts[link.id].replace(second=0, microsecond=0)
                    if contacts.get(link.id)
                    else None,
                )
                for link, code in rows[:limit]
            ],
            cursor=marker(rows[limit - 1][0]) if len(rows) > limit else None,
        )

    if provider:

        @api.get("/provider/customers")
        async def customers(
            db: DB,
            b: Binding,
            limit: int = Query(50, ge=1, le=50),
            cursor: str | None = Query(None, max_length=64),
        ):
            return await directory(db, b, limit=limit, cursor=cursor)

        @api.get("/provider/customers/{ref}")
        async def customer(db: DB, b: Binding, ref: UUID):
            return (await directory(db, b, ref))["items"][0]

        @api.get("/provider/capacity")
        async def capacity(db: DB, b: Binding):
            _, r, cap = await s.human(db, b, host, admin=True, safety=True)
            held = await commands.used(db)
            from sqlalchemy import func

            reserved = await db.scalar(
                select(func.count())
                .select_from(m.Slot)
                .join(m.Link, m.Link.id == m.Slot.link)
                .where(m.Slot.released.is_(None), m.Link.status == "reserved")
            )
            return dict(
                used=held, reserved=reserved, limit=cap, quarantine=r.quarantine
            )

        @api.get("/provider/requests")
        async def requests(db: DB, b: Binding, link: UUID):
            await directory(db, b, link)
            stmt = select(m.Request).where(m.Request.link == link)
            person = await db.scalar(
                select(m.Assignment).where(
                    m.Assignment.link == link,
                    m.Assignment.person == b.user_id,
                    m.Assignment.revoked.is_(None),
                    m.Assignment.employment == b.version,
                    m.Assignment.starts <= now(),
                    m.Assignment.ends > now(),
                )
            )
            if person is None:
                raise HTTPException(404)
            if person.permission == "operator":
                stmt = stmt.where(m.Request.operator == person.operator)
            else:
                stmt = stmt.join(
                    m.Assignment, m.Request.operator == m.Assignment.operator
                ).where(m.Assignment.team == person.team)
            return await pending(db, stmt)

        @api.post("/provider/meeting")
        async def meeting(db: DB, b: Binding, body: Exchange):
            require(body.code is None, 422)
            return await sessions.meeting(db, host, b, body.grant)
    else:

        @api.get("/service-link/status")
        async def status(db: DB, b: Binding):
            _, _, r = await s.local_status_admin(db, b, host)
            link = await db.get(m.Link, host.peers[0].link)
            if not link:
                return dict(state="unpaired")
            return dict(
                state=link.status,
                version=link.version,
                link=link.id,
                epoch=link.epoch,
                quarantine=r.quarantine,
                requests=await pending(
                    db, select(m.Request).where(m.Request.link == link.id)
                ),
            )

        @api.get("/service-link/history")
        async def history(db: DB, b: Binding):
            await s.human(db, b, host, admin=True, safety=True)
            rows = await db.scalars(
                select(m.Command)
                .where(m.Command.applied.is_not(None))
                .order_by(m.Command.applied.desc())
                .limit(50)
            )
            return [
                dict(ref=x.id, at=x.applied, version=x.version, result=x.result)
                for x in rows
            ]

        @api.post("/service-link/isolate")
        async def isolate(
            db: DB, b: Binding, body: Apply, receipt: ReceiptHeader = None
        ):
            require(body.command.op == "isolate", 422)
            return await commands.preview_or_apply(
                db, b, host, body.command, body.preview, receipt
            )

        @api.post("/service-link/session")
        async def start(db: DB, b: Binding, body: Exchange):
            require(body.code is not None, 422)
            return await sessions.local(db, host, b, body.grant, body.code)

        @api.get("/service-view/{grant_ref}")
        async def view(db: DB, b: Binding, grant_ref: UUID):
            return await sessions.local(db, host, b, grant_ref)

        endpoints = (start, view)
    return api, endpoints


async def pending(db, stmt):
    rows = await db.scalars(stmt.order_by(m.Request.opened.desc()).limit(50))
    return [
        dict(
            ref=x.id,
            operator=x.operator,
            purpose=x.purpose,
            state=x.state,
            starts=x.opened,
            ends=x.ends,
        )
        for x in rows
    ]
