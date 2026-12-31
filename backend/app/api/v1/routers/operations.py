"""Explicit, isolated composition. No route is installed on the production application."""

from typing import Annotated
from uuid import UUID
from fastapi import APIRouter, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select, func, text, tuple_
from sqlalchemy.exc import IntegrityError
from app.api.v1.routers.access import DB, Binding, ReceiptHeader, PrivateRoute
from app.core.access import decide_legacy, legacy_subject
from app.core.permissions import Capability
from app.core.config import settings
from app.core import database
from app.models.evidence import now
from app.models.operations import Incident, Scope, Cycle, Task, Fact, Command, Policy
from app.models.user import User
from app.services.access_management import _digest
from app.services.operations import commands, service, reporting
from app.services.operations.dto import (
    Query,
    Change,
    Declare,
    Plan,
    Apply,
    Target,
    require,
)
from app.services.operations.security import open_gate, event
from app.services.operations.signals import visible, signals
from app.services.operations.workflow import clock
from app.core.session_policy import utc


class OperationsRoute(PrivateRoute):
    def get_route_handler(self):
        dispatch = super().get_route_handler()

        async def handle(request: Request):
            try:
                if request.method == "POST":
                    size = 0
                    parts = []
                    async for chunk in request.stream():
                        size += len(chunk)
                        require(size <= 65536, 413)
                        parts.append(chunk)
                    request._body = b"".join(parts)
                response = await dispatch(request)
            except (IntegrityError, RequestValidationError, HTTPException) as exc:
                code = (
                    exc.status_code
                    if isinstance(exc, HTTPException)
                    else 422
                    if isinstance(exc, RequestValidationError)
                    else 409
                )
                binding = getattr(request.state, "access_session", None)
                if binding:
                    async with database.AsyncSessionLocal() as db:
                        await event(
                            db,
                            "conflict" if code in (409, 412) else "denied",
                            binding.user_id,
                            binding.family_id,
                        )
                        await db.commit()
                response = JSONResponse(
                    status_code=code, content={"detail": "operations_unavailable"}
                )
            response.headers["Cache-Control"] = "private, no-store"
            response.headers["Referrer-Policy"] = "no-referrer"
            return response

        return handle


Key = Annotated[UUID, Header(alias="Idempotency-Key")]
Match = Annotated[str | None, Header(alias="If-Match")]


def check_match(match, version):
    require(match, 428)
    require(match == f'"{version}"', 412)


def item(i, c, at):
    return dict(
        **service.reference(i),
        priority=i.priority,
        team=i.team,
        owner=i.owner,
        review=i.review,
        overdue=bool(c.next_due and utc(c.next_due) < at),
        due=c.next_due,
        archived=i.archived,
        orphan=i.orphan,
        opened=c.opened,
        risk_until=i.risk_until,
    ) | {"phase": reporting.phase(i, at)}


async def audit_read(g, target, operation):
    if settings.AUDIT_LOG_READS:
        await event(
            g.db, "view", g.actor.id, target, operation=operation,
            revision=g.policy.revision, family_id=str(g.binding.family_id),
            installation_id=str(g.rt.installation),
        )


def cursor(g, q, uid, version):
    return f"{uid}." + _digest(
        [
            "operations",
            g.context(),
            q.model_dump(mode="json", exclude={"cursor"}),
            str(uid),
            version,
        ]
    )


def attach_operations(app: FastAPI):
    if (
        settings.APP_ENV not in ("test", "integration")
        or not hasattr(app.state, "access_queue")
        or not hasattr(app.state, "evidence")
        or hasattr(app.state, "operations")
    ):
        raise RuntimeError("isolated access and evidence composition required")
    rt = app.state.evidence
    router = _routes(rt)
    app.state.operations = rt
    app.include_router(router)
    app.openapi_schema = None


def _routes(rt):
    router = APIRouter(
        prefix="/api/v1/operations", route_class=OperationsRoute, tags=["Operations"]
    )

    @router.get("/status")
    async def status(db: DB, b: Binding):
        g = await open_gate(db, b, rt, safety=True)
        from app.models.evidence import Scope as Evidence
        from app.models.operations import Intent, Link, Inbox

        evidence = await db.get(Evidence, 1)
        frozen = g.state.frozen or evidence is None or evidence.frozen
        admin = (
            g.actor.role == "admin"
            and b.method == "password"
            and decide_legacy(legacy_subject(g.actor), Capability.ADMINISTER).allowed
        )
        health = None
        if admin:
            failed = list(
                await db.scalars(
                    select(Intent.id)
                    .where(Intent.epoch == rt.epoch, Intent.status == "failed")
                    .order_by(Intent.due, Intent.id)
                    .limit(25)
                )
            )
            backlog, oldest = (
                await db.execute(
                    select(func.count(), func.min(Intent.due)).where(
                        Intent.epoch == rt.epoch,
                        Intent.status.in_(["ready", "leased"]),
                        Intent.due <= now(),
                    )
                )
            ).one()
            health = dict(
                backlog=backlog,
                oldest=oldest,
                failures=failed,
                frozen=frozen,
                gaps=await db.scalar(
                    select(func.count()).select_from(Link).where(Link.missing)
                ),
                last_success=await db.scalar(
                    select(func.max(Inbox.at))
                    .join(Intent, Intent.id == Inbox.intent)
                    .where(Intent.epoch == rt.epoch)
                ),
            )
        result = dict(
            health=health,
            available=g.core and not frozen,
            sla=g.sla,
            revision=g.policy.revision,
            version=g.state.revision,
            authority=_digest([g.context(), frozen, g.core, g.sla]),
            expires=min(g.deadlines),
            actions=sorted(
                k for k in g.rights
                if not frozen and (g.core or k == "read") and g.assets(k)
            ),
            admin=admin,
            now=now(),
        )
        await g.finish()
        return result

    @router.post("/signals")
    async def candidates(db: DB, b: Binding, body: Query):
        g = await open_gate(db, b, rt)
        require(body.kind, 422)
        records = await signals(g, body.kind, limit=body.size, asset=body.asset)
        await g.finish()
        return dict(items=[entry[0] for entry in records.values()])

    @router.post("/queries")
    @router.post("/queue")
    async def listing(db: DB, b: Binding, body: Query, request: Request):
        queue = request.url.path.endswith("/queue")
        actions = ("read", "work", "coordinate") if queue else (
            ("read", "work") if body.mine else ("read",)
        )
        g = await open_gate(db, b, rt, read=True, actions=actions)
        at = now()
        from app.services.operations.read_window import lookup

        window = await lookup(g, body, "queue" if queue else "registry", at)
        if window and window.hit is not None:
            await audit_read(g, rt.installation, "queue" if queue else "list")
            await g.finish()
            return window.hit
        stmt = reporting.query(g, body, at, queue=queue)
        if db.get_bind().dialect.name == "postgresql":
            # Optional, frequently absent keys in the closed-world projection
            # otherwise cause a full identities scan per source row. Limit the
            # planner preference to this transaction, never to the shared pool.
            await db.execute(text("SET LOCAL enable_nestloop = off"))
        if body.cursor:
            total = await db.scalar(select(func.count()).select_from(stmt.subquery()))
            try:
                uid = UUID(body.cursor.partition(".")[0])
            except ValueError:
                raise HTTPException(409) from None
            row = (await db.execute(stmt.where(Incident.id == uid))).first()
            if row is None:
                raise HTTPException(409)
            require(cursor(g, body, uid, row[0].version) == body.cursor)
            stmt = stmt.where(
                tuple_(Incident.created, Incident.id) < tuple_(row[0].created, uid)
            )
        # Keep wide descriptions and JSON outside the window spool. Fetch
        # only rows from the authorized page, in that same database snapshot.
        extra = () if body.cursor else (func.count().over().label("visible_total"),)
        order = (Incident.created.desc(), Incident.id.desc())
        page = (
            stmt.with_only_columns(
                Incident.id.label("case_id"), Cycle.id.label("cycle_id"), *extra
            )
            .order_by(*order)
            .limit(body.size + 1)
            .subquery()
        )
        page_rows = (
            select(Incident, Cycle)
            .select_from(page)
            .join(Incident, Incident.id == page.c.case_id)
            .join(Cycle, Cycle.id == page.c.cycle_id)
        )
        if not body.cursor:
            page_rows = page_rows.add_columns(page.c.visible_total)
        rows = (await db.execute(page_rows.order_by(*order))).all()
        if not body.cursor:
            total = rows[0]._mapping["visible_total"] if rows else 0
        data = [(row[0], row[1]) for row in rows]
        last = data[body.size - 1][0] if len(data) > body.size else None
        result = dict(
            items=[item(i, c, at) for i, c in data[: body.size]],
            total=total,
            cursor=cursor(g, body, last.id, last.version) if last else None,
        )
        await audit_read(g, rt.installation, "queue" if queue else "list")
        if window:
            await window.retain(g, result)
        await g.finish()
        return result

    @router.get("/incidents/{id}")
    async def detail(
        db: DB, b: Binding, id: UUID, response: Response, include_timeline: bool = False
    ):
        g = await open_gate(db, b, rt, read=True, load_teams=False, incident=id)
        # The permit lookup is already restricted to this incident. Read
        # historical keys in the very snapshot that verifies every source.
        keys_query = select(Scope.asset).where(Scope.incident == id)
        pg = db.get_bind().dialect.name == "postgresql"
        extra = (keys_query.with_only_columns(func.array_agg(Scope.asset)).scalar_subquery(),) if pg else ()
        row = (
            await db.execute(
                select(Incident, Cycle, *extra)
                .join(Cycle, Cycle.incident == Incident.id)
                .where(Incident.id == id, Cycle.ordinal == Incident.ordinal, visible(g))
            )
        ).first()
        if row is None:
            raise HTTPException(404)
        i, c = row[:2]
        keys = set(row[2]) if pg else set(await db.scalars(keys_query))
        scope, links, delta = await service.latest(g, i, c, "read", keys=keys)
        tasks = await db.scalars(
            select(Task).where(Task.cycle == c.id).order_by(Task.id)
        )
        result = dict(
            **item(i, c, now()),
            outcome=c.outcome,
            impact=i.impact,
            urgency=i.urgency,
            changed=bool(delta),
            clocks=clock(c, now()),
            signals=[
                dict(kind=link.kind, id=link.source, version=link.version)
                for link in links
            ],
            actions=sorted(
                k for k in g.rights
                if (g.core or k == "read") and scope <= g.assets(k)
            ),
            proposal=i.proposal,
            tasks=[
                dict(
                    id=t.id,
                    version=t.version,
                    code=t.code,
                    status=t.status,
                    due=t.due,
                    parent=t.parent,
                    required=t.required,
                )
                for t in tasks
            ],
        )
        if include_timeline:
            # Bound the first history page to the authorized incident version.
            # Both disclosures are audited in the same transaction.
            result["timeline"] = await history_page(
                g, i, scope, Query(size=50, code=None, cursor=None)
            )
        await audit_read(g, id, "detail")
        response.headers["ETag"] = f'"{i.version}"'
        await g.finish()
        return result

    @router.post("/incidents/{id}/timeline")
    async def timeline(db: DB, b: Binding, id: UUID, body: Query):
        g = await open_gate(db, b, rt, read=True, load_teams=False, incident=id)
        keys_query = select(Scope.asset).where(Scope.incident == id)
        if db.get_bind().dialect.name == "postgresql":
            projected = keys_query.with_only_columns(func.array_agg(Scope.asset))
            row = (
                await db.execute(
                    select(Incident, projected.scalar_subquery()).where(
                        Incident.id == id, visible(g)
                    )
                )
            ).first()
            if row is None or not row[1]:
                raise HTTPException(404)
            i, scope = row[0], set(row[1])
        else:
            scope = set(await db.scalars(keys_query))
            i = await db.scalar(
                select(Incident).where(Incident.id == id, visible(g, within=scope))
            )
            if i is None:
                raise HTTPException(404)
        result = await history_page(g, i, scope, body)
        await g.finish()
        return result

    async def history_page(g, i, scope, body):
        db, b, id = g.db, g.binding, i.id
        stmt = select(Fact).where(Fact.incident == id, Fact.seq <= i.version)
        if body.cursor:
            tail = body.cursor.partition(".")[0]
            require(
                tail.isdecimal()
                and len(tail) < 19
                and cursor(g, body, tail, [str(id), i.version]) == body.cursor
            )
            stmt = stmt.where(Fact.seq < int(tail))
        facts = list(
            await db.scalars(stmt.order_by(Fact.seq.desc()).limit(body.size + 1))
        )
        reveal = scope <= g.assets("sensitive")
        if reveal:
            from app.models.session_policy import FamilyAssurance
            from app.services.session_receipts import selected_operations

            reveal = not selected_operations(
                await db.get(FamilyAssurance, b.family_id), frozenset({"sensitive"})
            )
        data = [
            dict(
                seq=f.seq,
                kind=f.kind,
                decision=f.decision,
                at=f.at,
                note=f.note if reveal else None,
            )
            for f in facts[: body.size]
        ]
        if reveal:
            await event(
                db, "view", b.user_id, id, revision=g.policy.revision,
                digest=_digest([g.context(), str(id), i.version, sorted(map(str, scope))]),
                family_id=str(b.family_id), installation_id=str(rt.installation),
            )
        else:
            await audit_read(g, id, "timeline")
        nxt = (
            cursor(g, body, str(data[-1]["seq"]), [str(id), i.version])
            if len(facts) > body.size
            else None
        )
        return dict(items=data, cursor=nxt)

    @router.post("/incidents", status_code=201)
    async def declare(db: DB, b: Binding, body: Declare, key: Key):
        g = await open_gate(db, b, rt)
        return await service.once(
            g,
            key,
            ["declare", body.model_dump(mode="json")],
            lambda: service.declare(g, body),
            "create",
        )

    @router.post("/incidents/{id}/commands")
    @router.post("/incidents/{id}/tasks", status_code=201)
    @router.post("/incidents/{id}/tasks/{task}/commands")
    async def command(
        db: DB,
        b: Binding,
        id: UUID,
        body: Change,
        key: Key,
        request: Request,
        match: Match = None,
    ):
        check_match(match, body.version)
        g = await open_gate(db, b, rt)
        task = request.path_params.get("task")
        if task:
            try:
                task = UUID(task)
            except ValueError:
                raise HTTPException(422) from None
        creating = request.url.path.endswith("/tasks")
        return await service.once(
            g,
            key,
            [str(id), str(task), creating, body.model_dump(mode="json")],
            lambda: service.change(g, id, body, key, task, creating),
            "coordinate" if body.kind in ("new_observation", "escalate") else "work",
        )

    @router.post("/metrics")
    @router.post("/reports")
    async def metrics(db: DB, b: Binding, body: Query):
        g = await open_gate(db, b, rt)
        require(g.assets("metrics"), 403)
        data = await reporting.metrics(g, body)
        await event(
            db, "metrics", b.user_id, rt.installation, revision=g.policy.revision
        )
        await g.finish()
        return data

    @router.get("/policies")
    async def policies(db: DB, b: Binding):
        g = await open_gate(db, b, rt, control=True)
        items = [
            dict(version=p.version, effective=p.effective, levels=p.levels)
            for p in await db.scalars(
                select(Policy).order_by(Policy.version.desc()).limit(100)
            )
        ]
        await g.finish()
        return dict(items=items)

    @router.post("/assignees")
    async def assignees(db: DB, b: Binding, body: Target):
        g = await open_gate(db, b, rt)
        ((i, c),) = await service.rows(g, [body], "coordinate")
        from app.models.access import AccessUserGroupMember as Member
        from app.services.operations.security import rights

        keys = set(await db.scalars(select(Scope.asset).where(Scope.incident == i.id)))
        users = await db.scalars(
            select(User)
            .join(Member, Member.user_id == User.id)
            .where(Member.group_id == i.team, User.is_active)
            .limit(100)
        )
        people = []
        for user in users:
            grants = await rights(g, user, True)
            if keys <= grants.get("read", set()) & grants.get("work", set()):
                people.append(user.id)
        await g.finish()
        return dict(items=people)

    def register(name):
        async def preview(db: DB, b: Binding, body: Plan, key: Key):
            g = await open_gate(
                db,
                b,
                rt,
                control=body.kind in commands.ADMIN,
                safety=body.kind in service.SAFETY,
            )
            return await commands.preview(g, body, key, name)

        async def apply(
            db: DB, b: Binding, body: Apply, key: Key, receipt: ReceiptHeader = None
        ):
            row = await db.get(Command, body.ref)
            if row is None:
                raise HTTPException(404)
            require(row.actor == b.user_id and row.payload, 404)
            kind = row.payload["kind"]
            g = await open_gate(
                db,
                b,
                rt,
                control=kind in commands.ADMIN,
                safety=kind in service.SAFETY,
            )
            result = await commands.apply(g, body, receipt, key, name)
            if isinstance(result, bytes):
                return Response(
                    result,
                    media_type="text/csv",
                    headers={
                        "Content-Disposition": 'attachment; filename="incidents.csv"',
                        "X-Content-Type-Options": "nosniff",
                    },
                )
            return result

        for step, fn in [("preview", preview), ("apply", apply)]:
            router.add_api_route(
                "/" + name + "/" + step,
                fn,
                methods=["POST"],
                name="operations_" + name + "_" + step,
            )

    for name in (
        "assignments",
        "links",
        "priorities",
        "decisions",
        "cycles",
        "policies",
        "access",
        "batches",
        "exports",
        "recovery",
    ):
        register(name)
    return router
