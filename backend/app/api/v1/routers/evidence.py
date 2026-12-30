"""Attach only to an explicitly composed, isolated Access application."""

from uuid import UUID

from fastapi import APIRouter, FastAPI, HTTPException, Response
from pydantic import ValidationError

from app.api.v1.routers.access import Admin, Binding, DB, PrivateRoute, ReceiptHeader
from app.core.config import settings
from app.services.evidence import control as c


class Query(c.Strict):
    ref: UUID
    cursor: UUID | None = None


def attach_evidence(app: FastAPI, runtime: c.Runtime) -> None:
    if (
        settings.APP_ENV not in ("integration", "test")
        or not hasattr(app.state, "access_queue")
        or hasattr(app.state, "evidence")
    ):
        raise RuntimeError("isolated access composition required")
    app.state.evidence = runtime
    app.include_router(_routes(runtime))
    app.openapi_schema = None


def _routes(runtime: c.Runtime) -> APIRouter:
    router = APIRouter(
        prefix="/api/v1/audit/evidence",
        route_class=PrivateRoute,
        tags=["Audit evidence"],
    )

    @router.get("/status")
    async def status(db: DB, binding: Binding, actor: Admin) -> dict:
        return await c.status(db, binding, runtime)

    @router.post("/queries")
    async def page(db: DB, binding: Binding, actor: Admin, body: Query) -> dict:
        return await c.page(db, binding, runtime, body.ref, body.cursor)

    def register(path: str, expected: str) -> None:
        base = "/" + path

        async def preview(
            db: DB, binding: Binding, actor: Admin, body: c.Command
        ) -> dict:
            target = {
                "case": "cases",
                "query": "queries",
                "reconcile": "reconciliation",
                "segment": "segments",
                "download": "downloads",
                "revoke": "revocations",
            }.get(body.kind, "controls")
            c.check(target == path, 422)
            return await c.preview(db, binding, runtime, body)

        async def apply(
            db: DB,
            binding: Binding,
            actor: Admin,
            body: c.Apply,
            receipt: ReceiptHeader = None,
        ):
            try:
                result = await c.apply(
                    db, binding, runtime, body, receipt, expected=expected
                )
            except (ValidationError, ValueError):
                raise HTTPException(409, "invalid_evidence") from None
            if isinstance(result, bytes):
                return Response(
                    result,
                    media_type="application/zip",
                    headers={
                        "Content-Disposition": 'attachment; filename="evidence.zip"',
                        "X-Content-Type-Options": "nosniff",
                    },
                )
            return result

        router.add_api_route(
            base + "/preview", preview, methods=["POST"], name="preview_" + path
        )
        router.add_api_route(
            base + "/apply",
            apply,
            methods=["POST"],
            name="apply_" + path,
            status_code=202 if expected == "case" else 200,
        )

    for path, kind in [
        ("cases", "case"),
        ("queries", "query"),
        ("controls", "control"),
        ("reconciliation", "reconcile"),
        ("segments", "segment"),
        ("downloads", "download"),
        ("revocations", "revoke"),
    ]:
        register(path, kind)
    return router
