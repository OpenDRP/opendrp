"""Explicit composition for a closed installation. Never auto-mounted."""
from typing import Annotated, Literal
from uuid import UUID, uuid4

from celery import Celery
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.routing import APIRoute
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app.api.deps import extract_ip, get_db, require_admin, require_self_service
from app.core.audit import AuditPersistenceError
from app.core.config import settings
from app.core.exceptions import ForbiddenException
from app.licensing.verifier import LicenseError
from app.models.user import User
from app.schemas import delegation as dto
from app.services.delegation import Delegation
from app.services.access_reviews import Reviews
from app.services.identity_admin import IdentityAdministration, IdentityApply, IdentityPreview
from app.schemas.access_reviews import ReviewApply, ReviewPreview
from app.schemas.access import ApplyRequest, PreviewRequest
from app.services import access_portal as portal
from app.services.access_data import Page, Query as DataQuery, ScopedData, Triage
from app.services.access_management import AccessManagement
from app.services.access_policy import require_policy_admin
from app.services.access_reports import Archive, Capability, Entry, JobStatus, Request as ReportRequest
from app.services.access_sessions import SessionBinding
from app.services.admin_invariants import lock_active_admin_set
from app.tasks.access_reports import dispatch


class PrivateRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                result = await original(request)
            except (AuditPersistenceError, LicenseError, SQLAlchemyError):
                raise HTTPException(503, "access_policy_unavailable") from None
            result.headers["Cache-Control"] = "private, no-store"
            return result

        return handle


DB = Annotated[AsyncSession, Depends(get_db)]
Human = Annotated[User, Depends(require_self_service)]


async def session(request: Request, actor: Human) -> SessionBinding:
    binding = getattr(request.state, "access_session", None)
    if settings.DEMO_MODE or not isinstance(binding, SessionBinding) or binding.user_id != actor.id:
        raise ForbiddenException("access_session_inactive")
    return binding


Binding = Annotated[SessionBinding, Depends(session)]


async def administrator(db: DB, binding: Binding, user: User = Depends(require_admin)) -> User:
    await lock_active_admin_set(db)
    actor = await require_policy_admin(db, user.id)
    await portal.validate_family(db, actor, binding)
    return actor


Admin = Annotated[User, Depends(administrator)]
Kind = Literal["role", "user_group", "asset_group", "assignment"]
router = APIRouter(prefix="/api/v1/access", tags=["Access"], route_class=PrivateRoute)


@router.get("/me")
async def profile(db: DB, actor: Human, binding: Binding) -> portal.Profile:
    return await portal.profile(db, actor, binding)


@router.get("/choices")
async def candidates(db: DB, actor: Admin, binding: Binding) -> portal.Choices:
    return await portal.choices(db, actor, binding)


@router.post("/enrollment")
async def protect(db: DB, actor: Admin, binding: Binding, body: portal.Enrollment) -> dict:
    return await portal.enrollment(db, actor, binding, body)


@router.get("/actions")
async def actions(db: DB, actor: Admin) -> list[dict]:
    return await AccessManagement(db).actions(actor)


@router.get("/objects/{kind}")
async def objects(db: DB, actor: Admin, kind: Kind, offset: int = Query(0, ge=0)) -> dict:
    return await AccessManagement(db).list_objects(actor, kind, offset=offset)


@router.get("/effective/{subject}")
async def effective(db: DB, actor: Admin, subject: UUID) -> dict:
    return await AccessManagement(db).effective(actor, subject)


@router.post("/preview")
async def preview(db: DB, actor: Admin, body: PreviewRequest) -> dict:
    if getattr(body.change, "create", False):
        body = body.model_copy(update={"change": body.change.model_copy(update={"id": uuid4()})})
    return await AccessManagement(db).preview(actor, body)


@router.post("/apply")
async def apply(db: DB, actor: Admin, body: ApplyRequest, request: Request) -> dict:
    return await AccessManagement(db).apply(actor, body, ip_address=extract_ip(request))


@router.post("/page")
async def page(db: DB, binding: Binding, body: DataQuery) -> Page:
    return await ScopedData(db, binding).page(body)


@router.post("/detail/{item}")
async def detail(db: DB, binding: Binding, item: UUID, body: DataQuery) -> dict:
    return await ScopedData(db, binding).detail(body.dataset, item, sensitive=body.sensitive,
                                                 related=body.related, revision=body.revision)


@router.post("/facets")
async def facets(db: DB, binding: Binding, body: DataQuery) -> dict:
    return await ScopedData(db, binding).facets(body)


@router.get("/dashboard")
async def dashboard(db: DB, binding: Binding) -> dict:
    return await ScopedData(db, binding).dashboard()


@router.post("/export", responses={200: {"content": {"text/csv": {}}}}, response_class=Response)
async def export_csv(db: DB, binding: Binding, body: DataQuery) -> Response:
    return Response(await ScopedData(db, binding).export(body, output="csv"), media_type="text/csv")


@router.post("/triage")
async def triage(db: DB, binding: Binding, body: Triage) -> int:
    return await ScopedData(db, binding).triage(body)


@router.get("/reports/capabilities")
async def capabilities(db: DB, binding: Binding) -> list[Capability]:
    return await Archive(db).capabilities(binding)


@router.get("/reports/jobs")
async def jobs(db: DB, binding: Binding) -> list[JobStatus]:
    return await Archive(db).jobs(binding)


@router.get("/reports")
async def entries(db: DB, binding: Binding) -> list[Entry]:
    return await Archive(db).entries(binding)


@router.get("/reports/{item}")
async def entry(db: DB, binding: Binding, item: UUID) -> Entry:
    return await Archive(db).detail(binding, item)


@router.post("/reports", status_code=202)
async def submit(db: DB, binding: Binding, request: Request, body: ReportRequest,
                 revision: int = Query(ge=1)) -> UUID:
    rid = await Archive(db).submit(binding, body, revision=revision)
    try:
        await run_in_threadpool(dispatch, request.app.state.access_queue, rid)
    except Exception:
        # A send can succeed without an acknowledgement. Never create a
        # second artifact here. Operators reconcile the committed UUID.
        raise HTTPException(503, "access_dispatch_uncertain") from None
    return rid


@router.get("/reports/{item}/pdf", responses={200: {"content": {"application/pdf": {}}}}, response_class=Response)
async def download(db: DB, binding: Binding, item: UUID) -> Response:
    data = await Archive(db).download(binding, item)
    return Response(data, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="restricted-{item}.pdf"',
        "X-Content-Type-Options": "nosniff",
    })


@router.delete("/reports/{item}", status_code=204)
async def remove(db: DB, binding: Binding, item: UUID, actor: Admin) -> Response:
    await Archive(db).remove(binding, item)
    return Response(status_code=204)


def attach_access(app: FastAPI, producer: Celery) -> None:
    """A dedicated integration entry point must supply its own broker."""
    if settings.APP_ENV not in ("test", "integration") or hasattr(app.state, "access_queue"):
        raise RuntimeError("Access composition requires an isolated application")
    app.state.access_queue = producer
    app.include_router(router)
    app.openapi_schema = None


@router.get("/delegation/limits")
async def limits(db: DB, binding: Binding, actor: Admin, offset: int = Query(0, ge=0, le=100000),
                 history: bool = False) -> dict:
    return await Delegation(db, binding).listing("history" if history else "limits", offset=offset)


@router.get("/delegation/me")
async def own_limits(db: DB, binding: Binding, offset: int = Query(0, ge=0, le=100000)) -> dict:
    return await Delegation(db, binding).listing("me", offset=offset)


@router.get("/delegation/candidates")
async def eligible(db: DB, binding: Binding, limit_id: UUID, offset: int = Query(0, ge=0, le=1000)) -> dict:
    return await Delegation(db, binding).listing("candidates", limit_id=limit_id, offset=offset)


@router.get("/delegation/issued")
async def issued(db: DB, binding: Binding, offset: int = Query(0, ge=0, le=100000)) -> dict:
    return await Delegation(db, binding).listing("issued", offset=offset)


@router.post("/delegation/limits/preview")
async def preview_limit(db: DB, binding: Binding, actor: Admin, body: dto.Preview) -> dict:
    return await Delegation(db, binding).decide(body, local=True)


@router.post("/delegation/limits/apply")
async def apply_limit(db: DB, binding: Binding, actor: Admin, body: dto.Apply) -> dict:
    return await Delegation(db, binding).decide(body, local=True)


@router.post("/delegation/grants/preview")
async def preview_grant(db: DB, binding: Binding, body: dto.Preview) -> dict:
    return await Delegation(db, binding).decide(body, local=False)


@router.post("/delegation/grants/apply")
async def apply_grant(db: DB, binding: Binding, body: dto.Apply) -> dict:
    return await Delegation(db, binding).decide(body, local=False)


@router.get("/reviews")
async def reviews(db: DB, binding: Binding, actor: Admin, offset: int = Query(0, ge=0, le=100000)) -> dict:
    return await Reviews(db, binding).listing(offset)


@router.get("/reviews/options")
async def review_options(db: DB, binding: Binding, actor: Admin, kind: Literal["assignment", "grant", "limit"],
                         offset: int = Query(0, ge=0, le=100000)) -> dict:
    return await Reviews(db, binding).options(kind, offset)


@router.post("/reviews/preview")
async def review_preview(db: DB, binding: Binding, actor: Admin, body: ReviewPreview) -> dict:
    return await Reviews(db, binding).decide(body)


@router.post("/reviews/apply")
async def review_apply(db: DB, binding: Binding, actor: Admin, body: ReviewApply) -> dict:
    return await Reviews(db, binding).decide(body)


@router.get("/identity")
async def external_identity(db: DB, binding: Binding, actor: Admin) -> dict:
    return await IdentityAdministration(db, binding).listing()


@router.post("/identity/preview")
async def external_identity_preview(db: DB, binding: Binding, actor: Admin, body: IdentityPreview) -> dict:
    return await IdentityAdministration(db, binding).preview(body)


@router.post("/identity/apply")
async def external_identity_apply(db: DB, binding: Binding, actor: Admin, body: IdentityApply) -> dict:
    return await IdentityAdministration(db, binding).apply(body)
