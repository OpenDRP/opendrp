"""Explicit composition for a closed installation. Never auto-mounted."""
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from celery import Celery
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError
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
from app.schemas.session_policy import (
    DraftApply, DraftPreview, PolicyTransitionApply, PolicyTransitionPreview, ProviderProfileApply, ProviderProfilePreview,
)
from app.services import access_portal as portal
from app.services.scim import administration as scim
from app.services.access_data import (
    Page, Query as DataQuery, ScopedData, Triage, export_confirmation_target, sensitive_confirmation_target,
)
from app.services.access_management import AccessManagement
from app.services.access_policy import require_policy_admin
from app.services.access_reports import (
    Archive, Capability, Entry, JobStatus, Request as ReportRequest,
    download_confirmation_target, report_confirmation_target,
)
from app.services.session_receipts import AdministrativeEffect, ADMINISTRATIVE_PURPOSES, administrative_target, issue_local_receipt
from app.services.session_policy_drafts import PolicyDrafts
from app.services.session_policy_lifecycle import SessionPolicyLifecycle, confirmation_target as policy_transition_target
from app.services.provider_assurance_admin import ProviderAssuranceAdmin, confirmation_target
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
ReceiptHeader = Annotated[str | None, Header(alias="X-Reauthentication-Receipt", max_length=43)]


async def administrator(db: DB, binding: Binding, user: User = Depends(require_admin)) -> User:
    await lock_active_admin_set(db)
    actor = await require_policy_admin(db, user.id)
    await portal.validate_family(db, actor, binding)
    return actor


Admin = Annotated[User, Depends(administrator)]
Kind = Literal["role", "user_group", "asset_group", "assignment"]
router = APIRouter(prefix="/api/v1/access", tags=["Access"], route_class=PrivateRoute)


@router.get("/me")
async def profile(db: DB, actor: Human, binding: Binding, request: Request, response: Response) -> portal.Profile:
    result = await portal.profile(db, actor, binding)
    if result.administrator and result.mode != "managed" and hasattr(request.app.state, "evidence"):
        response.headers["X-Audit-Evidence"] = "1"
    service = getattr(request.app.state, "mssp", None)
    if service is not None:
        if actor.mf_only:
            response.headers["X-Service-Mode"] = "representative"
            return result
        if service.mode == "provider" or result.administrator:
            response.headers["X-Service-Mode"] = service.mode
    if hasattr(request.app.state, "operations"):
        response.headers["X-Operations"] = "1"
    return result


@router.get("/choices")
async def candidates(db: DB, actor: Admin, binding: Binding) -> portal.Choices:
    return await portal.choices(db, actor, binding)


@router.post("/enrollment")
async def protect(db: DB, actor: Admin, binding: Binding, body: portal.Enrollment, receipt: ReceiptHeader = None) -> dict:
    return await portal.enrollment(db, actor, binding, body, receipt_token=receipt)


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
async def apply(db: DB, actor: Admin, binding: Binding, body: ApplyRequest, request: Request,
                receipt: ReceiptHeader = None) -> dict:
    return await AccessManagement(db).apply(actor, body, ip_address=extract_ip(request),
                                            confirmation=AdministrativeEffect(binding, "access", body, receipt))


@router.post("/page")
async def page(db: DB, binding: Binding, body: DataQuery, receipt: ReceiptHeader = None) -> Page:
    return await ScopedData(db, binding).page(body, receipt_token=receipt)


@router.post("/detail/{item}")
async def detail(db: DB, binding: Binding, item: UUID, body: DataQuery, receipt: ReceiptHeader = None) -> dict:
    return await ScopedData(db, binding).detail(body.dataset, item, sensitive=body.sensitive,
                                                 related=body.related, revision=body.revision,
                                                 receipt_token=receipt)


@router.post("/facets")
async def facets(db: DB, binding: Binding, body: DataQuery, receipt: ReceiptHeader = None) -> dict:
    return await ScopedData(db, binding).facets(body, receipt_token=receipt)


@router.get("/dashboard")
async def dashboard(db: DB, binding: Binding) -> dict:
    return await ScopedData(db, binding).dashboard()


class LocalConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: SecretStr = Field(max_length=256)
    totp_code: SecretStr = Field(min_length=6, max_length=6)


class ExportConfirmation(LocalConfirmation):
    query: DataQuery


class DownloadConfirmation(LocalConfirmation):
    report: UUID


class SensitiveConfirmation(LocalConfirmation):
    operation: Literal["page", "detail", "facets"]
    query: DataQuery
    item: UUID | None = None


class PolicyTransitionConfirmation(LocalConfirmation):
    preview: PolicyTransitionPreview


class ProviderConfirmation(LocalConfirmation):
    preview: ProviderProfilePreview


class ReportConfirmation(LocalConfirmation):
    request: ReportRequest
    revision: int = Field(ge=1)


class ConfirmationResponse(BaseModel):
    receipt: str
    expires_at: datetime


class AdministrativeConfirmation(LocalConfirmation):
    operation: Literal["enrollment", "access", "delegation-limit", "delegation-grant", "review", "identity", "scim"]
    command: dict


def administrative_command(operation: str, payload: dict) -> BaseModel:
    models: dict[str, type[BaseModel]] = {
        "enrollment": portal.Enrollment, "access": ApplyRequest,
        "delegation-limit": dto.Apply, "delegation-grant": dto.Apply,
        "review": ReviewApply, "identity": IdentityApply, "scim": scim.Apply,
    }
    try:
        command = models[operation].model_validate(payload)
    except ValidationError:
        raise HTTPException(422, "invalid_reauthentication_target") from None
    if isinstance(command, portal.Enrollment) and command.preview_digest is None:
        raise HTTPException(422, "invalid_reauthentication_target")
    return command


@router.post("/reauth/administrative")
async def confirm_administrative(db: DB, binding: Binding, body: AdministrativeConfirmation) -> ConfirmationResponse:
    command = administrative_command(body.operation, body.command)
    purpose, _ = ADMINISTRATIVE_PURPOSES[body.operation]
    token, expiry = await issue_local_receipt(
        db, binding, purpose, administrative_target(body.operation, command),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


class LegacyTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: Literal["policy", "identity", "credentials", "grant", "sensitive", "export", "restricted_report"]
    challenge: str = Field(pattern=r"^[0-9a-f]{64}$")


class LegacyConfirmation(LocalConfirmation):
    command: LegacyTarget


@router.post("/reauth/global")
async def confirm_legacy(db: DB, binding: Binding, body: LegacyConfirmation) -> ConfirmationResponse:
    from app.services.legacy_effects import legacy_target

    token, expiry = await issue_local_receipt(
        db, binding, body.command.purpose, legacy_target(body.command.challenge),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


class OidcReauthStart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["global", "enroll", "enrollment", "access", "delegation-limit", "delegation-grant", "review", "identity",
                       "export", "report-submit", "report-download", "sensitive-page", "sensitive-detail", "sensitive-facets"]
    command: dict = Field(default_factory=dict)


class OidcReportTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: ReportRequest
    revision: int = Field(ge=1)


class OidcDownloadTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report: UUID


class OidcSensitiveTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: DataQuery
    item: UUID | None = None


def oidc_confirmation_target(body: OidcReauthStart) -> tuple[str, str | None]:
    operation, payload = body.operation, body.command
    try:
        if operation == "global":
            from app.services.legacy_effects import legacy_target

            target_command = LegacyTarget.model_validate(payload)
            return target_command.purpose, legacy_target(target_command.challenge)
        if operation == "enroll":
            if payload:
                raise HTTPException(422, "invalid_reauthentication_target")
            return "enroll", None
        if operation in ADMINISTRATIVE_PURPOSES:
            command = administrative_command(operation, payload)
            return ADMINISTRATIVE_PURPOSES[operation][0], administrative_target(operation, command)
        if operation == "export":
            return "export", export_confirmation_target(DataQuery.model_validate(payload), "csv")
        if operation == "report-submit":
            report = OidcReportTarget.model_validate(payload)
            return "restricted_report", report_confirmation_target(report.request, report.revision)
        if operation == "report-download":
            download = OidcDownloadTarget.model_validate(payload)
            return "restricted_report", download_confirmation_target(download.report)
        target = OidcSensitiveTarget.model_validate(payload)
        kind = operation.removeprefix("sensitive-")
        if not target.query.sensitive or (kind == "detail") != (target.item is not None):
            raise HTTPException(422, "invalid_reauthentication_target")
        return "sensitive", sensitive_confirmation_target(kind, target.query, target.item)
    except ValidationError:
        raise HTTPException(422, "invalid_reauthentication_target") from None


class OidcReauthComplete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: str = Field(min_length=43, max_length=43)
    code: SecretStr = Field(max_length=4096)
    totp_code: SecretStr | None = Field(default=None, min_length=6, max_length=6)


class OidcEnrollmentComplete(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enrollment: SecretStr = Field(min_length=43, max_length=43)
    totp_code: SecretStr = Field(min_length=6, max_length=6)


@router.post("/reauth/oidc/start")
async def start_oidc_reauthentication(db: DB, binding: Binding, request: Request, body: OidcReauthStart) -> dict:
    from app.api.v1.routers.auth_oidc import _resolve_oidc_redirect_uri
    from app.services import oidc_reauthentication

    purpose, target_hash = oidc_confirmation_target(body)
    return await oidc_reauthentication.start(db, binding, purpose, target_hash, _resolve_oidc_redirect_uri(request))


@router.post("/reauth/oidc/complete")
async def complete_oidc_reauthentication(db: DB, binding: Binding, request: Request, body: OidcReauthComplete) -> dict:
    from app.api.v1.routers.auth_oidc import _resolve_oidc_redirect_uri
    from app.services import oidc_reauthentication

    return await oidc_reauthentication.complete(
        db, binding, body.state, body.code.get_secret_value(),
        body.totp_code.get_secret_value() if body.totp_code else None, _resolve_oidc_redirect_uri(request),
    )


@router.post("/reauth/oidc/enroll")
async def complete_oidc_enrollment(db: DB, binding: Binding, body: OidcEnrollmentComplete) -> dict:
    from app.services import oidc_reauthentication

    return await oidc_reauthentication.finish_enrollment(
        db, binding, body.enrollment.get_secret_value(), body.totp_code.get_secret_value(),
    )


@router.post("/reauth/export")
async def confirm_export(db: DB, binding: Binding, body: ExportConfirmation) -> ConfirmationResponse:
    token, expiry = await issue_local_receipt(
        db, binding, "export", export_confirmation_target(body.query, "csv"),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


@router.post("/reauth/report-download")
async def confirm_download(db: DB, binding: Binding, body: DownloadConfirmation) -> ConfirmationResponse:
    token, expiry = await issue_local_receipt(
        db, binding, "restricted_report", download_confirmation_target(body.report),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


@router.post("/reauth/sensitive")
async def confirm_sensitive(db: DB, binding: Binding, body: SensitiveConfirmation) -> ConfirmationResponse:
    if not body.query.sensitive or (body.operation == "detail") != (body.item is not None):
        raise HTTPException(422, "invalid_reauthentication_target")
    token, expiry = await issue_local_receipt(
        db, binding, "sensitive", sensitive_confirmation_target(body.operation, body.query, body.item),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


@router.get("/session-policies")
async def list_session_policies(db: DB, binding: Binding, actor: Admin) -> dict:
    return await PolicyDrafts(db, binding).listing()


@router.post("/session-policies/preview")
async def preview_session_policy(db: DB, binding: Binding, actor: Admin, body: DraftPreview) -> dict:
    return await PolicyDrafts(db, binding).preview(body)


@router.post("/session-policies/apply")
async def apply_session_policy_draft(db: DB, binding: Binding, actor: Admin, body: DraftApply) -> dict:
    return await PolicyDrafts(db, binding).apply(body)


@router.post("/session-policies/transition/preview")
async def preview_policy_transition(db: DB, binding: Binding, actor: Admin, body: PolicyTransitionPreview) -> dict:
    return await SessionPolicyLifecycle(db, binding).preview(body)


@router.post("/session-policies/transition/apply")
async def apply_policy_transition(db: DB, binding: Binding, actor: Admin, body: PolicyTransitionApply,
                                  receipt: ReceiptHeader = None) -> dict:
    return await SessionPolicyLifecycle(db, binding).apply(body, receipt)


@router.post("/reauth/policy-transition")
async def confirm_policy_transition(db: DB, binding: Binding, actor: Admin,
                                    body: PolicyTransitionConfirmation) -> ConfirmationResponse:
    token, expiry = await issue_local_receipt(
        db, binding, "policy", policy_transition_target(body.preview),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


@router.get("/session-policies/provider")
async def provider_assurance_status(db: DB, binding: Binding, actor: Admin) -> dict:
    return await ProviderAssuranceAdmin(db, binding).status()


@router.post("/session-policies/provider/preview")
async def preview_provider_assurance(db: DB, binding: Binding, actor: Admin, body: ProviderProfilePreview) -> dict:
    return await ProviderAssuranceAdmin(db, binding).preview(body)


@router.post("/session-policies/provider/apply")
async def apply_provider_assurance(db: DB, binding: Binding, actor: Admin, body: ProviderProfileApply,
                                   receipt: ReceiptHeader = None) -> dict:
    return await ProviderAssuranceAdmin(db, binding).apply(body, receipt)


@router.post("/reauth/provider-assurance")
async def confirm_provider_assurance(db: DB, binding: Binding, actor: Admin,
                                     body: ProviderConfirmation) -> ConfirmationResponse:
    if not actor.local_recovery_ready or binding.method != "password":
        raise ForbiddenException("access_recovery_admin_required")
    # The administrator obtains a new preview after the proof-generation
    # change; stale previews remain invalid.
    token, expiry = await issue_local_receipt(
        db, binding, "identity", confirmation_target(body.preview),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


@router.post("/reauth/report-submit")
async def confirm_report(db: DB, binding: Binding, body: ReportConfirmation) -> ConfirmationResponse:
    token, expiry = await issue_local_receipt(
        db, binding, "restricted_report", report_confirmation_target(body.request, body.revision),
        body.password.get_secret_value(), body.totp_code.get_secret_value(),
    )
    return ConfirmationResponse(receipt=token, expires_at=expiry)


@router.post("/export", responses={200: {"content": {"text/csv": {}}}}, response_class=Response)
async def export_csv(db: DB, binding: Binding, body: DataQuery, receipt: ReceiptHeader = None) -> Response:
    return Response(await ScopedData(db, binding).export(body, output="csv", receipt_token=receipt),
                    media_type="text/csv")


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
                 revision: int = Query(ge=1), receipt: ReceiptHeader = None) -> UUID:
    rid = await Archive(db).submit(binding, body, revision=revision, receipt_token=receipt)
    try:
        await run_in_threadpool(dispatch, request.app.state.access_queue, rid)
    except Exception:
        # A send can succeed without an acknowledgement. Never create a
        # second artifact here. Operators reconcile the committed UUID.
        raise HTTPException(503, "access_dispatch_uncertain") from None
    return rid


@router.get("/reports/{item}/pdf", responses={200: {"content": {"application/pdf": {}}}}, response_class=Response)
async def download(db: DB, binding: Binding, item: UUID, receipt: ReceiptHeader = None) -> Response:
    data = await Archive(db).download(binding, item, receipt_token=receipt)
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
    from app.api.v1.routers.provisioning import router as provisioning_router, separate_connections

    directory = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    separate_connections(app, directory)
    directory.include_router(provisioning_router)
    app.mount("/scim", directory, name="provisioning")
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
async def apply_limit(db: DB, binding: Binding, actor: Admin, body: dto.Apply, receipt: ReceiptHeader = None) -> dict:
    return await Delegation(db, binding).decide(body, local=True, receipt_token=receipt)


@router.post("/delegation/grants/preview")
async def preview_grant(db: DB, binding: Binding, body: dto.Preview) -> dict:
    return await Delegation(db, binding).decide(body, local=False)


@router.post("/delegation/grants/apply")
async def apply_grant(db: DB, binding: Binding, body: dto.Apply, receipt: ReceiptHeader = None) -> dict:
    return await Delegation(db, binding).decide(body, local=False, receipt_token=receipt)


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
async def review_apply(db: DB, binding: Binding, actor: Admin, body: ReviewApply, receipt: ReceiptHeader = None) -> dict:
    return await Reviews(db, binding).decide(body, receipt_token=receipt)


@router.get("/identity")
async def external_identity(db: DB, binding: Binding, actor: Admin) -> dict:
    return await IdentityAdministration(db, binding).listing()


@router.post("/identity/preview")
async def external_identity_preview(db: DB, binding: Binding, actor: Admin, body: IdentityPreview) -> dict:
    return await IdentityAdministration(db, binding).preview(body)


@router.post("/identity/apply")
async def external_identity_apply(db: DB, binding: Binding, actor: Admin, body: IdentityApply, receipt: ReceiptHeader = None) -> dict:
    return await IdentityAdministration(db, binding).apply(body, receipt_token=receipt)

@router.get("/scim")
async def scim_view(db: DB,binding: Binding,actor: Admin,source: UUID | None=None,
                    offset: int=Query(0,ge=0,le=100000)) -> dict:
    return await scim.Administration(db,binding).listing(source,offset)


@router.post("/scim/preview")
async def scim_preview(db: DB,binding: Binding,actor: Admin,body: scim.Command) -> dict:
    try:
        return await scim.Administration(db,binding).preview(body)
    except scim.Error as exc:
        raise HTTPException(exc.status,"scim_unavailable") from None


@router.post("/scim/apply")
async def scim_apply(db: DB,binding: Binding,actor: Admin,body: scim.Apply,receipt: ReceiptHeader=None) -> dict:
    try:
        return await scim.Administration(db,binding).apply(body,receipt)
    except scim.Error as exc:
        raise HTTPException(exc.status,"scim_unavailable") from None
