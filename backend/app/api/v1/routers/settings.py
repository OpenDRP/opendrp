from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import extract_ip, get_db, require_admin
from app.core.audit import AuditLogger
from app.core.config import settings as core_settings
from app.core.safe_errors import sanitize_external_error
from app.schemas.settings import (
    AlertPolicyResponse,
    SystemSettingsResponse,
    SystemSettingsUpdate,
    TestEmailRequest,
    TestEmailResponse,
    RuntimeConfigurationResponse,
    TelegramValidationResponse,
    TestTelegramRequest,
    TestTelegramResponse,
    TestWebhookRequest,
    TestWebhookResponse,
)
from app.services.alert_policy import resolve_alert_policy
from app.services.settings_service import (
    SettingsService,
    settings_audit_changes,
    settings_audit_snapshot,
)

router = APIRouter(prefix="/settings", tags=["System Settings"])


@router.get("", response_model=SystemSettingsResponse)
async def get_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    settings = await SettingsService(db).get_singleton()
    return settings


@router.get("/runtime", response_model=RuntimeConfigurationResponse)
async def get_runtime_configuration(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """Expose safe, applied container configuration for operator diagnostics.

    Secrets and raw connection URLs are intentionally absent. This endpoint
    answers the common self-host question "did the recreated container receive
    my setting?" without turning the Settings page into a secret disclosure.
    """
    return {
        "app_env": core_settings.APP_ENV,
        "version": core_settings.OPENDRP_VERSION or "development",
        "database_pool": {
            "size": core_settings.DB_POOL_SIZE,
            "max_overflow": core_settings.DB_MAX_OVERFLOW,
            "pool_timeout_seconds": core_settings.DB_POOL_TIMEOUT_SECONDS,
        },
        "timeouts": {
            "statement_ms": core_settings.DB_STATEMENT_TIMEOUT_MS,
            "command_seconds": core_settings.DB_COMMAND_TIMEOUT_SECONDS,
            "outbound_dns_seconds": core_settings.OUTBOUND_DNS_TIMEOUT_SECONDS,
        },
        "resource_limits_source": "docker-compose.yml",
    }


@router.get("/alert-policy", response_model=AlertPolicyResponse)
async def get_alert_policy(
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """The alert budget in force, resolved from the saved row and the environment.

    Deliberately un-audited: it is a derived read of configuration the Settings
    page has just fetched (and ``GET /settings`` is the audited row), so an audit
    row here would double the log of every page visit without saying anything new.
    """
    return AlertPolicyResponse.model_validate(await resolve_alert_policy(db))


@router.put("", response_model=SystemSettingsResponse)
async def update_settings(
    request: Request,
    data: SystemSettingsUpdate,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    service = SettingsService(db)
    s = await service.get_singleton()
    # Snapshotted before the service mutates the row in place, and compared with
    # the row as it will be saved: the difference is what the trail records, with
    # both ends of each transition. The submitted payload is not a change set —
    # the page sends the whole form back on every save, and a job that names every
    # field claims a change that did not happen (the defect AUD-029 was).
    before = settings_audit_snapshot(s)
    result = await service.update_settings(s, data, commit=False)
    changes = settings_audit_changes(before, settings_audit_snapshot(result))
    await AuditLogger.emit(
        db,
        action="settings.update",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={
            "updated_fields": sorted(changes),
            "changes": changes,
            "version": result.version,
        },
        require_persistence=True,
        commit=False,
    )
    await db.commit()
    return result


@router.post("/test-email", status_code=200, response_model=TestEmailResponse)
async def send_test_email(
    request: Request,
    req: TestEmailRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    service = SettingsService(db)
    s = await service.get_singleton()
    try:
        result = await service.send_test_email(s, req.to)
    except Exception as e:
        await AuditLogger.emit(
            db,
            action="settings.test_email_failed",
            ip_address=extract_ip(request),
            user_id=user.id,
            details={
                "to": req.to,
                "error": sanitize_external_error(e, limit=300),
            },
        )
        raise
    await AuditLogger.emit(
        db,
        action="settings.test_email_sent",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={"to": req.to},
    )
    return result


@router.post("/validate-telegram", status_code=200, response_model=TelegramValidationResponse)
async def validate_telegram(
    request: Request,
    req: TestTelegramRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    from app.services.alert_service import AlertService

    s = await SettingsService(db).get_singleton()
    try:
        result = await AlertService(db, user_id=user.id, ip_address=extract_ip(request)).validate_telegram_chats(s, req.chat_id)
    except Exception as e:
        await AuditLogger.emit(
            db,
            action="settings.telegram.validate_failed",
            ip_address=extract_ip(request),
            user_id=user.id,
            details={"chat_id": req.chat_id, "error": type(e).__name__},
        )
        raise
    await db.commit()
    return result


@router.post("/test-telegram", status_code=200, response_model=TestTelegramResponse)
async def send_test_telegram(
    request: Request,
    req: TestTelegramRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    from app.services.alert_service import AlertService

    s = await SettingsService(db).get_singleton()
    try:
        result = await AlertService(db, user_id=user.id, ip_address=extract_ip(request)).send_test_telegram(s, req.chat_id)
    except Exception as e:
        await AuditLogger.emit(
            db,
            action="settings.test_telegram_failed",
            ip_address=extract_ip(request),
            user_id=user.id,
            details={"chat_id": req.chat_id, "error": sanitize_external_error(e, limit=300)},
        )
        raise
    await AuditLogger.emit(
        db,
        action="settings.test_telegram_sent",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={"sent": result.get("sent"), "total": result.get("total")},
    )
    await db.commit()
    return result


@router.post("/test-webhook", status_code=200, response_model=TestWebhookResponse)
async def send_test_webhook(
    request: Request,
    req: TestWebhookRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    from app.services.alert_service import AlertService

    s = await SettingsService(db).get_singleton()
    try:
        result = await AlertService(
            db, user_id=user.id, ip_address=extract_ip(request)
        ).send_test_webhook(s, url_override=req.url, format_override=req.format)
    except Exception as e:
        await AuditLogger.emit(
            db,
            action="settings.test_webhook_failed",
            ip_address=extract_ip(request),
            user_id=user.id,
            details={"format": req.format or s.webhook_format, "error": sanitize_external_error(e, limit=300)},
        )
        raise
    await AuditLogger.emit(
        db,
        action="settings.test_webhook_sent",
        ip_address=extract_ip(request),
        user_id=user.id,
        details={"format": result.get("format"), "signed": result.get("signed")},
    )
    await db.commit()
    return result
