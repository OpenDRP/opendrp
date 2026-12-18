"""Single-host operator actions. The API never accepts a catalog or credential."""
from sqlalchemy import select

from app import addons
from app.core.audit import AuditLogger
from app.core.config import settings
from app.models import Connector, Job
from app.services.connector_credentials import ConnectorCredentials
from app.services.connector_service import ConnectorService


async def load(db, *, lock=False, slug=addons.PACKAGE):
    if slug not in addons.INSTALLABLE:
        raise addons.Refused("Unknown or unavailable provider")
    stmt = select(Connector).where(Connector.name == addons.NAMES[slug])
    return (await db.execute(stmt.with_for_update() if lock else stmt)).scalar_one_or_none()


async def snapshot(db, conn, *, local=False, slug=addons.PACKAGE):
    if conn is None:
        return addons.describe(None, None, slug=slug)
    slug = addons.OWNERS[conn.name]
    account = await ConnectorService(db)._provider_account(conn)
    job = (await db.execute(select(Job).where(
        Job.connector_id == conn.id
    ).order_by(Job.created_at.desc()).limit(1))).scalar_one_or_none()
    result = addons.describe(conn, account, job, slug=slug, stale_seconds=settings.CONNECTOR_HEALTH_STALE_AFTER_SECONDS)
    if local:
        result["account"] = slug if slug in addons.FEEDS else str(account.id) if account else None
        result["enabled"] = conn.is_enabled
    return result


async def change(db, action, data, *, actor=None, ip=None):
    svc = ConnectorService(db)
    credentials = ConnectorCredentials(db)
    slug = data.get("package", addons.PACKAGE)
    conn = await load(db, lock=True, slug=slug)
    if slug in addons.FEEDS:
        if conn is None:
            if action in ("disable", "remove"):
                return {"ok": True}
            if action != "select":
                raise addons.Refused("Select the package first")
            conn = Connector(name=addons.NAMES[slug], connector_type="threat_feeds", status="disabled",
                             default_job_type="threat_feeds." + slug.replace("-", "_"))
            db.add(conn)
            await db.flush()
        elif conn.connector_type != "threat_feeds" or conn.provider:
            raise addons.Refused("Feed identity conflict")
    elif conn is None or conn.provider != slug or conn.connector_type != "breaches":
        raise addons.Refused("HIBP registry entry unavailable")
    state = conn.addon or {}
    token = None
    if action in ("select", "remove", "disable"):
        if action == "select":
            record = addons.validate(data["entry"])
            if record["package"] != slug:
                raise addons.Refused("Package identity mismatch")
            if reason := addons.policy_error(record):
                raise addons.Refused(reason)
            state = {"entry": data["entry"], "usage": state.get("usage")}
        elif action == "remove":
            state = {"removed": True, "usage": state.get("usage")}
        else:
            state = {**state, "disabled": True}
        await svc.set_status(conn.id, "disabled", commit=False)
        await credentials.revoke(conn, commit=False)
    else:
        if not state.get("entry") or conn.is_enabled:
            raise addons.Refused("Install or disable this package first")
        record = addons.validate(state["entry"])
        identity = addons.fingerprint(record)
        if data.get("fingerprint") != identity:
            raise addons.Refused("Selection changed. Review the current record")
        if reason := addons.policy_error(record):
            raise addons.Refused(reason)
        if action == "consent":
            state = {**state, "consent": identity}
        elif action == "withdraw":
            state = {**state, "consent": None}
        elif action == "verify":
            candidate = {**state, "grant": data["grant"]}
            reason = addons.blocker({**candidate, "consent": identity}, await svc._provider_account(conn))
            if reason:
                raise addons.Refused(reason)
            state = candidate
        elif action == "activate":
            if reason := addons.blocker(state, await svc._provider_account(conn)):
                raise addons.Refused(reason)
            if data.get("grant") != state.get("grant"):
                raise addons.Refused("Verification changed")
            state = {**state, "disabled": False}
            conn.readiness = conn.last_seen_at = conn.last_error = None
            token, _ = await credentials.issue(conn, commit=False)
            await svc.set_status(conn.id, "enabled", commit=False)
        else:
            raise addons.Refused("Unknown action")
    conn.addon = state
    await AuditLogger.emit(
        db, action="addon." + action, ip_address=ip, user_id=actor,
        details={"package": slug, "version": (state.get("entry") or {}).get("version")},
        require_persistence=True, commit=False,
    )
    await db.commit()
    return {"token": token} if token else {"ok": True}
