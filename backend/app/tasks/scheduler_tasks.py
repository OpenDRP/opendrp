"""User-configurable scan scheduling.

A single lightweight beat entry runs every minute, reads the per-module
schedules from ``system_settings`` (cached briefly), and enqueues the module
scans when the current UTC time matches. A Redis dedup guard prevents
double-firing within the same minute (e.g. after a beat restart).
"""

import os
import secrets
from pathlib import Path
import asyncio
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone

import structlog

from app.core.celery_app import async_task, celery_app
from app.core.config import maintenance_window, settings
from app.services.collection_health import collection_issue, in_maintenance, last_due, schedule_matches, scheduler_sample

log = structlog.get_logger()

# Maps schedule settings to the connector module they trigger. Each module
# fans out to every *enabled* connector of that type (core+connector arch).
MODULE_TASKS = {
    "schedule_phishing": [("connector_type", "phishing")],
    "schedule_breaches": [("connector_type", "breaches")],
    "schedule_dns_security": [("connector_type", "dns")],
    "schedule_exposure": [("connector_type", "exposure")],
}

_schedule_cache: dict = {"data": None, "ts": 0.0}
_SCHEDULE_TTL = 60.0
_dedup_token: ContextVar[str | None] = ContextVar(
    "scheduler_dedup_token", default=None
)


def _redis_dedup_key(module: str, now: datetime) -> str:
    return f"sched:{module}:{now.strftime('%Y%m%d%H%M')}"


def _acquire_dedup(module: str, now: datetime) -> str | None:
    """Acquire the per-minute guard and return its ownership token."""
    import redis as redis_lib

    from app.core.config import settings as core_settings

    client = None
    try:
        client = redis_lib.Redis.from_url(core_settings.REDIS_URL, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
        key = _redis_dedup_key(module, now)
        token = secrets.token_urlsafe(24)
        # SET with NX: only the first caller within this minute wins.
        acquired = client.set(key, token, nx=True, ex=900)
        return token if acquired else None
    except Exception as exc:
        # Fail closed when Redis is unavailable: do not dispatch a scan without
        # deduplication, because a beat restart or a second replica could
        # enqueue duplicate work. The next beat tick retries acquisition.
        log.warning("schedule_dedup_unavailable", error=str(exc)[:200])
        return None
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _try_acquire_dedup(module: str, now: datetime) -> bool:
    """Set a per-minute guard in Redis; returns False if already fired."""
    token = _acquire_dedup(module, now)
    _dedup_token.set(token)
    return token is not None


def _acquire_with_token(module: str, now: datetime) -> tuple[bool, str | None]:
    _dedup_token.set(None)
    acquired = _try_acquire_dedup(module, now)
    return acquired, _dedup_token.get()


def _release_dedup(module: str, now: datetime, token: str | None = None) -> None:
    """Release a guard only when this scheduler still owns it.

    The compare-and-delete Lua operation prevents a delayed enqueue failure
    from deleting a newer replica's lock after the original TTL expired.
    """
    import redis as redis_lib

    from app.core.config import settings as core_settings

    client = None
    try:
        client = redis_lib.Redis.from_url(core_settings.REDIS_URL, decode_responses=True, socket_connect_timeout=2, socket_timeout=2)
        key = _redis_dedup_key(module, now)
        if token is None:
            log.warning("schedule_dedup_release_without_token", module=module)
            return
        client.eval(
            "if redis.call('get', KEYS[1]) == ARGV[1] then "
            "return redis.call('del', KEYS[1]) else return 0 end",
            1,
            key,
            token,
        )
    except Exception as exc:
        log.warning("schedule_dedup_release_failed", error=str(exc)[:200])
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


async def _load_schedules() -> dict:
    import time

    now_ts = time.monotonic()
    if _schedule_cache["data"] is not None and now_ts - _schedule_cache["ts"] < _SCHEDULE_TTL:
        return _schedule_cache["data"]

    from sqlalchemy import select

    from app.core.database import AsyncSessionLocal
    from app.models.settings import SystemSettings

    async with AsyncSessionLocal() as db:
        row = (await db.execute(select(SystemSettings).limit(1))).scalar_one_or_none()
        from app.models import Module
        modules = set((await db.execute(select(Module.id).where(Module.enabled.is_(True)))).scalars().all())
        schedules = {module_id: spec for module_id, spec in (row.schedules or {}).items() if module_id in modules} if row else {}
        data: dict = {
            "schedule_phishing": dict(row.schedule_phishing) if row and row.schedule_phishing else None,
            "schedule_breaches": dict(row.schedule_breaches) if row and row.schedule_breaches else None,
            "schedule_dns_security": dict(row.schedule_dns_security) if row and row.schedule_dns_security else None,
            "schedule_exposure": dict(row.schedule_exposure) if row and row.schedule_exposure else None,
            "schedules": schedules,
        }
        for field, tasks in MODULE_TASKS.items():
            if tasks[0][1] not in modules:
                data[field] = None
        data["enabled_modules"] = modules
        for module_id in modules - {"phishing", "breaches", "dns", "exposure"}:
            schedules.setdefault(module_id, None)
        for module_id, spec in schedules.items():
            data[f"schedule_module:{module_id}"] = spec
    _schedule_cache["data"] = data
    _schedule_cache["ts"] = now_ts
    return data


async def _recover_stale_connector_jobs() -> int:
    """Reap expired connector job leases even when no connector is polling."""
    try:
        from app.core.database import AsyncSessionLocal
        from app.services.connector_service import ConnectorService

        async with AsyncSessionLocal() as db:
            recovered = await ConnectorService(db).recover_expired_jobs()
            if recovered:
                await db.commit()
                log.warning("stale_connector_jobs_recovered", count=recovered)
            return int(recovered or 0)
    except Exception as exc:
        log.warning("stale_connector_jobs_recovery_failed", err=str(exc)[:200])
        return 0


def _acquire_self_monitoring_cooldown(issue_key: str, ttl_seconds: int) -> bool:
    """Per-issue Redis NX cooldown so self-monitoring alerts do not flood."""
    import redis as redis_lib

    from app.core.config import settings as core_settings

    client = None
    try:
        client = redis_lib.Redis.from_url(
            core_settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        return bool(client.set(f"selfmon:{issue_key}", "1", nx=True, ex=max(60, int(ttl_seconds))))
    except Exception:
        return True
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _release_self_monitoring_cooldown(issue_key: str) -> None:
    """Release a cooldown key when notification delivery failed on all channels."""
    import redis as redis_lib

    from app.core.config import settings as core_settings

    client = None
    try:
        client = redis_lib.Redis.from_url(
            core_settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        client.delete(f"selfmon:{issue_key}")
    except Exception:
        pass
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def backup_issue(directory, now: datetime, interval: int, required: bool) -> tuple[str, str] | None:
    """Cheap metadata check. Full archive hashes are checked by restore verification."""
    import re

    try:
        pointer = directory / "latest.id"
        limit = interval + 7200
        if pointer.is_file():
            stamp = pointer.read_text(encoding="ascii").strip()
            if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-v1", stamp):
                raise ValueError("backup id")
            manifest = directory / f"opendrp-{stamp}.manifest"
            fields = dict(line.split("=", 1) for line in manifest.read_text(encoding="ascii").splitlines())
            if fields["id"] != stamp or not fields["revision"] or not fields["version"]:
                raise ValueError("wrong backup id")
            for key, filename in (("database", f"opendrp-{stamp}.dump"), ("reports", f"reports-{stamp}.tgz")):
                size, digest = fields[key].split()
                if not re.fullmatch("[a-f0-9]{64}", digest) or int(size) <= 0 or (directory / filename).stat().st_size != int(size):
                    raise ValueError("incomplete backup")
            when = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ-v1").replace(tzinfo=timezone.utc)
        elif required:
            marker = directory / ".monitor-start"
            age = now.timestamp() - (marker if marker.exists() else directory).stat().st_mtime
            if age > limit or any(directory.glob("opendrp-*.dump")):
                return "backup_missing", "No committed backup set. Check the first backup, its manifest and latest.id."
            return None
        else:
            latest = max((p.stat().st_mtime for p in directory.glob("opendrp-*.dump")), default=None)
            if latest is None:
                return None
            when = datetime.fromtimestamp(latest, tz=timezone.utc)
        age = (now - when).total_seconds()
        if age > limit:
            return "backup_stale", f"Latest PostgreSQL backup is {age / 3600:.1f} hours old. Check backup scheduling."
        if age < -300:
            raise ValueError("future backup")
    except (OSError, KeyError, ValueError):
        return "backup_incomplete", "Backup metadata or a required component is unreadable or incomplete."
    return None


def _record_tick() -> None:
    """Use the worker's read-only backup mount. The API has no dump access."""
    now = datetime.now(timezone.utc)
    mode = os.environ.get("BACKUP_MONITOR_MODE", "auto")
    directory = Path(os.environ.get("BACKUP_MONITOR_DIR", "/backups"))
    backup = -1
    try:
        if mode != "external" and (mode == "local" or directory.is_dir()):
            problem = backup_issue(directory, now, int(os.environ.get("BACKUP_INTERVAL_SEC", "86400")), mode == "local")
            if problem:
                backup = 0
            elif (directory / "latest.id").is_file():
                backup = 1
    except (OSError, ValueError):
        backup = 0
    scheduler_sample((int(now.timestamp()), backup))


def _reported_issues(update: tuple[set[str], set[str]] | None = None) -> set[str]:
    """Persist only acknowledged issue identifiers across worker restarts."""
    import redis as redis_lib
    from app.core.config import settings

    key = "selfmon:reported"
    try:
        with redis_lib.Redis.from_url(settings.REDIS_URL, decode_responses=True,
                                      socket_connect_timeout=1, socket_timeout=1) as client:
            if update is None:
                return set(client.smembers(key))
            added, cleared = update
            with client.pipeline() as pipe:
                if added:
                    pipe.sadd(key, *added)
                if cleared:
                    pipe.srem(key, *cleared)
                    pipe.delete(*(f"selfmon:{item}" for item in cleared))
                pipe.expire(key, 30 * 86400)
                pipe.execute()
    except redis_lib.RedisError:
        log.warning("self_monitoring_state_unavailable")
    return set()


@celery_app.task(name="check_platform_health_alerts", ignore_result=True)
@async_task
async def check_platform_health_alerts_task(self=None, _now: datetime | None = None) -> dict:
    """Proactively alert SMB admins when the platform itself degrades."""
    from sqlalchemy import select

    from app.core.config import settings as core_settings
    from app.core.database import AsyncSessionLocal
    from app.models.alert_delivery import AlertDelivery, AlertDeliveryStatus
    from app.models.connector import Connector, ConnectorStatus
    from app.models.source_account import SourceAccount
    from app.services.alert_service import AlertService

    if not core_settings.SELF_MONITORING_ALERTS_ENABLED:
        return {"status": "disabled", "issues": []}

    now = _now or datetime.now(timezone.utc)
    stale_seconds = int(getattr(core_settings, "CONNECTOR_HEALTH_STALE_AFTER_SECONDS", 300) or 300)
    schedules = await _load_schedules()
    specs = {tasks[0][1]: schedules.get(key) for key, tasks in MODULE_TASKS.items()}
    specs.update(schedules.get("schedules") or {})
    window = maintenance_window(core_settings.COLLECTION_MAINTENANCE_UTC)
    paused = in_maintenance(now, window)
    due = {module: last_due(spec, now, core_settings.COLLECTION_GRACE_MINUTES, window)
           for module, spec in specs.items() if spec}
    stuck_cutoff = now - timedelta(minutes=10)
    recent_fail_cutoff = now - timedelta(hours=1)
    issues: list[tuple[str, str]] = []

    async with AsyncSessionLocal() as db:
        enabled_modules = schedules.get("enabled_modules")
        connectors = (await db.scalars(select(Connector))).all()
        enabled = [conn for conn in connectors if conn.status == ConnectorStatus.ENABLED
                   and (enabled_modules is None or conn.connector_type in enabled_modules)]
        for conn in enabled:
            if paused:
                continue
            problem = collection_issue(conn, now, stale_seconds, due)
            if problem:
                issues.append(problem)

        bad_accounts = (
            await db.execute(
                select(SourceAccount).where(
                    SourceAccount.access_state.in_(("invalid_credentials", "credits_exhausted")),
                )
            )
        ).scalars().all()
        for acc in bad_accounts:
            # Do not nag about an account whose only consumers are disabled.
            # Keep reporting unbound account errors during provisioning.
            bound = [c for c in connectors if c.source_account_id == acc.id or (
                not c.source_account_id and c.provider == acc.source_id and (c.quota_group or "default") == acc.name
            )]
            if bound and not any(c in enabled for c in bound):
                continue
            issues.append(
                (
                    f"source_account:{acc.source_id}:{acc.id}:{acc.access_state}",
                    f"Provider account '{acc.name}' ({acc.source_id}) is failing with '{acc.access_state}'.",
                )
            )

        stuck_deliveries = (
            await db.execute(
                select(AlertDelivery).where(
                    AlertDelivery.status == AlertDeliveryStatus.delivering,
                    AlertDelivery.updated_at < stuck_cutoff,
                )
            )
        ).scalars().all()
        if stuck_deliveries:
            issues.append(
                (
                    "alert_delivery_stuck",
                    f"{len(stuck_deliveries)} alert delivery item(s) have been stuck in 'delivering' for over 10 minutes.",
                )
            )

        ambiguous_deliveries = (
            await db.execute(
                select(AlertDelivery).where(
                    AlertDelivery.status == AlertDeliveryStatus.ambiguous,
                )
            )
        ).scalars().all()
        if ambiguous_deliveries:
            issues.append(
                (
                    "alert_delivery_ambiguous",
                    f"{len(ambiguous_deliveries)} alert delivery item(s) are in 'ambiguous' state and require operator review in Settings.",
                )
            )

        failed_deliveries = (
            await db.execute(
                select(AlertDelivery).where(
                    AlertDelivery.status == AlertDeliveryStatus.failed,
                    AlertDelivery.updated_at >= recent_fail_cutoff,
                )
            )
        ).scalars().all()
        if len(failed_deliveries) >= 3:
            issues.append(
                (
                    "alert_delivery_failed_spike",
                    f"{len(failed_deliveries)} alert delivery item(s) permanently failed in the last hour.",
                )
            )

        # Disk-space guard on the report store (or root filesystem fallback).
        import shutil

        disk_target = Path(core_settings.REPORTS_STORE_DIR)
        if not disk_target.exists():
            disk_target = Path("/")
        try:
            usage = shutil.disk_usage(disk_target)
            if usage.total > 0:
                free_pct = (usage.free / usage.total) * 100.0
                free_gb = usage.free / (1024**3)
                if free_pct < 15.0 or usage.free < 2 * (1024**3):
                    issues.append(
                        (
                            "disk_space_low",
                            f"Low free disk space on '{disk_target}': {free_gb:.2f} GiB free ({free_pct:.1f}% remaining). Run `docker image prune -f` or expand storage.",
                        )
                    )
        except OSError:
            pass

        mode = os.environ.get("BACKUP_MONITOR_MODE", "auto")
        directory = Path(os.environ.get("BACKUP_MONITOR_DIR", "/backups"))
        if mode != "external" and (mode == "local" or directory.is_dir()):
            problem = await asyncio.to_thread(
                backup_issue, directory, now, int(os.environ.get("BACKUP_INTERVAL_SEC", "86400")), mode == "local"
            )
            if problem:
                issues.append(problem)

        fresh_issues: list[str] = []
        fresh_keys: list[str] = []
        cooldown = int(core_settings.SELF_MONITORING_COOLDOWN_SECONDS)
        for key, message in issues:
            if await asyncio.to_thread(_acquire_self_monitoring_cooldown, key, cooldown):
                fresh_issues.append(message)
                fresh_keys.append(key)

        reported = await asyncio.to_thread(_reported_issues)
        cleared = reported.difference(key for key, _ in issues)
        if paused:
            # Muting collection is not evidence of recovery.
            cleared = {key for key in cleared if not key.startswith(
                ("collection_overdue:", "connector_offline:", "first_heartbeat:")
            )}
        fresh_issues.extend(f"Resolved or disabled: {key}" for key in sorted(cleared))
        notified = {"email": False, "telegram": False, "webhook": False}
        if fresh_issues:
            body = "OpenDRP detected platform health issue(s) requiring attention:\n\n" + "\n".join(
                f"- {msg}" for msg in fresh_issues
            )
            notified = await AlertService(db).send_system_notification(
                subject=f"[OpenDRP] Platform health alert ({len(fresh_issues)} issue(s))",
                body=body,
                category="platform_health",
                event="opendrp.platform_health",
            )
            if not any(notified.values()):
                for key in fresh_keys:
                    await asyncio.to_thread(_release_self_monitoring_cooldown, key)
            else:
                await asyncio.to_thread(_reported_issues, (set(fresh_keys), cleared))
            log.warning("platform_health_alert_sent", count=len(fresh_issues), notified=notified)

    return {"status": "checked", "issues": [m for _, m in issues], "alerted": fresh_issues, "notified": notified}


@celery_app.task(name="check_takedown_liveness", ignore_result=True)
@async_task
async def check_takedown_liveness_task(self=None) -> dict:
    """Verify whether open phishing takedowns have stopped resolving in DNS."""
    from app.core.database import AsyncSessionLocal
    from app.services.takedown_service import check_open_takedown_liveness

    async with AsyncSessionLocal() as db:
        result = await check_open_takedown_liveness(db)
    if result.get("resolved"):
        log.info("takedown_liveness_resolved", **result)
    return result


@celery_app.task(name="refresh_scan_schedules", ignore_result=True)
@async_task
async def refresh_scan_schedules_task(self=None, _now: datetime | None = None) -> dict:
    # _now is injectable for tests; production always uses real UTC time.
    now = _now or datetime.now(timezone.utc)
    await _recover_stale_connector_jobs()
    schedules = await _load_schedules()
    fired: list[str] = []
    scheduled_modules = list(MODULE_TASKS.items())
    dynamic = schedules.get("schedules") or {}
    if isinstance(dynamic, dict):
        for module_id, spec in dynamic.items():
            module_key = f"schedule_module:{module_id}"
            scheduled_modules.append((module_key, [("connector_type", str(module_id))]))
            schedules[module_key] = spec
    occurrences = [(module, tasks, now.replace(second=0, microsecond=0) - timedelta(minutes=delay)) for module, tasks in scheduled_modules for delay in range(10)]
    window = maintenance_window(settings.COLLECTION_MAINTENANCE_UTC)
    for module, tasks, occurrence in occurrences:
        if in_maintenance(now, window) or in_maintenance(occurrence, window):
            continue
        spec = schedules.get(module)
        if not spec or not schedule_matches(spec, occurrence):
            continue
        if module.startswith("schedule_module:") and schedules.get("schedules", {}).get(module.removeprefix("schedule_module:")) is None:
            continue
        _dedup_token.set(None)
        acquired, token = await asyncio.to_thread(_acquire_with_token, module, occurrence)
        if not acquired:
            log.info("schedule_already_fired", module=module, at=now.isoformat())
            continue
        connector_type = tasks[0][1]
        jobs: list = []
        try:
            from app.core.database import AsyncSessionLocal
            from app.services.connector_service import ConnectorService

            async with AsyncSessionLocal() as db:
                result = await ConnectorService(db).enqueue_ready_sources(
                    connector_type=connector_type,
                    created_by=None,
                    title=f"Scheduled {connector_type} scan",
                    params={"trigger": "scheduled", "scheduled_at": occurrence.isoformat()},
                )
                jobs = result["job_ids"]
                if not jobs:
                    await asyncio.to_thread(_release_dedup, module, occurrence, token)
                from app.core.audit import AuditLogger

                await AuditLogger.emit(
                    db,
                    action="source.scan.queued",
                    ip_address="internal:celery-beat",
                    user_id=None,
                    details={
                        "connector_type": connector_type,
                        "job_ids": jobs,
                        "sources": result["sources"],
                        "scheduled_at": occurrence.isoformat(),
                    },
                )
            fired.extend(f"{connector_type}:{job_id}" for job_id in jobs)
        except Exception as e:
            # The lock only means dispatch was attempted. If enqueue failed
            # before returning jobs, release it so a later beat tick can retry.
            # Once jobs were created, retain the lock even if a later audit
            # operation fails; releasing it would permit duplicate dispatch.
            if not jobs:
                await asyncio.to_thread(_release_dedup, module, occurrence, token)
            log.error("schedule_enqueue_failed", module=module, err=str(e)[:200])
        log.info("scheduled_scan_fired", module=module, tasks=fired)
    await asyncio.to_thread(_record_tick)
    return {"fired": fired, "checked_at": now.isoformat()}
