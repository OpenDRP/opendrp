"""UTC collection deadlines shared by the scheduler and health checks."""
import os
from datetime import datetime, timedelta, timezone

import redis
from app.core.config import settings

Window = tuple[datetime, datetime] | None


def in_maintenance(when: datetime, window: Window) -> bool:
    return window is not None and window[0] <= when < window[1]


def schedule_matches(spec: dict, now: datetime) -> bool:
    """True when ``now`` matches the schedule spec.

    Spec: {"days": [0-6] (0=Sunday, cron-style), "hour": 0-23, "minute": 0-59} in UTC.
    """
    if not isinstance(spec, dict):
        return False
    days = spec.get("days")
    if not isinstance(days, list) or not days:
        return False
    raw_hour = spec.get("hour")
    raw_minute = spec.get("minute")
    if raw_hour is None or raw_minute is None:
        return False
    try:
        hour = int(raw_hour)
        minute = int(raw_minute)
    except (TypeError, ValueError):
        return False
    try:
        normalized_days = [int(day) for day in days]
    except (TypeError, ValueError):
        return False
    if any(day < 0 or day > 6 for day in normalized_days):
        return False
    # Python: Monday=0..Sunday=6 -> cron-style: Sunday=0..Saturday=6.
    cron_dow = (now.weekday() + 1) % 7
    return cron_dow in normalized_days and now.hour == hour and now.minute == minute


def last_due(spec: dict, now: datetime, grace_minutes: int, window: Window = None) -> datetime | None:
    """Latest weekly occurrence whose delivery allowance has elapsed (UTC)."""
    cutoff = now - timedelta(minutes=grace_minutes)
    try:
        minute = cutoff.replace(hour=int(spec["hour"]), minute=int(spec["minute"]), second=0, microsecond=0)
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    # A one-day break can remove the last weekly occurrence.
    for days in range(15):
        candidate = minute - timedelta(days=days)
        if candidate <= cutoff and schedule_matches(spec, candidate) and not in_maintenance(candidate, window):
            return candidate
    return None


def collection_issue(conn, now: datetime, stale_seconds: int, due: dict) -> tuple[str, str] | None:
    def utc(value):
        return value.replace(tzinfo=timezone.utc) if value and not value.tzinfo else value

    seen = utc(conn.last_seen_at)
    start = utc(conn.token_created_at)
    cutoff = now - timedelta(seconds=stale_seconds)
    if seen is None:
        if start and start < cutoff:
            return f"first_heartbeat:{conn.name}", f"Connector '{conn.name}' has never reported a heartbeat."
        return None
    if seen < cutoff:
        return f"connector_offline:{conn.name}", f"Connector '{conn.name}' has not reported a heartbeat since {seen.isoformat()}."
    expected = due.get(conn.connector_type)
    success = utc(conn.last_success_at)
    if start and expected and start <= expected and (not success or success < expected):
        return (f"collection_overdue:{conn.name}",
                f"Connector '{conn.name}' has no successful collection since {expected.isoformat()}. Review Jobs and retry this source.")
    return None


_TICK_KEY = "selfmon:schedule_tick"


def scheduler_sample(update: tuple[int, int] | None = None) -> tuple[int, int] | None:
    """Share a beat-to-worker completion timestamp and the backup check.

    Monitoring must not block dispatch. The fallback marks the observation as
    unavailable instead of turning a broker error into evidence of success.
    """
    if os.environ.get("TESTING") == "1" or os.environ.get("APP_ENV") == "test":
        return None
    try:
        with redis.Redis.from_url(settings.REDIS_URL, decode_responses=True,
                                  socket_connect_timeout=1, socket_timeout=1) as client:
            if update is not None:
                client.set(_TICK_KEY, f"{update[0]}:{update[1]}", ex=86400)
                return update
            value = client.get(_TICK_KEY)
            if not isinstance(value, str):
                return None
            timestamp, backup = map(int, value.split(":"))
            if timestamp > 0 and backup in {-1, 0, 1}:
                return timestamp, backup
    except (redis.RedisError, ValueError, OSError):
        return None
    return None
