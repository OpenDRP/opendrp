"""Telegram Read-Only Channel Reader connector (Plan 048 / Wave 2 / batch-10).

Connects via an operator-supplied Telethon ``StringSession`` (BYO-Session) and
periodically reads **only** explicitly allowlisted broadcast channels or
supergroups that the analyst joined manually.

Hard safety invariants:
1. **Read-only**: never joins channels, never sends messages, never clicks links.
2. **Hard DM block**: refuses ``User`` / personal DM entities unconditionally;
   only ``Channel`` / ``Chat`` entities pass ``is_allowed_channel_entity``.
3. **Never downloads attachments**: inspects only message text/captions and
   attached ``document.file_name`` metadata.
4. **Checkpointing**: tracks per-channel ``last_message_id`` (``min_id``) so
   each message is evaluated at most once.
5. **FloodWait handling**: catches ``FloodWaitError`` cleanly and aborts the
   remaining channels in the current run with bounded status reporting.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

import structlog

from opendrp_connector import ConnectorBase
from opendrp_connector.base import DEFAULT_SUBMIT_BATCH

log = structlog.get_logger()

_CHECKPOINT_FILE = Path(
    os.environ.get(
        "TELEGRAM_INTEL_CHECKPOINT_FILE",
        str(Path(tempfile.gettempdir()) / "telegram_intel_checkpoints.json"),
    )
)
_MAX_MESSAGES_PER_CHANNEL = int(os.environ.get("TELEGRAM_INTEL_MAX_MESSAGES", "200"))
_MAX_EXCERPT_LEN = 500
_MIN_KEYWORD_LEN = 4
_MIN_BRAND_LEN = 3


def parse_channel_allowlist(raw: str | None) -> list[str | int]:
    """Parse comma-separated channel usernames or numeric IDs."""
    if not raw:
        return []
    out: list[str | int] = []
    seen: set[str] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        key = token.lower()
        if key in seen:
            continue
        seen.add(key)
        if token.lstrip("-").isdigit():
            out.append(int(token))
        else:
            out.append(token.lstrip("@"))
    return out


def is_allowed_channel_entity(entity: Any) -> bool:
    """Allow only Channel / Supergroup / Group Chat entities; hard-reject DMs/Users."""
    if entity is None:
        return False
    cls_name = type(entity).__name__
    if cls_name == "User" or getattr(entity, "bot", None) is not None or getattr(entity, "phone", None) is not None:
        return False
    if cls_name in ("Channel", "Chat"):
        return True
    if bool(getattr(entity, "broadcast", False)) or bool(getattr(entity, "megagroup", False)):
        return True
    return False


def extract_document_filename(message: Any) -> str | None:
    """Read attached document filename metadata without ever downloading media."""
    doc = getattr(message, "document", None)
    if doc is None:
        return None
    for attr in getattr(doc, "attributes", None) or []:
        fname = getattr(attr, "file_name", None)
        if isinstance(fname, str) and fname.strip():
            return fname.strip()[:255]
    return None


def _word_boundary_match(term: str, haystack: str) -> bool:
    pattern = re.compile(rf"(?i)(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])")
    return bool(pattern.search(haystack))


def match_telegram_message(
    *,
    channel_label: str,
    channel_username: str | None,
    message_id: int,
    text: str | None,
    filename: str | None,
    domains: list[str],
    emails: list[str],
    brand_names: list[str],
    keywords: list[str],
) -> dict[str, Any] | None:
    """Evaluate one Telegram message's text + attachment filename against assets."""
    body = (text or "").strip()
    fname = (filename or "").strip()
    haystack = f"{body}\n{fname}".strip()
    if not haystack:
        return None

    matched_asset: str | None = None
    matched_kind = "mention"

    for email in emails:
        val = email.strip()
        if val and _word_boundary_match(val, haystack):
            matched_asset = val
            matched_kind = "telegram_email_mention"
            break

    if not matched_asset:
        for dom in domains:
            val = dom.strip().lower()
            if val and _word_boundary_match(val, haystack):
                matched_asset = val
                matched_kind = "telegram_domain_mention"
                break

    if not matched_asset:
        for brand in brand_names:
            val = brand.strip()
            if len(val) >= _MIN_BRAND_LEN and _word_boundary_match(val, haystack):
                matched_asset = val
                matched_kind = "telegram_brand_mention"
                break

    if not matched_asset:
        for kw in keywords:
            val = kw.strip()
            if len(val) >= _MIN_KEYWORD_LEN and _word_boundary_match(val, haystack):
                matched_asset = val
                matched_kind = "telegram_keyword_mention"
                break

    if not matched_asset:
        return None

    excerpt_parts: list[str] = []
    if fname:
        excerpt_parts.append(f"[attachment: {fname}]")
    if body:
        excerpt_parts.append(body)
    excerpt = " ".join(excerpt_parts)[:_MAX_EXCERPT_LEN]

    html_url = (
        f"https://t.me/{channel_username}/{message_id}"
        if channel_username
        else f"https://t.me/c/{str(channel_label).lstrip('-100')}/{message_id}"
    )

    return {
        "matched_asset": matched_asset[:512],
        "repo_full_name": f"telegram:{channel_label}"[:512],
        "file_path": f"msg/{message_id}"[:512],
        "html_url": html_url[:512],
        "secret_pattern": matched_kind[:128],
        "snippet_redacted": excerpt,
    }


def load_checkpoints(path: Path = _CHECKPOINT_FILE) -> dict[str, int]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): int(v) for k, v in data.items() if isinstance(v, int)}
    except (OSError, ValueError):
        pass
    return {}


def save_checkpoints(checkpoints: dict[str, int], path: Path = _CHECKPOINT_FILE) -> None:
    try:
        path.write_text(json.dumps(checkpoints, sort_keys=True), encoding="utf-8")
    except OSError as exc:
        log.warning("telegram_intel_checkpoint_write_failed", err=type(exc).__name__)


class TelegramIntelConnector(ConnectorBase):
    connector_type = "leaks"
    default_job_type = "leaks.telegram"
    finding_kind = "secret_leak"
    asset_types = ["domain", "email_account", "keyword_domain", "brand_name"]

    async def execute_job(self, job: dict) -> dict:
        job_id = str(job["id"])
        api_id_raw = (os.environ.get("TELEGRAM_INTEL_API_ID") or "").strip()
        api_hash = (os.environ.get("TELEGRAM_INTEL_API_HASH") or "").strip()
        session_str = (os.environ.get("TELEGRAM_INTEL_SESSION_STRING") or "").strip()
        channels = parse_channel_allowlist(os.environ.get("TELEGRAM_INTEL_CHANNELS"))

        if not (api_id_raw.isdigit() and api_hash and session_str and channels):
            return {
                "status": "skipped",
                "reason": "TELEGRAM_INTEL_API_ID, API_HASH, SESSION_STRING, and CHANNELS must be configured",
                "channels_polled": 0,
                "findings_submitted": 0,
            }

        assets = job.get("assets") or {}
        domains = list(assets.get("domains") or [])
        emails = list(assets.get("emails") or [])
        brand_names = list(assets.get("brand_names") or [])
        keywords = [
            str(item.get("value") or "").strip()
            for item in (assets.get("keyword_domains") or [])
            if isinstance(item, dict) and item.get("type") == "keyword_domain"
        ]
        if not (domains or emails or brand_names or keywords):
            return {"status": "success", "channels_polled": 0, "findings_submitted": 0}

        from telethon import TelegramClient
        from telethon.errors import FloodWaitError
        from telethon.sessions import StringSession

        checkpoints = load_checkpoints()
        all_findings: list[dict[str, Any]] = []
        channels_polled = 0
        flood_wait_seconds: int | None = None

        async with TelegramClient(
            StringSession(session_str), int(api_id_raw), api_hash
        ) as tg_client:
            for chan in channels:
                chan_key = str(chan)
                try:
                    entity = await tg_client.get_entity(chan)
                except FloodWaitError as exc:
                    flood_wait_seconds = int(getattr(exc, "seconds", 60))
                    log.warning("telegram_intel_flood_wait", seconds=flood_wait_seconds)
                    break
                except Exception as exc:
                    log.warning("telegram_intel_channel_lookup_failed", channel=chan_key, err=type(exc).__name__)
                    continue

                if not is_allowed_channel_entity(entity):
                    log.warning("telegram_intel_refused_non_channel_entity", channel=chan_key)
                    continue

                channels_polled += 1
                min_id = checkpoints.get(chan_key, 0)
                max_seen_id = min_id
                username = getattr(entity, "username", None)
                label = str(username or chan_key)

                try:
                    async for msg in tg_client.iter_messages(
                        entity, min_id=min_id, limit=_MAX_MESSAGES_PER_CHANNEL
                    ):
                        msg_id = int(getattr(msg, "id", 0) or 0)
                        if msg_id > max_seen_id:
                            max_seen_id = msg_id
                        hit = match_telegram_message(
                            channel_label=label,
                            channel_username=username,
                            message_id=msg_id,
                            text=getattr(msg, "message", None),
                            filename=extract_document_filename(msg),
                            domains=domains,
                            emails=emails,
                            brand_names=brand_names,
                            keywords=keywords,
                        )
                        if hit is not None:
                            all_findings.append(hit)
                except FloodWaitError as exc:
                    flood_wait_seconds = int(getattr(exc, "seconds", 60))
                    log.warning("telegram_intel_flood_wait", seconds=flood_wait_seconds)
                    if max_seen_id > min_id:
                        checkpoints[chan_key] = max_seen_id
                    break

                if max_seen_id > min_id:
                    checkpoints[chan_key] = max_seen_id

        save_checkpoints(checkpoints)

        submitted = 0
        for idx in range(0, len(all_findings), DEFAULT_SUBMIT_BATCH):
            batch = all_findings[idx : idx + DEFAULT_SUBMIT_BATCH]
            await self.submit_findings(job_id, batch)
            submitted += len(batch)

        return {
            "status": "partial" if flood_wait_seconds is not None else "success",
            "channels_polled": channels_polled,
            "findings_submitted": submitted,
            "flood_wait_seconds": flood_wait_seconds,
        }


def main() -> None:
    connector = TelegramIntelConnector()
    asyncio.run(connector.run_forever())


if __name__ == "__main__":
    main()
