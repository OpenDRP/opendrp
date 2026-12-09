"""HMAC-SHA256 signing and payload formatters for generic, Slack, Teams, and Discord webhooks."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from typing import Any, Literal

WebhookFormat = Literal["generic_json", "slack", "teams", "discord"]


def sign_webhook_body(body: bytes, secret: str) -> str:
    """Return a GitHub/Stripe-style ``sha256=<hex>`` HMAC signature for ``body``."""
    digest = hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def build_webhook_payload(
    fmt: str,
    *,
    title: str,
    module: str,
    summary_text: str,
    total: int,
    included: int,
    link: str | None = None,
    items: list[dict[str, str]] | None = None,
    event: str = "opendrp.alert",
) -> dict[str, Any]:
    """Render one alert notification into the requested webhook format."""
    rows = items or []
    ts = datetime.now(timezone.utc).isoformat()
    clean_summary = (summary_text or title).strip()[:3000]

    if fmt == "slack":
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": title[:150], "emoji": False},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": clean_summary[:2900]},
            },
        ]
        if link:
            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        {"type": "mrkdwn", "text": f"<{link}|Open in OpenDRP>"}
                    ],
                }
            )
        return {"text": title[:150], "blocks": blocks}

    if fmt == "teams":
        body_blocks: list[dict[str, Any]] = [
            {
                "type": "TextBlock",
                "text": title[:150],
                "weight": "Bolder",
                "size": "Medium",
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": clean_summary[:2900],
                "wrap": True,
            },
        ]
        actions = (
            [{"type": "Action.OpenUrl", "title": "Open in OpenDRP", "url": link}]
            if link
            else []
        )
        card: dict[str, Any] = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "body": body_blocks,
        }
        if actions:
            card["actions"] = actions
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": card,
                }
            ],
        }

    if fmt == "discord":
        embed: dict[str, Any] = {
            "title": title[:256],
            "description": clean_summary[:2000],
            "color": 15158332,
            "timestamp": ts,
            "fields": [
                {"name": "Module", "value": module or "platform", "inline": True},
                {"name": "Findings", "value": f"{included}/{total}", "inline": True},
            ],
        }
        if link:
            embed["url"] = link
        return {"content": title[:200], "embeds": [embed]}

    # Default: generic_json
    return {
        "event": event,
        "module": module,
        "title": title,
        "total": total,
        "included": included,
        "link": link,
        "summary": clean_summary,
        "items": rows[:50],
        "timestamp": ts,
    }
