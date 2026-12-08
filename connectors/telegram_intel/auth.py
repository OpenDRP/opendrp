"""One-shot local helper to mint a Telethon StringSession for OpenDRP.

Run this interactively on an operator workstation (never inside the connector
container) to obtain ``TELEGRAM_INTEL_SESSION_STRING`` for your dedicated
monitoring account:

    pip install telethon
    python connectors/telegram_intel/auth.py
"""

from __future__ import annotations

import asyncio


async def _mint_session() -> None:
    from telethon import TelegramClient
    from telethon.sessions import StringSession

    api_id = int(input("Telegram API ID: ").strip())
    api_hash = input("Telegram API Hash: ").strip()
    async with TelegramClient(StringSession(), api_id, api_hash) as client:
        session_str = client.session.save()
        print("\nAdd this to your .env as TELEGRAM_INTEL_SESSION_STRING:\n")
        print(session_str)


def main() -> None:
    asyncio.run(_mint_session())


if __name__ == "__main__":
    main()
