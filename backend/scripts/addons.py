"""Private stdin bridge for the Docker host. No HTTP lifecycle operations."""
import asyncio
import json
import sys

from app.addons import Refused
from app.core.database import AsyncSessionLocal
from app.services.addons import change, load, snapshot


async def dispatch():
    payload = json.loads(sys.stdin.buffer.read(65537))
    async with AsyncSessionLocal() as db:
        if payload["action"] == "status":
            slug = payload.get("package", "hibp")
            return await snapshot(db, await load(db, slug=slug), slug=slug, local=True)
        return await change(db, payload["action"], payload)


if __name__ == "__main__":
    try:
        response = asyncio.run(dispatch())
    except Refused as exc:
        response = {"error": str(exc)}
    print("ADDONS " + json.dumps(response))
