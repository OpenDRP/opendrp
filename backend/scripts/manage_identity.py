"""Offline identity recovery using a verified local recovery administrator.

Run with user ingress, workers and delivery stopped. Credentials are read
interactively; no authentication assertion or password is accepted on argv.
"""
import argparse
import asyncio
from datetime import datetime, timezone
from getpass import getpass
from uuid import UUID, uuid4

from sqlalchemy import func, select

from app.api.v1.routers.auth_common import _decrypted_totp_secret, _mfa_is_locked, _user_is_db_locked
from app.core import totp
from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.exceptions import ForbiddenException
from app.core.security import verify_password_async
from app.models.access import AccessPolicy
from app.models.user import User
from app.services.access_policy import policy_change, require_policy_admin
from app.services.admin_invariants import lock_active_admin_set
from app.services.identity_admin import Bind, IdentityAdministration, Lifecycle


async def execute(args, password: str, code: str, subject: str | None) -> None:
    async with AsyncSessionLocal() as db:
        await lock_active_admin_set(db)
        user = await db.scalar(select(User).where(func.lower(User.email) == args.admin_email.lower()).with_for_update())
        if (settings.DEMO_MODE or user is None or not user.local_recovery_ready
                or _user_is_db_locked(user, datetime.now(timezone.utc))
                or _mfa_is_locked(user, datetime.now(timezone.utc))
                or not await verify_password_async(password, user.password_hash)):
            raise ForbiddenException("Local recovery administrator verification failed")
        actor = await require_policy_admin(db, user.id)
        if args.command == "bind":
            if subject is None:
                raise ValueError("An independently verified subject is required")
            change = Bind(kind="bind", id=uuid4(), user_id=args.user_id, issuer=args.issuer,
                          subject=subject, independently_verified=True)
        else:
            change = Lifecycle(kind="quarantine", id=args.installation)
        revision = await db.scalar(select(AccessPolicy.revision).where(AccessPolicy.id == 1))
        if revision is None:
            raise ForbiddenException("Access policy unavailable")
        async with policy_change(db, expected_revision=revision, actor_id=actor.id,
                                 operation=f"identity_{change.kind}",
                                 audit_details={"target_id": str(change.id), "source": "offline_recovery"}):
            if actor.totp_enabled_at is not None:
                secret = _decrypted_totp_secret(actor)
                step = totp.verify(secret, code) if secret and code else None
                if step is None or (actor.totp_last_used_step is not None and step <= actor.totp_last_used_step):
                    raise ForbiddenException("Local recovery administrator verification failed")
                actor.totp_last_used_step = step
            await IdentityAdministration(db, None).apply_verified_change(actor, change)
        print(f"Identity recovery operation completed: {change.kind}. Policy revision {revision + 1}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--admin-email", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    bind = sub.add_parser("bind")
    bind.add_argument("--user-id", type=UUID, required=True)
    bind.add_argument("--issuer", required=True)
    bind.add_argument("--independently-verified", action="store_true", required=True)
    quarantine = sub.add_parser("quarantine")
    quarantine.add_argument("--installation", type=UUID, required=True)
    quarantine.add_argument("--confirm-closed-ingress", action="store_true", required=True)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    subject = getpass("Independently verified external subject: ") if args.command == "bind" else None
    password = getpass("Local recovery administrator password: ")
    code = getpass("Local authenticator code (if enrolled): ")
    try:
        asyncio.run(execute(args, password, code, subject))
    except (ForbiddenException, ValueError):
        parser.exit(1, "Identity recovery refused. Verify the local administrator and requested operation.\n")


if __name__ == "__main__":
    main()
