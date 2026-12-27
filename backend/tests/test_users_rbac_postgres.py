"""The user/RBAC properties that only PostgreSQL can host.

Two findings from ``docs/internal/audit-2026-10-15_users-rbac_03`` cannot be
asserted on SQLite, and pretending otherwise is how they stayed open:

* **USR-12 / RWI-10.** A refresh family whose account is gone is a session nobody
  can revoke. The guarantee is a foreign key with ``ON DELETE CASCADE``, which
  SQLite only enforces when every connection asks for it — and a raw
  ``DELETE FROM users`` (an operator's SQL, a restore into a half-populated
  database) is exactly the case the router's hand-written DELETE never covered.
* **USR-03's neighbour / RWI-11.** Creating an administrator takes
  ``pg_advisory_xact_lock(0x4F445250)`` so two writers cannot both believe they
  are leaving one admin behind. The question the audit raised is what happens when
  another session holds that lock: the request must fail on the server's
  ``lock_timeout`` (five seconds), not on the client's command timeout, because a
  client-side timeout reads as a network fault and leaves the waiter invisible.

``REQUIRE_INTEGRATION=1`` — what CI's ``production-integration`` job sets — turns a
missing database into a failure rather than a skip, so a job that lost its
database cannot report this file as green without having run it.
"""

from __future__ import annotations

import os
import time
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import postgres_connect_args
from app.models.token import RefreshTokenFamily
from app.models.user import User
from app.services.admin_invariants import ACTIVE_ADMIN_LOCK_KEY

_DATABASE_URL = os.environ.get("INTEGRATION_MIGRATION_DATABASE_URL")
if not _DATABASE_URL:
    _message = "set INTEGRATION_MIGRATION_DATABASE_URL to run the user/RBAC PostgreSQL tests"
    if os.environ.get("REQUIRE_INTEGRATION") == "1":
        raise RuntimeError(f"{_message} — REQUIRE_INTEGRATION=1 forbids skipping")
    pytest.skip(_message, allow_module_level=True)

# Selected by CI's `-m integration` run and deselected by the SQLite job.
pytestmark = pytest.mark.integration


def _engine():
    """The application's own connection settings, against the migrated database.

    ``postgres_connect_args`` is what a request's connection carries, so a
    property asserted here is a property the API has rather than one this file
    arranged for itself.
    """
    return create_async_engine(_DATABASE_URL, connect_args=postgres_connect_args())


async def _create_user(factory, email: str) -> uuid.UUID:
    async with factory() as db:
        user = User(email=email, password_hash="not-used-in-this-test", role="viewer")
        db.add(user)
        await db.commit()
        return user.id


async def _drop_user(factory, user_id: uuid.UUID) -> None:
    async with factory() as db:
        await db.execute(text("DELETE FROM users WHERE id = :id"), {"id": user_id})
        await db.commit()


async def test_deleting_a_user_cascades_to_its_refresh_families():
    """A raw ``DELETE FROM users`` is enough; no application code has to run."""
    engine = _engine()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    user_id = await _create_user(factory, "cascade-postgres@example.com")
    try:
        async with factory() as db:
            db.add(
                RefreshTokenFamily(
                    family_id=uuid.uuid4(),
                    user_id=user_id,
                    last_jti=str(uuid.uuid4()),
                )
            )
            await db.commit()

        await _drop_user(factory, user_id)

        async with factory() as db:
            remaining = (
                await db.execute(
                    text(
                        "SELECT count(*) FROM drp_refresh_families WHERE user_id = :id"
                    ),
                    {"id": user_id},
                )
            ).scalar_one()
        assert remaining == 0, "the account is gone but its sessions are still revocable state"
    finally:
        await _drop_user(factory, user_id)
        await engine.dispose()


async def test_no_orphaned_refresh_families_remain():
    """The adoption cleanup in ``docs/upgrading.md`` leaves nothing behind.

    An orphan is not merely untidy: the retention sweep deletes by ``revoked_at``,
    so a row that never had a revocation recorded is never selected, and it holds
    a family id that could still be presented.
    """
    engine = _engine()
    try:
        async with engine.connect() as connection:
            orphans = (
                await connection.execute(
                    text(
                        "SELECT count(*) FROM drp_refresh_families f "
                        "LEFT JOIN users u ON u.id = f.user_id WHERE u.id IS NULL"
                    )
                )
            ).scalar_one()
        assert orphans == 0, f"{orphans} refresh families have no user row"
    finally:
        await engine.dispose()


async def test_the_constraint_is_cascade_and_names_the_delete_rule():
    """The rule is in the schema, so it survives a writer that knows no ORM."""
    engine = _engine()
    try:
        async with engine.connect() as connection:
            rule = (
                await connection.execute(
                    text(
                        "SELECT confdeltype FROM pg_constraint "
                        "WHERE conname = 'fk_drp_refresh_families_user_id_users'"
                    )
                )
            ).scalar_one_or_none()
        # PostgreSQL's ``"char"`` maps to ``str`` on some asyncpg versions and to
        # ``bytes`` on others; the rule is the same either way.
        rule_text = rule.decode() if isinstance(rule, (bytes, bytearray)) else rule
        assert rule_text == "c", (
            "the refresh-family foreign key is missing or does not cascade: "
            f"{rule!r} — 'c' is cascade, 'n' is set null, 'a' is no action"
        )
    finally:
        await engine.dispose()


async def test_a_held_advisory_lock_fails_on_lock_timeout_not_on_the_client():
    """RWI-11: the waiter gives up in seconds, and says it was the lock.

    A second session holds the administrator-set lock inside its transaction; the
    first request-shaped connection asks for it. The server's ``lock_timeout``
    ends the wait, which is an error the API can report, instead of the client's
    ``command_timeout`` closing the socket — the difference between "busy, retry"
    and "the database went away".
    """
    engine = _engine()
    try:
        async with engine.connect() as holder:
            await holder.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": ACTIVE_ADMIN_LOCK_KEY}
            )
            async with engine.connect() as waiter:
                started = time.monotonic()
                with pytest.raises(Exception) as failure:
                    await waiter.execute(
                        text("SELECT pg_advisory_xact_lock(:key)"),
                        {"key": ACTIVE_ADMIN_LOCK_KEY},
                    )
                elapsed = time.monotonic() - started
            await holder.rollback()

        assert elapsed < 10, (
            "the waiter did not stop on the server's lock_timeout: "
            f"{elapsed:.1f}s against a {settings.DB_LOCK_TIMEOUT_MS} ms bound"
        )
        message = str(failure.value).lower()
        assert "lock timeout" in message or "locknotavailable" in type(failure.value).__name__.lower(), (
            f"the refusal does not name the lock: {failure.value!r}"
        )
        # The property the numbers are chosen for: the server stops the wait
        # before the client-side ceiling, so the API sees an error to report.
        assert settings.DB_LOCK_TIMEOUT_MS < settings.DB_COMMAND_TIMEOUT_SECONDS * 1000, (
            "lock_timeout must sit below the client command timeout, or the wait end "
            "arrives as a disconnect"
        )
    finally:
        await engine.dispose()

async def test_access_policy_revision_and_required_audit_are_atomic(monkeypatch):
    import asyncio
    from sqlalchemy import select, update
    from sqlalchemy.exc import IntegrityError
    from app.core.audit import AuditLogger, AuditPersistenceError
    from app.core.exceptions import ConflictException
    from app.models.access import AccessPolicy, AccessRole
    from app.models.audit import AuditLog
    from app.services.access_policy import policy_change

    engine = _engine()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    marker = uuid.uuid4().hex
    async with factory() as db:
        actor = User(email=f"policy-{marker}@example.invalid", password_hash="synthetic", role="admin")
        db.add(actor)
        await db.commit()
        actor_id = actor.id
        policy = await db.get(AccessPolicy, 1)
        assert policy is not None
        revision, updated_at = policy.revision, policy.updated_at

    async def change(suffix):
        async with factory() as session:
            try:
                async with policy_change(session, expected_revision=revision, actor_id=actor_id, operation="test_role"):
                    name = f"{marker}-{suffix}"
                    session.add(AccessRole(name=name, name_key=name))
                return True
            except ConflictException:
                return False

    try:
        results = await asyncio.gather(change("a"), change("b"))
        assert sorted(results) == [False, True]
        async with factory() as db:
            roles = (await db.execute(select(AccessRole).where(AccessRole.name_key.like(marker + "%")))).scalars().all()
            assert len(roles) == 1
            duplicate = roles[0].name
            policy = await db.get(AccessPolicy, 1)
            assert policy is not None and policy.revision == revision + 1
            events = (await db.execute(select(AuditLog).where(
                AuditLog.user_id == actor_id, AuditLog.action == "access.policy.change"
            ))).scalars().all()
            assert len(events) == 1

        async with factory() as db:
            with pytest.raises(IntegrityError):
                async with policy_change(db, expected_revision=revision + 1, actor_id=actor_id, operation="test_duplicate"):
                    db.add(AccessRole(name=duplicate, name_key=duplicate))
        async def fail_audit(*args, **kwargs):
            raise AuditPersistenceError("synthetic failure")
        with monkeypatch.context() as patch:
            patch.setattr(AuditLogger, "emit", fail_audit)
            async with factory() as db:
                with pytest.raises(AuditPersistenceError):
                    async with policy_change(db, expected_revision=revision + 1, actor_id=actor_id, operation="test_failed_audit"):
                        db.add(AccessRole(name=marker + "-fail", name_key=marker + "-fail"))
        async with factory() as db:
            policy = await db.get(AccessPolicy, 1)
            assert policy is not None and policy.revision == revision + 1
            assert len((await db.execute(select(AccessRole).where(AccessRole.name_key.like(marker + "%")))).scalars().all()) == 1
    finally:
        # Restore only this dedicated test's synthetic rows and revision.
        async with factory() as db:
            await db.execute(text("DELETE FROM eam_roles WHERE name_key LIKE :prefix"), {"prefix": marker + "%"})
            await db.execute(text("DELETE FROM drp_audit_logs WHERE user_id=:id"), {"id": actor_id})
            await db.execute(text("DELETE FROM users WHERE id=:id"), {"id": actor_id})
            await db.execute(update(AccessPolicy).where(AccessPolicy.id == 1, AccessPolicy.revision == revision + 1).values(
                revision=revision, updated_at=updated_at
            ))
            await db.commit()
        await engine.dispose()


async def test_concurrent_admin_changes_keep_a_local_recovery_path():
    import asyncio
    from sqlalchemy import select
    from app.services.admin_invariants import LastActiveAdminError, ensure_active_admin_remains, lock_active_admin_set

    engine = _engine()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    marker = uuid.uuid4().hex
    async with factory() as db:
        # The integration database is dedicated. Do not alter unrelated users.
        assert (await db.execute(select(User.id).where(User.local_recovery_ready.is_(True)).limit(1))).scalar_one_or_none() is None
        actors = [
            User(email=f"recovery-a-{marker}@example.invalid", password_hash="synthetic", role="admin", local_recovery_ready=True),
            User(email=f"recovery-b-{marker}@example.invalid", password_hash="synthetic", role="admin", local_recovery_ready=True),
            User(email=f"oidc-{marker}@example.invalid", password_hash="synthetic", role="admin"),
            User(email=f"managed-{marker}@example.invalid", password_hash="synthetic", role="viewer", access_mode="managed"),
        ]
        db.add_all(actors)
        await db.commit()
        ids = [actor.id for actor in actors]

    async def demote(uid):
        async with factory() as db:
            target = await db.get(User, uid)
            assert target is not None
            try:
                await ensure_active_admin_remains(db, target, final_role="viewer")
                target.role = "viewer"
                await db.commit()
                return True
            except LastActiveAdminError:
                await db.rollback()
                return False

    try:
        result = await asyncio.gather(demote(ids[0]), demote(ids[1]))
        assert sorted(result) == [False, True]
        async with factory() as db:
            survivor = (await db.execute(select(User).where(
                User.id.in_(ids[:2]), User.role == "admin", User.local_recovery_ready.is_(True)
            ))).scalar_one()
            with pytest.raises(LastActiveAdminError, match="local recovery"):
                await ensure_active_admin_remains(db, survivor, final_mode="managed")
            await db.rollback()
    finally:
        async with factory() as db:
            await lock_active_admin_set(db)
            await db.execute(text("DELETE FROM users WHERE id=ANY(:ids)"), {"ids": ids})
            await db.commit()
        await engine.dispose()


async def test_access_management_concurrent_confirmations_on_migrated_schema():
    import asyncio
    from sqlalchemy import delete, select, update
    from app.core.exceptions import ConflictException
    from app.models.access import AccessPolicy, AccessRole
    from app.models.audit import AuditLog
    from app.schemas.access import ApplyRequest, PreviewRequest
    from app.services.access_management import AccessManagement
    from app.services.admin_invariants import lock_active_admin_set

    engine = _engine()
    factory = async_sessionmaker(engine, expire_on_commit=False)
    marker = uuid.uuid4().hex
    role_ids = [uuid.uuid4(), uuid.uuid4()]
    async with factory() as db:
        await lock_active_admin_set(db)
        policy = await db.get(AccessPolicy, 1)
        revision, updated_at = policy.revision, policy.updated_at
        actor = User(email=f"eam-confirm-{marker}@example.invalid", password_hash="synthetic", role="admin")
        db.add(actor)
        for index, identifier in enumerate(role_ids):
            name = f"eam-{marker}-{index}"
            db.add(AccessRole(id=identifier, name=name, name_key=name))
        await db.commit()
        actor_id = actor.id
    async def preview(identifier):
        async with factory() as db:
            return await AccessManagement(db).preview(await db.get(User, actor_id), PreviewRequest(
                revision=revision, change={"kind": "remove", "target": "role", "id": identifier}))
    async def apply(plan):
        async with factory() as db:
            request = ApplyRequest(revision=revision, change=plan["command"], preview_digest=plan["preview_digest"])
            try:
                await AccessManagement(db).apply(await db.get(User, actor_id), request)
                return True
            except ConflictException:
                return False
    try:
        plans = await asyncio.gather(*(preview(identifier) for identifier in role_ids))
        assert all(not plan["requires_entitlement"] for plan in plans)
        assert sorted(await asyncio.gather(*(apply(plan) for plan in plans))) == [False, True]
        async with factory() as db:
            assert (await db.get(AccessPolicy, 1)).revision == revision + 1
            assert len((await db.scalars(select(AccessRole.id).where(AccessRole.id.in_(role_ids)))).all()) == 1
            event = (await db.scalars(select(AuditLog).where(
                AuditLog.user_id == actor_id, AuditLog.action == "access.policy.change"))).one()
            assert event.details["preview_digest"] in {plan["preview_digest"] for plan in plans}
    finally:
        async with factory() as db:
            await lock_active_admin_set(db)
            await db.execute(delete(AccessRole).where(AccessRole.id.in_(role_ids)))
            await db.execute(delete(AuditLog).where(AuditLog.user_id == actor_id))
            await db.execute(delete(User).where(User.id == actor_id))
            await db.execute(update(AccessPolicy).where(AccessPolicy.id == 1, AccessPolicy.revision == revision + 1)
                             .values(revision=revision, updated_at=updated_at))
            await db.commit()
        await engine.dispose()
