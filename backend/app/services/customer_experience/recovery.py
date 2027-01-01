"""Host-only recovery. No witness, inventory or endpoint is accepted from HTTP."""

from dataclasses import dataclass
from uuid import UUID, uuid4
from datetime import datetime
from sqlalchemy import select, update

from app.models import customer as c
from app.models.user import User
from app.models.evidence import now
from app.core.session_policy import utc
from app.services.mssp import security as mf
from app.services.mssp.dto import require
from app.services.session_receipts import request_digest
from .security import audit, enter, close_member


@dataclass(frozen=True)
class Inventory:
    deployment: UUID
    old_incarnation: UUID
    next_incarnation: UUID
    old_epoch: int
    next_epoch: int
    snapshot: int
    upper: int
    sequence: tuple[tuple[int, str], ...]
    witness: UUID
    license_version: int
    reviewed_by: UUID
    period: UUID
    complete: bool
    old_stopped: bool
    reductions_applied: bool
    holds_verified: bool
    expires: datetime

    def digest(self):
        require(
            self.complete
            and self.old_stopped
            and self.reductions_applied
            and self.holds_verified,
            409,
        )
        require(
            utc(self.expires) > now()
            and self.upper >= self.snapshot >= 0
            and self.upper - self.snapshot == len(self.sequence),
            409,
        )
        for i, (seq, checksum) in enumerate(self.sequence, self.snapshot + 1):
            require(
                seq == i
                and len(checksum) == 64
                and all(x in "0123456789abcdef" for x in checksum),
                409,
            )
        return request_digest(
            "customer.restore",
            {
                "installation": str(self.deployment),
                "period": str(self.period),
                "witness": str(self.witness),
                "old": [str(self.old_incarnation), self.old_epoch, self.snapshot],
                "new": [str(self.next_incarnation), self.next_epoch, self.upper],
                "journal": self.sequence,
                "reviewer": str(self.reviewed_by),
                "license": self.license_version,
                "expires": utc(self.expires).isoformat(),
            },
        )


async def quarantine(db, host):
    # Caller owns the MF restore transaction, including session quarantine.
    require(host.mode == "customer", 403)
    st = await db.get(c.State, 1, with_for_update=True, populate_existing=True)
    if st is None:
        return
    require(st.installation == host.evidence.installation, 403)
    st.frozen = True
    st.revision += 1
    at = now()
    for member in await db.scalars(
        select(c.Member)
        .where(c.Member.revoked.is_(None))
        .order_by(c.Member.person)
        .with_for_update()
    ):
        await close_member(db, member, at)
    await db.execute(
        update(c.Intent)
        .where(c.Intent.status.in_(["pending", "leased"]))
        .values(status="cancelled")
    )
    await db.execute(
        update(c.Command).where(c.Command.applied.is_(None)).values(expires=at)
    )
    await db.execute(
        update(c.Recipient).where(c.Recipient.ended.is_(None)).values(ended=at)
    )
    await db.execute(
        update(User)
        .where(User.cx_only, User.is_active)
        .values(
            is_active=False,
            access_version=User.access_version + 1,
            invitation_token_hash=None,
            invitation_expires_at=None,
        )
    )
    await audit(db, "recovery", None, st.incarnation, "quarantine", st.revision)


async def certify(db, b, ws, receipt):
    # External inventory is re-read while independently frozen. This step never opens the service.
    require(ws.witness is not None, 403)
    review = ws.witness()
    ctx = await enter(db, b, ws, admin=True, safety=True)
    st = ctx.state
    runtime = await mf.runtime(db, ws.host)
    require(
        ctx.actor.local_recovery_ready
        and st.frozen
        and review.reviewed_by == b.user_id
        and review.period == ctx.period.id
        and review.license_version == ctx.g.license_version
        and (st.installation, st.incarnation, st.epoch, st.journal_high)
        == (
            review.deployment,
            review.old_incarnation,
            review.old_epoch,
            review.snapshot,
        )
        and (runtime.incarnation, runtime.epoch)
        == (review.next_incarnation, review.next_epoch)
        and (
            (runtime.incarnation != st.incarnation and runtime.epoch > st.epoch)
            or (
                runtime.incarnation == st.incarnation
                and runtime.epoch == st.epoch
                and runtime.deployment == st.installation
            )
        ),
        409,
    )
    digest = review.digest()
    await ctx.g.confirm(
        "identity", ctx.target("certify", {"inventory": digest}), receipt
    )
    st.incarnation = runtime.incarnation
    st.epoch = runtime.epoch
    st.journal_high = review.upper
    st.revision += 1
    check = c.Checkpoint(
        id=uuid4(),
        period=ctx.period.id,
        epoch=st.epoch,
        seq=review.upper,
        inventory_digest=digest,
        verified_by=b.user_id,
        witness_ref=review.witness,
        result="verified",
        checked_at=now(),
    )
    db.add(check)
    await db.flush()
    require(ws.witness().digest() == digest, 409)
    ctx.g.deadlines.add(utc(review.expires))
    await ctx.finish("recovery", check.id, "certify")
    return check.id
