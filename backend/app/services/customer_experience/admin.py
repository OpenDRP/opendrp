"""Local customer administration. Pending operations never contain credentials."""

import base64
from datetime import timedelta
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4
from pydantic import AwareDatetime, EmailStr, Field, SecretStr, model_validator
from sqlalchemy import select, func, update
from app.core.security import hash_password_async
from app.core.session_policy import utc
from app.models import customer as c
from app.models.evidence import now
from app.models.user import User
from app.services.invitations import issue_invitation
from app.services.legacy_effects import legacy_target
from app.services.mssp import security as mf
from app.services.mssp.dto import require
from app.services.report_logo import normalize_logo
from app.services.session_receipts import request_digest, issue_local_receipt
from .security import enter, valid_member, bump, close_member
from .support import Strict, assign, priority_snapshot, set_priority
from .publications import mandate, source


class Command(Strict):
    op: Literal[
        "open_period",
        "record_mandate",
        "invite",
        "admit",
        "revoke",
        "assign_coordinator",
        "set_priority",
        "set_contact",
        "publish_package",
        "publish_theme",
        "publish_card",
        "withdraw",
        "end_period",
        "reconcile",
    ]
    key: UUID
    version: int = Field(ge=1, strict=True)
    ref: UUID | None = None
    recipient: UUID | None = None
    right: UUID | None = None
    until: AwareDatetime | None = None
    digest: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")
    email: EmailStr | None = None
    category: (
        Literal[
            "service",
            "source",
            "brand",
            "report",
            "asset",
            "case",
            "finding",
            "member",
            "coordinator",
        ]
        | None
    ) = None
    package: Literal["monitoring", "support"] | None = None
    reaction: int | None = Field(default=None, strict=True, gt=0, le=31536000)
    result: int | None = Field(default=None, strict=True, gt=0, le=31536000)
    priority: Literal["normal", "high"] | None = None
    highReaction: int | None = Field(default=None, strict=True, gt=0, le=31536000)
    highResult: int | None = Field(default=None, strict=True, gt=0, le=31536000)
    contact: Literal["coordinator", "local_desk"] | None = None
    name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9 &-]{0,59}$")
    palette: Literal["ocean", "forest"] | None = None
    logo: SecretStr | None = Field(default=None, max_length=700000)
    slot: Literal["brand", "client"] | None = None

    @model_validator(mode="after")
    def check_fields(self):
        required = {
            "open_period": set(),
            "end_period": set(),
            "record_mandate": {"category", "ref", "digest", "until"},
            "invite": {"email"},
            "admit": {"ref", "category", "until"},
            "revoke": {"ref"},
            "set_priority": {"ref", "priority"},
            "assign_coordinator": {"recipient", "ref"},
            "set_contact": {"contact"},
            "publish_package": {"package"},
            "publish_theme": {"name", "slot", "logo", "right", "palette"},
            "publish_card": {"category", "ref", "right", "recipient", "until"},
            "withdraw": {"ref"},
            "reconcile": {"ref"},
        }[self.op]
        optional = (
            {"reaction", "result", "highReaction", "highResult"}
            if self.op == "publish_package"
            else set()
        )
        supplied = self.model_fields_set - {"op", "key", "version"}
        if not required <= supplied <= required | optional or any(
            getattr(self, f) is None for f in supplied
        ):
            raise ValueError("customer_command_fields")
        categories = {
            "admit": {"member", "coordinator"},
            "record_mandate": {"service", "brand", "source", "report"},
            "publish_card": {"case", "asset", "finding", "report"},
        }
        if self.op in categories and self.category not in categories[self.op]:
            raise ValueError("customer_command_category")
        return self


class Apply(Strict):
    preview: UUID
    command: Command


class Confirm(Strict):
    purpose: Literal["identity", "restricted_report"]
    challenge: str = Field(pattern="^[a-f0-9]{64}$")
    password: SecretStr = Field(max_length=256)
    code: SecretStr = Field(max_length=8)


def png(data):
    try:
        raw = base64.b64decode(data.get_secret_value(), validate=True)
        require(len(raw) <= 524288, 413)
        require(
            0 < int.from_bytes(raw[16:20], "big") <= 1024
            and 0 < int.from_bytes(raw[20:24], "big") <= 1024,
            422,
        )
        return normalize_logo(raw)
    except (ValueError, UnicodeError):
        require(False, 422)


async def confirm(ctx, cmd):
    return await issue_local_receipt(
        ctx.db,
        ctx.g.binding,
        cmd.purpose,
        legacy_target(cmd.challenge),
        cmd.password.get_secret_value(),
        cmd.code.get_secret_value(),
    )


async def check(ctx, cmd):
    op = cmd.op
    require(not cmd.logo or op == "publish_theme", 422)
    require((cmd.email is not None) == (op == "invite"), 422)
    require((ctx.period is None) == (op == "open_period"))
    if op == "open_period":
        # The CX singleton is already locked. A terminal service period
        # cannot be reopened by changing the preview key.
        require(
            not await ctx.db.scalar(
                select(c.Period.id).where(
                    c.Period.link_id == ctx.observation.link,
                    c.Period.epoch == ctx.observation.epoch,
                )
            ),
            409,
        )
    if cmd.until:
        require(utc(cmd.until) > now(), 422)
    if op == "invite":
        require(
            not await ctx.db.scalar(
                select(User.id).where(func.lower(User.email) == cmd.email.lower())
            )
        )
    if op == "admit":
        person = await mf.locked(ctx.db, User, cmd.ref)
        require(
            person.id != ctx.actor.id
            and person.is_active
            and not person.mf_only
            and person.cx_only == (cmd.category == "member")
            and not person.must_change_password
            and not person.must_enrol_mfa
            and not person.invitation_token_hash,
            403,
        )
        return request_digest(
            "cx.person", [str(person.id), person.access_version, str(person.role)]
        )
    if op == "publish_package":
        for original, tighter in (
            (cmd.reaction, cmd.highReaction),
            (cmd.result, cmd.highResult),
        ):
            require(tighter is None or (original and tighter <= original), 422)
    if op == "set_priority":
        require(ctx.package and ctx.package.code == "support", 409)
        ticket, package, goals = await priority_snapshot(ctx, cmd.ref)
        require(ticket.priority != cmd.priority)
        return request_digest(
            "cx.priority",
            [
                ticket.version,
                ticket.priority,
                package.version,
                package.targets,
                [
                    [
                        g.kind,
                        g.version,
                        g.target_seconds,
                        str(g.achieved),
                        str(g.breached_at),
                    ]
                    for g in goals
                ],
            ],
        )
    if op == "assign_coordinator":
        member = await mf.locked(ctx.db, c.Member, cmd.recipient)
        person = await mf.locked(ctx.db, User, member.person)
        ticket = await ctx.db.scalar(
            select(c.Ticket)
            .where(c.Ticket.period == ctx.period.id, c.Ticket.ref == cmd.ref)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        require(
            ticket
            and ticket.state != "accepted"
            and member.kind == "coordinator"
            and member.period == ctx.period.id
            and valid_member(member, person, now())
            and person.id != ctx.actor.id,
            403,
        )
        ctx.g.deadlines.add(utc(member.ends))
        return request_digest(
            "cx.route",
            [
                ticket.version,
                str(ticket.coordinator),
                member.version,
                member.employment,
            ],
        )
    if op == "revoke":
        member = await mf.locked(ctx.db, c.Member, cmd.ref)
        require(member.period == ctx.period.id and member.revoked is None, 404)
        return request_digest(
            "cx.member", [str(member.person), member.employment, member.version]
        )
    if op == "end_period":
        require(not ctx.state.frozen, 409)
        return request_digest(
            "cx.end", [str(ctx.period.id), ctx.period.version, ctx.state.journal_high]
        )
    if op == "publish_card":
        member = await mf.locked(ctx.db, c.Member, cmd.recipient)
        person = await mf.locked(ctx.db, User, member.person)
        require(
            member.period == ctx.period.id
            and valid_member(member, person, now())
            and member.kind == "member",
            403,
        )
        require(
            cmd.category in ("asset", "finding", "case", "report")
            and cmd.ref
            and cmd.until,
            422,
        )
        ctx.g.deadlines.add(utc(member.ends))
        digest, _, _ = await source(ctx, cmd.category, cmd.ref, person)
        right = await mandate(
            ctx, cmd.right, "report" if cmd.category == "report" else "source"
        )
        require(
            right.digest == digest and utc(cmd.until) <= utc(right.valid_until), 409
        )
        return digest
    if op == "publish_theme":
        require(cmd.name and cmd.palette and cmd.right and cmd.slot and cmd.logo, 422)
        digest = sha256(png(cmd.logo)).hexdigest()
        right = await mandate(ctx, cmd.right, "brand")
        require(right.digest == digest, 409)
        return digest
    return None


async def execute(db, b, workspace, cmd, preview=None, receipt=None):
    op = cmd.op
    safety = op in {"revoke", "withdraw", "end_period", "reconcile"}
    ctx = await enter(
        db,
        b,
        workspace,
        admin=True,
        setup=op == "open_period",
        expansion=not safety,
        safety=safety,
    )
    st = ctx.state
    body = cmd.model_dump(mode="json", exclude_none=True)
    if cmd.logo:
        body["logo"] = sha256(cmd.logo.get_secret_value().encode()).hexdigest()
    digest = request_digest("cx.admin", body)
    row = await db.scalar(
        select(c.Command)
        .where(
            c.Command.actor == b.user_id,
            c.Command.generation == st.incarnation,
            c.Command.key == cmd.key,
        )
        .with_for_update()
    )
    if row:
        require(row.family == b.family_id)
        if row.applied:
            require(row.id == preview and row.digest == digest)
            await ctx.finish("control", row.id, "repeat")
            return dict(code="already_applied", version=st.revision)
    require(cmd.version == st.revision)
    shape = await check(ctx, cmd)
    target = ctx.target(op, {"digest": digest, "shape": shape, "key": str(cmd.key)})
    if not preview:
        if row:
            require(
                row.digest == target
                and row.version == st.revision
                and utc(row.expires) > now(),
                409,
            )
            answer = dict(
                preview=row.id,
                challenge=target,
                impact=op,
                expires=row.expires,
                expectedVersion=st.revision,
            )
            await ctx.finish("control", row.id, "repeat_preview")
            return answer
        row = c.Command(
            id=uuid4(),
            generation=st.incarnation,
            actor=b.user_id,
            family=b.family_id,
            key=cmd.key,
            digest=digest,
            action=op,
            version=st.revision,
            audit_ref=uuid4(),
            expires=min(now() + timedelta(seconds=180), *ctx.g.deadlines),
        )
        db.add(row)
        # Bind the preview to the full gate snapshot in the saved digest.
        row.digest = target
        answer = dict(
            preview=row.id,
            challenge=target,
            impact=op,
            expires=row.expires,
            expectedVersion=st.revision,
        )
    else:
        require(
            row
            and row.id == preview
            and row.version == st.revision
            and utc(row.expires) > now()
            and row.digest == target
        )
        ctx.g.deadlines.add(utc(row.expires))
        await ctx.g.confirm("identity", target, receipt)
        ref, extra = await apply(ctx, cmd, shape)
        row.result_ref = ref
        row.applied = now()
        row.digest = digest
        await bump(ctx)
        answer = dict(code="applied", version=st.revision, ref=ref, **extra)
    await ctx.finish("control", row.id, op if preview else "preview")
    return answer


async def apply(ctx, cmd, shape):
    db = ctx.db
    op = cmd.op
    at = now()
    p = ctx.period
    actor = ctx.actor.id
    ref = uuid4()
    if op == "open_period":
        db.add(
            c.Period(
                id=ref,
                link_id=ctx.observation.link,
                epoch=ctx.observation.epoch,
                started=at,
                status="open",
                version=1,
            )
        )
        return ref, {}
    p.version += 1
    if op == "record_mandate":
        require(
            cmd.category in {"service", "source", "brand", "report"}
            and cmd.digest
            and cmd.ref
            and cmd.until,
            422,
        )
        db.add(
            c.Mandate(
                id=ref,
                period=p.id,
                category=cmd.category,
                evidence_ref=cmd.ref,
                digest=cmd.digest,
                valid_from=at,
                valid_until=cmd.until,
                version=1,
            )
        )
    elif op == "publish_package":
        require(cmd.package, 422)
        seconds = {
            k: v for k, v in (("reaction", cmd.reaction), ("result", cmd.result)) if v
        }
        version = (p.package_version or 0) + 1
        db.add(
            c.Package(
                id=ref,
                period=p.id,
                code=cmd.package,
                version=version,
                supersedes=p.package_version,
                effective_at=at,
                targets={
                    "normal": seconds,
                    "high": {
                        k: v
                        for k, v in (
                            ("reaction", cmd.highReaction),
                            ("result", cmd.highResult),
                        )
                        if v
                    },
                },
            )
        )
        p.package_version = version
    elif op == "set_contact":
        require(cmd.contact, 422)
        p.contact_code = cmd.contact
        ref = p.id
    elif op == "invite":
        require(
            not await db.scalar(
                select(User.id).where(func.lower(User.email) == cmd.email.lower())
            )
        )
        person = User(
            id=ref,
            email=cmd.email.lower(),
            role="viewer",
            access_mode="managed",
            cx_only=True,
            password_hash=await hash_password_async(mf.one_time()),
            must_enrol_mfa=True,
            must_change_password=False,
            local_recovery_ready=False,
        )
        db.add(person)
        token, expiry = issue_invitation(person)
        return ref, dict(invitation=token, expires=expiry)
    elif op == "admit":
        person = await mf.locked(db, User, cmd.ref)
        require(
            cmd.category in {"member", "coordinator"}
            and cmd.until
            and person.id != actor
            and person.is_active
            and not person.mf_only
            and not person.must_enrol_mfa
            and not person.must_change_password
            and person.cx_only == (cmd.category == "member")
            and not person.invitation_token_hash,
            403,
        )
        require(
            not await db.scalar(
                select(c.Member.id).where(
                    c.Member.person == person.id,
                    c.Member.period == p.id,
                    c.Member.revoked.is_(None),
                )
            )
        )
        db.add(
            c.Member(
                id=ref,
                period=p.id,
                person=person.id,
                employment=person.access_version,
                kind=cmd.category,
                approved_by=actor,
                starts=at,
                ends=cmd.until,
                version=1,
            )
        )
    elif op == "revoke":
        m = await mf.locked(db, c.Member, cmd.ref)
        require(m.period == p.id and not m.revoked, 404)
        await close_member(db, m, at)
        ref = m.id
    elif op == "publish_card":
        member = await mf.locked(db, c.Member, cmd.recipient)
        pub = c.Publication(
            id=uuid4(),
            ref=ref,
            period=p.id,
            kind=cmd.category,
            object_ref=cmd.ref,
            source_digest=shape,
            field_set="approved_v1",
            state="approved",
            revision=1,
            expires=cmd.until,
            mandate=cmd.right,
            approved_by=actor,
            approved_at=at,
        )
        db.add(pub)
        await db.flush()
        db.add(
            c.Recipient(
                period=p.id,
                publication=pub.id,
                member=member.id,
                employment=member.employment,
            )
        )
    elif op == "withdraw":
        pub = await db.scalar(
            select(c.Publication)
            .where(c.Publication.period == p.id, c.Publication.ref == cmd.ref)
            .with_for_update()
        )
        if pub:
            pub.state = "withdrawn"
            pub.revision += 1
        else:
            right = await mf.locked(db, c.Mandate, cmd.ref)
            require(right.period == p.id, 404)
            right.revoked_at = at
            right.version += 1
        ref = cmd.ref
    elif op == "set_priority":
        await set_priority(ctx, cmd.ref, cmd.priority)
        ref = cmd.ref
    elif op == "assign_coordinator":
        ticket = await db.scalar(
            select(c.Ticket)
            .where(c.Ticket.period == p.id, c.Ticket.ref == cmd.ref)
            .with_for_update()
        )
        require(ticket, 404)
        await assign(ctx, ticket, await mf.locked(db, c.Member, cmd.recipient))
        ref = ticket.ref
    elif op == "publish_theme":
        prev = await db.scalar(
            select(c.Theme).where(
                c.Theme.period == p.id, c.Theme.version == p.theme_version
            )
        )
        theme = c.Theme(
            id=ref,
            period=p.id,
            version=(p.theme_version or 0) + 1,
            mandate=cmd.right,
            safe_name=cmd.name,
            palette=cmd.palette,
        )
        if prev:
            theme.mandate = prev.mandate
            theme.brand, theme.brand_hash = prev.brand, prev.brand_hash
            theme.client, theme.client_hash, theme.client_mandate = (
                prev.client,
                prev.client_hash,
                prev.client_mandate,
            )
        if cmd.slot == "brand":
            theme.brand, theme.brand_hash, theme.mandate = (
                png(cmd.logo),
                shape,
                cmd.right,
            )
        else:
            theme.client, theme.client_hash, theme.client_mandate = (
                png(cmd.logo),
                shape,
                cmd.right,
            )
        p.theme_version = theme.version
        db.add(theme)
    elif op in ("end_period", "reconcile"):
        if op == "reconcile":
            witness = await mf.locked(db, c.Checkpoint, cmd.ref)
            require(
                ctx.state.frozen
                and witness.period == p.id
                and witness.result == "verified"
                and witness.verified_by != actor
                and witness.seq == ctx.state.journal_high
                and witness.epoch == ctx.state.epoch,
                409,
            )
            require(
                ctx.workspace.witness is not None and ctx.actor.local_recovery_ready,
                403,
            )
            reviewed = ctx.workspace.witness()
            require(
                reviewed.digest() == witness.inventory_digest
                and reviewed.license_version == ctx.g.license_version,
                409,
            )
            await mf.runtime(db, ctx.workspace.host)
            ctx.g.deadlines.add(utc(reviewed.expires))
            ctx.state.frozen = False
        for m in await db.scalars(
            select(c.Member)
            .where(c.Member.period == p.id, c.Member.revoked.is_(None))
            .order_by(c.Member.person)
            .with_for_update()
        ):
            await close_member(db, m, at)
        await db.execute(
            update(c.Intent)
            .where(c.Intent.period == p.id, c.Intent.status != "delivered")
            .values(status="cancelled")
        )
        await db.execute(
            update(User)
            .where(User.cx_only, User.invitation_token_hash.is_not(None))
            .values(
                invitation_token_hash=None,
                invitation_expires_at=None,
                is_active=False,
                access_version=User.access_version + 1,
            )
        )
        p.ended = at
        p.status = "closed"
        ref = p.id
    else:
        require(False, 422)
    return ref, {}
