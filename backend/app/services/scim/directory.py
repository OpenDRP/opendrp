"""SCIM resource operations under the installation writer lock."""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.access import AccessPolicy
from app.models.scim import Change, Credential, Group, Member, Person, Source
from app.services.identity import utc
from app.services.scim.common import digest, endpoint, fields, now, record, touch
from app.services.scim.discovery import listing
from app.services.scim.lifecycle import alarm, bindings, provision, replace_members, stop
from app.services.scim.protocol import (
    Doc,
    Error,
    EXT,
    TYPES,
    MSG,
    MissingMember,
    change,
    key,
    require,
    schema,
    uid,
)
from app.services.scim.query import conditions, number, project, projection


def iso(date: datetime) -> str:
    return utc(date).isoformat().replace("+00:00", "Z")


def ids(data: Doc) -> set[UUID]:
    return {uid(x["value"]) for x in data.get("members", [])}


def validate_reduction(name: str, method: str, data: Doc, prior: Doc, body: Doc) -> None:
    if method == "DELETE":
        return
    if name == "Users":
        ok = data == {**prior, "active": False}
        if method == "PATCH":
            for op in body["Operations"]:
                ok &= op["op"].lower() == "replace" and (
                    op.get("path", "").lower() == "active"
                    and op["value"] is False
                    or "path" not in op
                    and op["value"] == {"active": False}
                )
    else:
        ok = data == {**prior, "members": data["members"]} and ids(data) < ids(prior)
        if method == "PATCH":
            ok &= all(
                op["op"].lower() == "remove"
                and (
                    op["path"].lower().startswith("members[")
                    or op["path"].lower() == "members"
                    and op.get("value")
                )
                for op in body["Operations"]
            )
    if not ok:
        raise Error(403)


class Directory:
    def __init__(
        self,
        db: AsyncSession,
        source: Source,
        credential: Credential,
        policy: AccessPolicy,
        correlation: str,
        limited: bool,
    ):
        self.db, self.s, self.c, self.policy = db, source, credential, policy
        self.base, self.correlation, self.limited = endpoint(), correlation, limited
        self.groups = "G" in credential.scopes
        self.representation_tag: str | None = None
        self.location: str | None = None

    async def links(self, name: str, keys: list[UUID]) -> dict[UUID, list[Doc]]:
        rows: dict[UUID, list[Doc]] = {i: [] for i in keys}
        left, right = (
            (Member.group_id, Member.person_id) if name == "Groups" else (Member.person_id, Member.group_id)
        )
        if keys:
            for item, ref in await self.db.execute(
                select(left, right)
                .where(Member.source_id == self.s.id, left.in_(keys), Member.requested.is_(True))
                .order_by(left, right)
            ):
                rows[item].append({"value": str(ref)})
        return rows

    def attributes(self, row: Person | Group, refs: list[Doc]) -> Doc:
        result: Doc = {"externalId": row.external_id} if row.external_id is not None else {}
        if isinstance(row, Person):
            result.update(row.profile, userName=row.user_name, active=row.active)
        else:
            result.update(displayName=row.display_name, members=refs)
        return result

    def render(self, name: str, row: Person | Group, refs: list[Doc], selector: tuple[bool, set[str]]) -> Doc:
        data = self.attributes(row, refs)
        location = self.base + "/" + name + "/" + str(row.id)
        if (
            name == "Users"
            and refs is not None
            and selector[0]
            and any(x == "groups" or x.startswith("groups.") for x in selector[1])
        ):
            data["groups"] = [{**x, "$ref": self.base + "/Groups/" + x["value"]} for x in refs]
        tag = (
            '"'
            + digest(
                [
                    "scim-v1",
                    str(self.s.generation),
                    location,
                    row.version,
                    selector[0],
                    sorted(selector[1]),
                    data.get("groups"),
                ]
            )
            + '"'
        )
        data.update(
            id=str(row.id),
            schemas=[TYPES[name]] + ([EXT] if EXT in data else []),
            meta=dict(
                resourceType=name[:-1],
                created=iso(row.created_at),
                lastModified=iso(row.updated_at),
                location=location,
                version=tag,
            ),
        )
        # Preserve HTTP validators even when response projection omits meta.
        self.representation_tag, self.location = tag, location
        return project(data, *selector)

    async def page(self, name: str, params: Doc, search: bool) -> Doc:
        if search:
            schema(params, MSG + "SearchRequest")
        require(
            params.keys()
            <= {"filter", "count", "startIndex", "attributes", "excludedAttributes"}
            | ({"schemas"} if search else set())
        )
        count = max(0, number(params["count"], search)) if "count" in params else 100
        start = max(1, number(params["startIndex"], search)) if "startIndex" in params else 1
        require(count <= 100 and ("filter" not in params or isinstance(params["filter"], str)))
        offset, total = start - 1, 0
        result: list[Doc] = []
        for kind in [name] if name else ["Users", "Groups"]:
            selector = projection(kind, params, search, self.groups)
            model: Any = Person if kind == "Users" else Group
            predicates = conditions(kind, self.s.id, params.get("filter"), combined=not name)
            size = await self.db.scalar(select(func.count()).select_from(model).where(*predicates)) or 0
            total += size
            if size > offset and len(result) < count:
                rows: list[Any] = list(
                    await self.db.scalars(
                        select(model)
                        .where(*predicates)
                        .order_by(model.id)
                        .offset(offset)
                        .limit(count - len(result))
                    )
                )
                attr = "groups" if kind == "Users" else "members"
                show = (
                    any(x == attr or x.startswith(attr + ".") for x in selector[1])
                    if selector[0]
                    else (kind == "Groups" and attr not in selector[1])
                )
                refs = await self.links(kind, [x.id for x in rows]) if show else {}
                result.extend(self.render(kind, x, refs.get(x.id, []), selector) for x in rows)
            offset = max(0, offset - size)
        return listing(result, total, start)

    async def item(self, name: str, item: str) -> Person | Group:
        model: Any = Person if name == "Users" else Group
        row = await self.db.scalar(
            select(model)
            .where(model.id == uid(item), model.source_id == self.s.id, model.deleted_at.is_(None))
            .with_for_update()
        )
        if row is None:
            raise Error(404)
        return row

    async def modify(
        self,
        name: str,
        item: str | None,
        method: str,
        body: Doc,
        params: Doc,
        condition: str | None,
        operation_id: str | None,
    ) -> tuple[int, Doc]:
        require(params.keys() <= {"attributes", "excludedAttributes"})
        selector = projection(name, params, False, self.groups)
        if self.limited and (params or not item):
            raise Error(403)
        operation = method + "." + name
        fingerprint = digest([operation, item, body, params, condition])
        if operation_id:
            prior = await self.db.scalar(
                select(Change).where(
                    Change.source_id == self.s.id,
                    Change.generation == self.s.generation,
                    Change.operation_id == operation_id,
                )
            )
            if prior:
                if self.limited and not prior.effect.get("verified_reduction"):
                    raise Error(403)
                if prior.digest != fingerprint or prior.outcome == "incident" or not prior.target_id:
                    raise Error(409)
                if method == "DELETE":
                    return 204, {}
                resource = await self.item(name, str(prior.target_id))
                if prior.effect["version"] != resource.version:
                    raise Error(409)
                return await self.response(method, name, resource, selector, params)
        at = now()
        row = await self.item(name, item) if item else None
        refs = (await self.links(name, [row.id]))[row.id] if row and name == "Groups" else []
        before = self.attributes(row, refs) if row else {}
        if condition:
            if (
                not row
                or condition != "*"
                and self.render(name, row, refs, (False, set()))["meta"]["version"]
                not in {x.strip() for x in condition.split(",")}
            ):
                raise Error(412)
        deleting = method == "DELETE"
        try:
            data = (
                {}
                if deleting
                else change(name, method, body, before, self.base, self.s.profile == "entra-array")
            )
        except MissingMember as missing:
            if self.limited:
                raise Error(403) from None
            if not isinstance(row, Group):
                raise Error()
            known = set(
                await self.db.scalars(
                    select(Person.id).where(
                        Person.id.in_(missing.targets),
                        Person.source_id == self.s.id,
                        Person.deleted_at.is_(None),
                    )
                )
            )
            if known != missing.targets:
                raise Error()
            blocked = set(
                await self.db.scalars(
                    select(Member.person_id).where(Member.group_id == row.id, Member.person_id.in_(known))
                )
            )
            for identifier in known - blocked:
                self.db.add(
                    Member(
                        **fields(self.s, at),
                        group_id=row.id,
                        person_id=identifier,
                        requested=False,
                        state="withdrawn",
                        positive_after=at,
                        generation=self.s.generation,
                        last_removed_version=row.version,
                    )
                )
            await record(
                self.db,
                self.policy,
                self.s,
                "absent_edge",
                row.id,
                fingerprint,
                self.correlation,
                "changed" if known - blocked else "unchanged",
                {"version": row.version, "missing": len(known)},
                key_id=self.c.key_id,
            )
            return 400, {"kind": "noTarget"}
        if self.limited:
            validate_reduction(name, method, data, before, body)
        changed = data != before
        removing = ids(before) - ids(data)
        pausing = isinstance(row, Person) and (deleting or before["active"] and not data["active"])
        replaced = bool(row and not deleting and before.get("externalId") != data.get("externalId"))
        bound = await bindings(self.db, self.s, {row.id} if isinstance(row, Person) else removing)
        changed_anchor = replaced and any(b.anchor_id for _, b in bound)
        losses = frozenset(
            b.user_id
            for _, b in bound
            if b.user_id
            and b.admission not in {"blocked", "ended"}
            and (pausing or removing or changed_anchor)
        )
        incident = await alarm(self.db, self.s, losses, at)
        if incident:
            self.s.state = "incident"
            await record(
                self.db,
                self.policy,
                self.s,
                operation,
                row.id if row else None,
                fingerprint,
                self.correlation,
                "incident",
                {"version": row.version if row else 0},
                key_id=self.c.key_id,
                op_id=operation_id,
                losses=losses,
                incident=incident,
            )
            return 409, {}
        if row is None:
            row = Person(**fields(self.s, at)) if name == "Users" else Group(**fields(self.s, at))
            self.db.add(row)
        elif changed:
            touch(row, at)
        if deleting:
            row.deleted_at = at
            row.external_id = None
            row.comparison_key = str(row.id)
            if isinstance(row, Person):
                row.user_name, row.profile, row.work_mail = str(row.id), {}, None
            else:
                row.display_name = str(row.id)
        else:
            row.external_id = data.get("externalId")
        if isinstance(row, Person):
            row.active = not deleting and data["active"]
            if not deleting:
                row.user_name = data["userName"]
                row.comparison_key = key(row.user_name)
                row.profile = {k: v for k, v in data.items() if k not in {"active", "externalId", "userName"}}
                row.work_mail = next(
                    (key(m["value"]) for m in data.get("emails", []) if m["type"] == "work"), None
                )
            if not item:
                await self.db.flush()
                await provision(self.db, self.s, row, at)
            elif pausing or changed_anchor:
                for period, binding in bound:
                    await stop(
                        self.db, self.s, period, binding, at, terminal=deleting, quarantine=changed_anchor
                    )
                    if changed_anchor:
                        from app.models.scim import Anchor

                        await self.db.execute(
                            update(Anchor)
                            .where(Anchor.person_id == row.id)
                            .values(
                                state="conflict", retired_at=at, updated_at=at, version=Anchor.version + 1
                            )
                        )
                        period.reason = "anchor_changed"
                if deleting:
                    affected = select(Member.group_id).where(
                        Member.person_id == row.id, Member.requested.is_(True)
                    )
                    await self.db.execute(
                        update(Group)
                        .where(Group.id.in_(affected))
                        .values(version=Group.version + 1, updated_at=at)
                    )
                    await self.db.execute(
                        update(Member)
                        .where(Member.person_id == row.id)
                        .values(state="retired", requested=False, version=Member.version + 1, updated_at=at)
                    )
            elif row.active and not before["active"]:
                for period, binding in bound:
                    if period.state == "suspended":
                        period.state = "return_pending"
                        touch(period, at)
        else:
            if not deleting:
                row.display_name = data["displayName"]
                row.comparison_key = key(row.display_name)
            await self.db.flush()
            await replace_members(self.db, self.s, row, ids(before), ids(data), at, deleting=deleting)
        await record(
            self.db,
            self.policy,
            self.s,
            operation,
            row.id,
            fingerprint,
            self.correlation,
            "changed" if changed else "unchanged",
            {"version": row.version, "verified_reduction": self.limited},
            key_id=self.c.key_id,
            op_id=operation_id,
            losses=losses,
        )
        return await self.response(method, name, row, selector, params)

    async def response(
        self, method: str, name: str, row: Person | Group, selector: tuple[bool, set[str]], params: Doc
    ) -> tuple[int, Doc]:
        if method == "DELETE" or method == "PATCH" and (self.limited or name == "Groups" and not params):
            return 204, {}
        if self.limited:
            # PUT may echo only the identifying field supplied in this request,
            # never a stored profile, external identifier or group membership.
            data = self.render(name, row, [], (False, set()))
            visible = (
                {"schemas", "id", "meta", "userName", "active"}
                if name == "Users"
                else {"schemas", "id", "meta", "displayName"}
            )
            return 200, {k: v for k, v in data.items() if k in visible}
        refs = (
            (await self.links(name, [row.id]))[row.id]
            if name == "Groups" or selector[0] and self.groups
            else []
        )
        return (201 if method == "POST" else 200), self.render(name, row, refs, selector)
