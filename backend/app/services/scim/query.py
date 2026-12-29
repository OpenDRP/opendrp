"""Typed, source-constrained queries and projections for the SCIM profile."""

from __future__ import annotations

import json
import re
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.sql.elements import ColumnElement

from app.models.scim import Group, Member, Person
from app.services.scim.protocol import ATTRS, EXT, SUB, WORK, Doc, Error, key, path_name, require, string, uid

COMMON = {"id", "externalId", "meta", "schemas"}
TERM = re.compile(r'(emails\[type eq "work"\]\.value|[\w.:\-$]+)\s+eq\s+', re.I)


def conditions(
    resource: str, source: UUID, text: Any, *, combined: bool = False
) -> list[ColumnElement[bool]]:
    model = Person if resource == "Users" else Group
    tests = [model.source_id == source, model.deleted_at.is_(None)]
    if text is None:
        return tests
    try:
        rest = string(text, 2048).strip()
        require(len(rest.encode()) <= 2048)
        for _ in range(4):
            token = TERM.match(rest)
            require(token)
            assert token is not None
            attr = path_name(token[1], resource)
            raw = rest[token.end() :]
            value, size = json.JSONDecoder().raw_decode(raw)
            if attr == "id":
                tests.append(model.id == uid(value))
            elif attr == "externalId":
                tests.append(model.external_id == string(value))
            elif attr == "meta.resourceType":
                if string(value).lower() != resource[:-1].lower():
                    tests.append(model.id.is_(None))
            elif combined:
                raise Error()
            elif attr == ("userName" if resource == "Users" else "displayName"):
                tests.append(model.comparison_key == key(string(value)))
            elif resource == "Users" and attr == "active":
                require(type(value) is bool)
                tests.append(Person.active == value)
            elif resource == "Users" and attr.lower() == WORK.lower():
                tests.append(Person.work_mail == key(string(value, 254)))
            elif resource == "Groups" and attr == "members.value":
                tests.append(
                    select(Member.id)
                    .where(
                        Member.source_id == source,
                        Member.group_id == Group.id,
                        Member.requested.is_(True),
                        Member.person_id == uid(value),
                    )
                    .exists()
                )
            else:
                raise Error()
            if not raw[size:].strip():
                return tests
            sep = re.match(r"\s+and\s+", raw[size:], re.I)
            if not sep:
                raise Error()
            rest = raw[size + sep.end() :]
    except (ValueError, Error, RecursionError):
        pass
    raise Error(400, "invalidFilter")


def number(x: Any, body: bool) -> int:
    if not body:
        require(isinstance(x, str) and re.fullmatch(r"-?[0-9]{1,10}", x))
        x = int(x)
    require(type(x) is int and -(2**31) <= x < 2**31)
    return x


def projection(resource: str, params: Doc, body: bool, groups: bool) -> tuple[bool, set[str]]:
    include = "attributes" in params
    require(not include or "excludedAttributes" not in params)
    raw = params.get("attributes" if include else "excludedAttributes", [] if body else "")
    if not body:
        require(isinstance(raw, str))
        raw = raw.split(",") if raw else []
    require(isinstance(raw, list) and len(raw) <= 32 and (raw or not include))
    selected = set()
    for value in raw:
        name = path_name(string(value, 512).strip(), resource)
        allowed = COMMON | ATTRS[resource] | ({"groups"} if resource == "Users" else set())
        if name not in allowed:
            root, _, sub = name.rpartition(".")
            require(root in allowed and sub in SUB.get(root, set()))
        if (name == "groups" or name.startswith("groups.")) and not groups:
            raise Error(403)
        selected.add(name)
    return include, selected


def project(data: Doc, include: bool, fields: set[str]) -> Doc:
    def partial(x: Doc, children: set[str]) -> Doc:
        return {k: v for k, v in x.items() if (k in children) == include}

    result: Doc = {}
    for name, value in data.items():
        children = {x[len(name) + 1 :] for x in fields if x.startswith(name + ".")}
        if name in ("id", "schemas") or name in fields and include:
            result[name] = value
        elif children and name not in fields:
            result[name] = (
                [partial(x, children) for x in value] if isinstance(value, list) else partial(value, children)
            )
        elif not include and name not in fields and name != "groups":
            result[name] = value
    if EXT in result.get("schemas", ()) and EXT not in result:
        result["schemas"] = [v for v in result["schemas"] if v != EXT]
    return result
