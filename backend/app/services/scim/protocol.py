"""Closed SCIM v2 attribute profile. Never evaluate arbitrary filter paths."""

from __future__ import annotations

import json
import re
import unicodedata
from copy import deepcopy
from typing import Any
from uuid import UUID

CORE = "urn:ietf:params:scim:schemas:core:2.0:"
EXT = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
MSG = "urn:ietf:params:scim:api:messages:2.0:"
USER = CORE + "User"
GROUP = CORE + "Group"
TYPES = {"Users": USER, "Groups": GROUP}
RO = {"id", "meta", "groups"}
NAME = {"formatted": 255, "givenName": 120, "familyName": 120}
ENTERPRISE = {"department": 128, "employeeNumber": 64}
PROFILE = {"displayName": 255, "title": 128, "locale": 35}
ATTRS = {
    "Users": {"userName", "active", "externalId", "name", "emails", EXT, *PROFILE},
    "Groups": {"displayName", "externalId", "members"},
}
SUB = {
    "emails": {"value", "primary", "type"},
    "name": set(NAME),
    EXT: set(ENTERPRISE),
    "members": {"value", "$ref", "type"},
    "groups": {"value", "$ref"},
    "meta": {"resourceType", "created", "lastModified", "location", "version"},
}
CANONICAL = {
    x.lower(): x
    for x in (
        *RO,
        *ATTRS["Users"],
        *ATTRS["Groups"],
        *(y for xs in SUB.values() for y in xs),
        "schemas",
        "op",
        "Operations",
        "path",
        "display",
        "filter",
        "startIndex",
        "count",
        "attributes",
        "excludedAttributes",
        "password",
    )
}
WORK = 'emails[type eq "work"].value'
Doc = dict[str, Any]


class Error(Exception):
    def __init__(self, status: int = 400, kind: str | None = None):
        self.status = status
        self.kind = kind
        super().__init__(status, kind)


class MissingMember(Error):
    def __init__(self, targets: set[str]):
        super().__init__(400, "noTarget")
        self.targets = {uid(v) for v in targets}


def require(ok: object, kind: str = "invalidValue") -> None:
    if not ok:
        raise Error(400, kind)


def string(value: Any, size: int = 255) -> str:
    require(
        isinstance(value, str)
        and 0 < len(value) <= size
        and value.strip()
        and all(unicodedata.category(c) not in {"Cc", "Cs"} for c in value)
    )
    return value


def key(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()


def uid(value: Any) -> UUID:
    try:
        result = UUID(string(value, 36))
    except ValueError:
        raise Error() from None
    require(str(result) == value)
    return result


def obj(pairs: list[tuple[str, Any]]) -> Doc:
    result: Doc = {}
    for name, value in pairs:
        normalized = name.lower()
        canonical = CANONICAL.get(normalized, normalized)
        require(canonical not in result, "invalidSyntax")
        result[canonical] = value
    return result


def parse(raw: bytes, *, placeholder: bool = False) -> Doc:
    def invalid(*_: Any) -> Any:
        raise Error(400, "invalidSyntax")

    def check(value: Any, depth: int) -> None:
        require(depth <= 8, "invalidSyntax")
        if isinstance(value, (list, dict)):
            for child in value.values() if isinstance(value, dict) else value:
                check(child, depth + 1)

    try:
        result = json.loads(
            raw.decode("utf8"), object_pairs_hook=obj, parse_constant=invalid, parse_float=invalid
        )
        require(isinstance(result, dict), "invalidSyntax")
        check(result, 1)
        if placeholder and "password" in result:
            require(len(string(result.pop("password"), 1024).encode()) <= 1024)
        return result
    except (ValueError, RecursionError, UnicodeError):
        raise Error(400, "invalidSyntax") from None


def schema(body: Doc, uri: str, *, extended: bool = False) -> None:
    items = body.get("schemas")
    require(
        isinstance(items, list)
        and all(isinstance(s, str) for s in items)
        and len(set(items)) == len(items)
        and uri in items
        and set(items) <= ({uri, EXT} if extended else {uri})
    )


def path_name(raw: Any, resource: str) -> str:
    s = string(raw, 512)
    prefix = TYPES.get(resource, "") + ":"
    if resource in TYPES and s.lower().startswith(prefix.lower()):
        s = s[len(prefix) :]
    if s.lower().startswith(EXT.lower() + ":"):
        s = EXT + "." + s[len(EXT) + 1 :]
    if s.lower() == EXT.lower():
        return EXT
    if s.startswith(EXT + "."):
        sub = s[len(EXT) + 1 :].lower()
        return EXT + "." + CANONICAL.get(sub, sub)
    return ".".join(CANONICAL.get(x.lower(), x.lower()) for x in s.split("."))


def validate_profile(resource: str, data: Doc, base: str) -> None:
    require(set(data) <= ATTRS[resource])
    if "externalId" in data:
        string(data["externalId"])
    if resource == "Groups":
        string(data.get("displayName"))
        refs = members(data.get("members", []), base)
        require(len(refs) <= 10000)
        data["members"] = [{"value": x} for x in sorted(refs)]
        return
    require(re.fullmatch(r"[!-~]+", string(data.get("userName"))))
    require(type(data.setdefault("active", False)) is bool)
    for k, limit in PROFILE.items():
        if k in data:
            string(data[k], limit)
    for attr, spec in (("name", NAME), (EXT, ENTERPRISE)):
        values = data.get(attr, {})
        require(isinstance(values, dict) and set(values) <= spec.keys())
        for k, value in values.items():
            string(value, spec[k])
    emails = data.get("emails", [])
    require(isinstance(emails, list) and len(emails) <= 3)
    seen = set()
    primary = 0
    for entry in emails:
        require(isinstance(entry, dict) and entry.keys() <= SUB["emails"])
        string(entry.get("value"), 254)
        kind = string(entry.get("type", "work")).lower()
        require(kind in ("work", "home", "other") and kind not in seen)
        seen.add(kind)
        entry["type"] = kind
        require(type(entry.get("primary", False)) is bool)
        primary += int(entry.get("primary", False))
    require(primary <= 1)


def members(items: Any, base: str) -> set[str]:
    require(isinstance(items, list) and len(items) <= 10000)
    ids: set[str] = set()
    for item in items:
        require(isinstance(item, dict) and item.keys() <= SUB["members"] | {"display"})
        identifier = str(uid(item.get("value")))
        require(identifier not in ids and item.get("type", "User") == "User")
        require("$ref" not in item or item["$ref"] == base + "/Users/" + identifier)
        ids.add(identifier)
    return ids


def change(resource: str, method: str, body: Doc, before: Doc, base: str, array_adapter: bool = False) -> Doc:
    if method != "PATCH":
        schema(body, TYPES[resource], extended=resource == "Users")
        result = {k: v for k, v in body.items() if k not in RO | {"schemas"}}
        if method == "PUT":
            for k in ("active", "externalId", "members"):
                if k in before:
                    result.setdefault(k, before[k])
        validate_profile(resource, result, base)
        return result

    schema(body, MSG + "PatchOp")
    ops = body.get("Operations")
    require(body.keys() == {"schemas", "Operations"} and isinstance(ops, list) and 1 <= len(ops) <= 100)
    assert isinstance(ops, list)
    result = deepcopy(before)
    switches: set[bool] = set()
    removed: set[str] = set()
    added: set[str] = set()
    refs = 0
    for operation in ops:
        require(isinstance(operation, dict) and operation.keys() <= {"op", "path", "value"})
        op = string(operation.get("op")).lower()
        require(op in ("add", "replace", "remove"))
        remove = op == "remove"
        value = operation.get("value")
        require(remove or "value" in operation)
        if "path" in operation:
            changes = {string(operation["path"], 512): value}
        else:
            require(not remove and isinstance(value, dict) and value)
            changes = value
        for path, v in changes.items():
            p = path_name(path, resource)
            require(p.split(".")[0] not in RO, "mutability")
            match = re.fullmatch(r'members\[value\s+eq\s+"([^"]+)"\]', p, re.I)
            if resource == "Groups" and (p == "members" or match):
                old = members(result.get("members", []), base)
                if match:
                    require(remove and "value" not in operation, "invalidPath")
                    targets = {str(uid(match[1]))}
                elif remove and "value" not in operation:
                    targets = old
                else:
                    require(not remove or array_adapter and bool(v))
                    targets = members(v, base)
                refs += len(targets)
                require(refs <= 20000)
                if remove:
                    if targets - old:
                        raise MissingMember(targets - old)
                    require(targets, "noTarget")
                    new = old - targets
                else:
                    new = old | targets if op == "add" else targets
                removed.update(old - new)
                added.update(new - old)
                require(not removed & added and len(new) <= 10000)
                result["members"] = [{"value": x} for x in sorted(new)]
                continue
            require(not remove or "value" not in operation)
            if resource == "Users" and p.lower() == WORK.lower():
                emails = result.setdefault("emails", [])
                require(isinstance(emails, list) and all(isinstance(e, dict) for e in emails))
                work = next((e for e in emails if e.get("type", "work") == "work"), None)
                if work is None:
                    require(op == "add", "noTarget")
                    emails.append({"type": "work", "value": v})
                elif remove:
                    emails.remove(work)
                else:
                    work["value"] = v
                continue
            dest = result
            if resource == "Users" and "." in p and p != EXT:
                root, sub = p.rsplit(".", 1)
                require(root in ("name", EXT) and sub in SUB[root], "invalidPath")
                dest = result.setdefault(root, {})
                require(isinstance(dest, dict))
                p = sub
            else:
                require(p in ATTRS[resource], "invalidPath")
            if remove:
                require(
                    p not in {"userName", "active"} and not (resource == "Groups" and p == "displayName"),
                    "mutability",
                )
                require(p in dest, "noTarget")
                del dest[p]
                continue
            if p == "active":
                if array_adapter and v in ("True", "False"):
                    v = v == "True"
                require(type(v) is bool)
                switches.add(v)
                require(len(switches) == 1)
            if op == "add" and p == "emails":
                require(isinstance(v, list) and isinstance(dest.get(p, []), list))
                v = dest.get(p, []) + [e for e in v if e not in dest.get(p, [])]
            dest[p] = v
    validate_profile(resource, result, base)
    return result
