"""Read-only discovery for the implemented directory profile."""

from app.services.scim.protocol import CORE, EXT, MSG, SUB, TYPES, ATTRS, Doc, Error


def listing(rows: list[Doc], total: int | None = None, start: int = 1) -> Doc:
    return {
        "schemas": [MSG + "ListResponse"],
        "Resources": rows,
        "itemsPerPage": len(rows),
        "totalResults": len(rows) if total is None else total,
        "startIndex": start,
    }


def attribute(name: str, *, parent: str = "", group: bool = False) -> Doc:
    multi = name in {
        "members",
        "emails",
        "groups",
        "schemas",
        "attributes",
        "authenticationSchemes",
        "schemaExtensions",
    }
    ro = name in {"id", "meta", "groups"} or parent in {"meta", "groups"}
    kind = (
        "complex"
        if name in SUB
        or name
        in {
            "attributes",
            "authenticationSchemes",
            "schemaExtensions",
            "patch",
            "filter",
            "sort",
            "changePassword",
            "bulk",
            "etag",
        }
        else "boolean"
        if name in {"active", "primary", "supported", "required"}
        else "dateTime"
        if name in {"created", "lastModified"}
        else "reference"
        if name in {"$ref", "location"}
        else "string"
    )
    unique = name in {"id", "userName"} or (name == "displayName" and group)
    result: Doc = dict(
        name=name,
        type=kind,
        multiValued=multi,
        required=unique and name != "id" or name == "value",
        caseExact=name in {"id", "externalId", "$ref"} or parent in {"members", "groups"},
        mutability="readOnly" if ro else "readWrite",
        uniqueness="server" if unique else "none",
        returned="always" if name == "id" else "request" if name == "groups" else "default",
    )
    if kind == "reference":
        result["referenceTypes"] = [
            "User" if parent == "members" else "Group" if parent == "groups" else "uri"
        ]
    if kind == "complex":
        result["subAttributes"] = [attribute(k, parent=name) for k in sorted(SUB.get(name, {"supported"}))]
    return result


def discover(path: str, item: str | None, base: str) -> Doc:
    if path == "ServiceProviderConfig":
        return dict(
            schemas=[CORE + path],
            patch={"supported": True},
            sort={"supported": False},
            filter={"supported": True, "maxResults": 100},
            etag={"supported": True},
            bulk={"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
            changePassword={"supported": False},
            authenticationSchemes=[
                dict(
                    type="oauthbearertoken",
                    name="Provisioning Bearer",
                    primary=True,
                    description="Source-scoped secret issued by a local administrator.",
                )
            ],
        )
    if path == "ResourceTypes":
        rows = [
            dict(
                schemas=[CORE + "ResourceType"],
                id=k[:-1],
                name=k[:-1],
                endpoint="/" + k,
                schema=v,
                schemaExtensions=[{"schema": EXT, "required": False}] if k == "Users" else [],
                meta={"resourceType": "ResourceType", "location": base + "/" + path + "/" + k[:-1]},
            )
            for k, v in TYPES.items()
        ]
    else:
        attrs = {uri: (fields - {EXT}) | {"id", "meta"} for k, uri in TYPES.items() for fields in [ATTRS[k]]}
        attrs[TYPES["Users"]].add("groups")
        attrs[EXT] = SUB[EXT]
        attrs[CORE + "Schema"] = {"id", "name", "description", "attributes"}
        attrs[CORE + "ResourceType"] = {"id", "name", "endpoint", "schema", "schemaExtensions"}
        attrs[CORE + "ServiceProviderConfig"] = {
            "patch",
            "filter",
            "sort",
            "etag",
            "bulk",
            "changePassword",
            "authenticationSchemes",
        }
        rows = [
            dict(
                schemas=[CORE + "Schema"],
                id=uri,
                name="EnterpriseUser" if uri == EXT else uri.split(":")[-1],
                attributes=[attribute(a, group=uri == TYPES["Groups"]) for a in sorted(fields)],
                meta={"resourceType": "Schema", "location": base + "/Schemas/" + uri},
            )
            for uri, fields in attrs.items()
        ]
    if item is None:
        return listing(rows)
    for row in rows:
        if row["id"] == item:
            return row
    raise Error(404)
