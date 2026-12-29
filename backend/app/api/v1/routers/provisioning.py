"""Isolated provisioning endpoint. No cookie, human or API token fallback."""

from contextlib import asynccontextmanager, suppress
import re
from typing import Annotated
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import APIRouter, Depends, Request, Response
from redis.asyncio import Redis
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.core.config import settings
from app.core.database import engine_kwargs, get_db
from app.services.scim.common import audit, authenticate, endpoint, licensed, locked, now, wire
from app.services.scim.directory import Directory
from app.services.scim.discovery import discover
from app.services.scim.protocol import Doc, Error, MSG, TYPES, obj, parse, require
from app.services.scim.query import projection

router = APIRouter()
MEDIA = "application/scim+json"
KINDS = {x.lower(): x for x in (*TYPES, "ResourceTypes", "ServiceProviderConfig", "Schemas", ".search")}
READ = {"GET"}
METHODS = ["GET", "POST", "PATCH", "PUT", "DELETE", "HEAD", "OPTIONS", "TRACE"]

# Bound the number of admitted requests per time interval across processes.
BUCKET = """
local stamp = redis.call('TIME')
local t = stamp[1]*1000000 + stamp[2]
local old = redis.call('HMGET',KEYS[1],'t','n')
local n = math.min(tonumber(ARGV[1]),(tonumber(old[2]) or tonumber(ARGV[1])) +
 math.max(0,t-(tonumber(old[1]) or t))*ARGV[2]/1000000)
redis.call('ZREMRANGEBYSCORE',KEYS[2],'-inf',t)
if n<1 or redis.call('ZCARD',KEYS[2])>=4 then return 0 end
redis.call('ZADD',KEYS[2],t+120000000,ARGV[3])
redis.call('EXPIRE',KEYS[2],121)
redis.call('HSET',KEYS[1],'t',t,'n',n-1)
redis.call('EXPIRE',KEYS[1],60)
return 1
"""


def separate_connections(parent, directory) -> None:
    """Reserve a bounded pool for the directory, independently of local recovery."""
    from app.core import database

    url = database.engine.url
    if url.get_backend_name() != "postgresql":
        return
    options = engine_kwargs(url.render_as_string(hide_password=False))
    # Four in-flight commands per source. Leave room for authentication
    # and the mandatory refusal audit when all four are waiting on a lock.
    options.update(pool_size=5, max_overflow=0, pool_timeout=2)
    pool = create_async_engine(url, **options)

    async def scoped_session():
        async with AsyncSession(pool, expire_on_commit=False, autoflush=False) as db:
            yield db

    directory.dependency_overrides[get_db] = scoped_session
    lifespan = parent.router.lifespan_context

    @asynccontextmanager
    async def with_directory_pool(app):
        try:
            async with lifespan(app) as state:
                yield state
        finally:
            await pool.dispose()

    parent.router.lifespan_context = with_directory_pool


async def rate(key: str, writing: bool, correlation: str) -> str:
    prefix = "opendrp:scim:{" + key + "}"
    slots = prefix + ":inflight"
    async with Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1) as cache:
        if not await cache.eval(
            BUCKET,
            2,
            prefix + (":w" if writing else ":r"),
            slots,
            10 if writing else 20,
            1 if writing else 2,
            correlation,
        ):
            raise Error(429)
    return slots


def single(req: Request, name: str) -> str | None:
    values = req.headers.getlist(name)
    require(len(values) <= 1, "invalidSyntax")
    return values[0] if values else None


def answer(status: int, data: Doc, *, etag: bool = False, allow: str = "") -> Response:
    headers = {"Cache-Control": "no-store, no-transform", "X-Content-Type-Options": "nosniff"}
    if status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    if status == 405:
        headers["Allow"] = allow
    if status in (429, 503):
        headers["Retry-After"] = "5"
    meta = data.get("meta", {})
    if etag and meta.get("version"):
        headers["ETag"] = meta["version"]
    if status == 201 and "location" in meta:
        headers["Location"] = meta["location"]
    raw = b"" if status in (204, 304) else wire(data)
    if len(raw) > 8 * 1024 * 1024:
        raise Error(400, "tooMany")
    return Response(content=raw, status_code=status, headers=headers, media_type=MEDIA if raw else None)


def failure(error: Error, correlation: str, allow: str = "") -> Response:
    body = {
        "schemas": [MSG + "Error"],
        "status": str(error.status),
        "detail": "Directory request refused. Reference " + correlation,
    }
    if error.kind:
        body["scimType"] = error.kind
    return answer(error.status, body, allow=allow)


def route(path: str) -> tuple[str, str | None, bool, set[str]]:
    elements = path.removesuffix("/").split("/")
    if len(elements) > 2 or (path and not elements[0]) or len(elements) == 2 and not elements[1]:
        raise Error(404)
    if elements[0].lower() == "bulk":
        raise Error(501)
    name = KINDS.get(elements[0].lower(), "" if not elements[0] else None)
    item = elements[1] if len(elements) == 2 else None
    if name is None or (item and name in (".search", "ServiceProviderConfig")):
        raise Error(404)
    if name == ".search" or name in TYPES and item and item.lower() == ".search":
        return "" if name == ".search" else name, None, True, {"POST"}
    if name not in TYPES:
        return name, item, False, READ
    return name, item, False, {"GET", "PUT", "DELETE", "PATCH"} if item else {"GET", "POST"}


async def document(req: Request, limit: int, placeholder: bool) -> Doc:
    if single(req, "content-encoding") is not None:
        raise Error(415)
    if limit and not re.fullmatch(
        r'application/(scim\+)?json(\s*;\s*charset="?utf-8"?)?', (single(req, "content-type") or "").lower()
    ):
        raise Error(415)
    raw = bytearray()
    async for chunk in req.stream():
        if len(raw) + len(chunk) > limit:
            raise Error(413)
        raw.extend(chunk)
    return parse(bytes(raw)) if limit else {}


@router.api_route("/v2", methods=METHODS, include_in_schema=False)
@router.api_route("/v2/{path:path}", methods=METHODS, include_in_schema=False)
async def provisioning(
    request: Request, db: Annotated[AsyncSession, Depends(get_db)], path: str = ""
) -> Response:
    cid = uuid4().hex
    allow = ""
    slots = None
    try:
        origin = urlsplit(endpoint())
        if (
            request.scope["scheme"] != "https"
            or (single(request, "host") or "").lower() != origin.netloc.lower()
        ):
            raise Error(403)
        raw_path = request.scope.get("raw_path", b"")
        if len(raw_path) + len(request.scope["query_string"]) > 8192:
            raise Error(413)
        require(not re.search(rb"%(?!3[aA])", raw_path) and "//" not in path)
        token = single(request, "authorization") or ""
        if not re.fullmatch(r"(?i:Bearer) scim\.[a-f0-9]{32}\.[\w-]{43}", token, re.ASCII):
            raise Error(401)
        token = token[7:]
        method = request.method
        name, item, search, methods = route(path)
        writing = method != "GET" and not search
        allow = ", ".join(sorted(methods))
        if method not in methods:
            raise Error(405)
        if not any(
            v.split(";")[0].strip().lower() in (MEDIA, "application/json", "application/*", "*/*")
            for v in (single(request, "accept") or "*/*").split(",")
        ):
            raise Error(406)
        params = obj(request.query_params.multi_items())
        require(not search or not params)
        limit = (
            16384 if search else 0 if method in {"GET", "DELETE"} else 65536 if name == "Users" else 2097152
        )
        # Receive bounded data before taking the writer lock. Never await a client under the lock.
        body = await document(request, limit, method in ("PUT", "POST") and name == "Users" and not search)
        # Throttle the source across keys before entering the shared writer.
        # The preliminary read grants no authority and must not survive a wait.
        async with AsyncSession(db.bind) as probe:
            candidate, _ = await authenticate(probe, token, preliminary=True)
            source_id = candidate.id
        slots = await rate(str(source_id), writing, cid)
        policy = await locked(db)
        source, cred = await authenticate(db, token)
        if "password" in body:
            require(source.profile == "okta" and method == "POST" and name == "Users" and not search)
            value = body.pop("password")
            require(isinstance(value, str) and 0 < len(value.encode()) <= 1024)
        if source.id != source_id:
            raise Error(401)
        licensed_now = await licensed(db, source.installation_id)
        limited = not licensed_now
        scopes = set(cred.scopes)
        required = (
            ("W" if name == "Users" else "H")
            if writing
            else ("U" if name == "Users" else "G" if name == "Groups" else "UG" if not name else "D")
        )
        if (
            (not limited and not set(required) <= scopes)
            or limited
            and (not writing or not item or "X" not in scopes)
        ):
            raise Error(403)
        if writing and source.state != "active":
            raise Error(409)
        service = Directory(db, source, cred, policy, cid, limited)
        match = single(request, "if-match")
        operation_id = single(request, "idempotency-key")
        if operation_id is not None:
            require(bool(re.fullmatch(r"[0-9A-Za-z_-]{1,80}", operation_id)))
            operation_id = "scim-" + operation_id
        data: Doc
        status = 200
        if writing:
            status, data = await service.modify(name, item, method, body, params, match, operation_id)
        elif name and name not in TYPES:
            if "filter" in params:
                raise Error(403)
            data = discover(name, item, endpoint())
        elif not item:
            data = await service.page(name, body if search else params, search)
        else:
            require(params.keys() <= {"attributes", "excludedAttributes"})
            row = await service.item(name, item)
            selector = projection(name, params, False, service.groups)
            include_groups = selector[0] and any(
                f == "groups" or f.startswith("groups.") for f in selector[1]
            )
            refs = (await service.links(name, [row.id]))[row.id] if name == "Groups" or include_groups else []
            data = service.render(name, row, refs, selector)
            none = single(request, "if-none-match")
            if none and (none == "*" or service.representation_tag in {x.strip() for x in none.split(",")}):
                status = 304
        response = (
            failure(Error(status, data.get("kind")), cid)
            if status >= 400
            else answer(status, data, etag=method != "PUT")
        )
        if status in (200, 201, 304) and method != "PUT" and (item or status == 201) and not search:
            if service.representation_tag:
                response.headers["ETag"] = service.representation_tag
            if status == 201 and service.location:
                response.headers["Location"] = service.location
        if status < 400:
            await audit(
                db,
                method + "." + (name or "directory"),
                cid,
                "ok",
                source_id=str(source.id),
                revision=policy.revision,
                key_id=cred.key_id,
            )
        cred.last_used = now()
        source.last_success = now()
        await db.flush()
        await authenticate(db, token)
        if await licensed(db, source.installation_id) != licensed_now:
            raise Error(403)
        await db.commit()
        return response
    except Error as exc:
        error = exc
    except IntegrityError:
        error = Error(409, "uniqueness")
    except Exception:
        error = Error(503)
    finally:
        # Release SQL locks before any network cleanup, also on cancellation.
        if db.in_transaction():
            await db.rollback()
        if slots:
            # Expiring leases cover a dead worker or a transient cache outage.
            with suppress(Exception):
                async with Redis.from_url(
                    settings.REDIS_URL, socket_connect_timeout=1, socket_timeout=1
                ) as cache:
                    await cache.zrem(slots, cid)
    try:
        await audit(db, "request", cid, "refused", status=error.status)
        await db.commit()
    except Exception:
        await db.rollback()
        error = Error(503)
    return failure(error, cid, allow)
