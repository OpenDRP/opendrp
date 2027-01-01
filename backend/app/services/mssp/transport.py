"""Dedicated one-message TLS 1.3 channel. No redirects, forwarded identity or session resumption."""

import asyncio
from dataclasses import dataclass
from hashlib import sha256
import ssl
from threading import BoundedSemaphore
from app.core.config import settings
from .dto import Envelope, Answer, require
from .delivery import provider
from .security import fence


@dataclass(frozen=True)
class Profile:
    name: str
    port: int
    chain: str
    key: str
    roots: str  # CA bundle including the current CRL

    def context(self, server=False):
        c = ssl.SSLContext(
            ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
        )
        c.minimum_version = ssl.TLSVersion.TLSv1_3
        c.maximum_version = ssl.TLSVersion.TLSv1_3
        c.verify_mode = ssl.CERT_REQUIRED
        if server:
            c.num_tickets = 0
        else:
            c.hostname_checks_common_name = False
        c.load_cert_chain(self.chain, self.key)
        c.load_verify_locations(cafile=self.roots)
        c.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN
        return c


def pin(writer):
    tls = writer.get_extra_info("ssl_object")
    require(tls and tls.version() == "TLSv1.3" and not tls.session_reused, 403)
    return sha256(tls.getpeercert(binary_form=True)).hexdigest()


async def packet(reader, status):
    raw = await reader.readuntil(b"\r\n\r\n")
    require(len(raw) < 1024, 400)
    first, *parts = raw[:-4].decode("ascii").split("\r\n")
    require(
        first in status
        and len(parts) == 3
        and parts[:2] == ["Content-Type: application/json", "Connection: close"],
        400,
    )
    length = parts[2].removeprefix("Content-Length: ")
    require(
        parts[2].startswith("Content-Length: ")
        and length.isdecimal()
        and len(length) <= 5
        and int(length) <= 32768,
        400,
    )
    return first, await reader.readexactly(int(length))


async def write(writer, first, data):
    require(len(data) <= 32768, 413)
    writer.write(
        (
            first
            + "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
            + str(len(data))
            + "\r\n\r\n"
        ).encode("ascii")
        + data
    )
    await writer.drain()


PATHS = {
    "POST /control/v1/" + p + " HTTP/1.0": p
    for p in ("pair", "sync", "ack", "redeem", "check")
}
OK = "HTTP/1.0 200 OK"


def client(tls, p):
    control = BoundedSemaphore(1)
    reads = BoundedSemaphore(4)

    async def call(path, body):
        gate = reads if path in {"check", "redeem"} else control
        require(gate.acquire(blocking=False), 429)
        try:
            return await send(path, body)
        finally:
            gate.release()

    async def send(path, body):
        first = "POST /control/v1/" + path + " HTTP/1.0"
        require(first in PATHS and body.link == p.link and body.epoch == p.epoch, 403)
        reader, writer = await asyncio.open_connection(
            tls.name, tls.port, ssl=tls.context(), server_hostname=tls.name, limit=32768
        )
        try:
            require(pin(writer) == p.pin, 403)
            fields = body.model_dump(exclude_none=True)
            if body.token:
                fields["token"] = body.token.get_secret_value()
            from pydantic_core import to_json

            await write(writer, first, to_json(fields))
            _, payload = await packet(reader, {OK})
            return Answer.model_validate_json(payload)
        finally:
            writer.close()

    return call


async def listen(host, tls, address, factory):
    require(
        settings.APP_ENV in ("test", "integration") and host.mode == "provider", 403
    )
    fence(host)
    peers = {p.pin: p for p in host.peers}
    limits = {p.link: asyncio.Semaphore(5) for p in host.peers}

    async def serve(reader, writer):
        try:
            async with asyncio.timeout(2):
                p = peers[pin(writer)]
                require(not limits[p.link].locked(), 429)
                async with limits[p.link]:
                    first, raw = await packet(reader, PATHS)
                    msg = Envelope.model_validate_json(raw)
                    require(msg.link == p.link, 403)
                    async with factory() as db:
                        result = await provider(db, host, p, PATHS[first], msg)
                    await write(
                        writer, OK, result.model_dump_json(exclude_none=True).encode()
                    )
        except Exception:
            # Do not echo certificate names, tokens, validation errors or exception text.
            writer.close()
        finally:
            writer.close()

    context = tls.context(True)

    def refresh(connection, name, initial):
        # The host atomically replaces a verified CA/CRL bundle. Never pin
        # a snapshot of the revocation list for the lifetime of the listener.
        if name != tls.name:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        try:
            connection.context = tls.context(True)
        except (OSError, ValueError):
            return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR
        return None

    context.sni_callback = refresh
    return await asyncio.start_server(
        serve,
        address,
        tls.port,
        ssl=context,
        ssl_handshake_timeout=2,
        limit=32768,
    )
