"""Detached signatures over exact bytes. This module needs neither database nor broker."""

from __future__ import annotations

import argparse
import csv
from datetime import datetime
import io
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path
from uuid import uuid4
from zipfile import BadZipFile, ZipFile, ZIP_STORED

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FILES = {"events.jsonl", "observations.json", "index.txt", "timeline.csv"}
NAMES = FILES | {"manifest.json", "manifest.sig"}
MAX_SIZE = 32 * 1024 * 1024


def encode(doc) -> bytes:
    return json.dumps(
        doc, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def strict(data: bytes):
    def unique(pairs):
        if len(pairs) != len(dict(pairs)):
            raise ValueError("duplicate key")
        return dict(pairs)

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def key_id(key: Ed25519PublicKey) -> str:
    return sha256(key.public_bytes_raw()).hexdigest()


def make(
    rt,
    ref,
    rows,
    *,
    number=None,
    previous=None,
    period=None,
    checkpoint=None,
    scope=None,
    projected=False,
):
    from app.models.evidence import now
    from app.core.config import settings
    from app.core.audit import _READ_ONLY_AUDIT_ACTIONS
    from app.services.evidence.control import public_row

    aliases: dict[str, str] = {}

    def alias(value):
        if value is None:
            return None
        if number is not None:
            return str(value)
        return aliases.setdefault(str(value), uuid4().hex)

    if projected:
        events = [
            {
                **r,
                **{
                    k: alias(r[k]) if r[k] != "None" else None
                    for k in ("actor", "cause", "event", "operation")
                },
                "references": {k: alias(v) for k, v in r["references"].items()},
            }
            for r in rows
        ]
    else:
        events = [public_row(row, alias) for row in rows]
    counts = Counter(e["outcome"] for e in events)
    stages = Counter(e["stage"] for e in events)
    stream = io.StringIO(newline="")
    csv_out = csv.writer(stream, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    cols = (
        "event",
        "occurred_at",
        "action",
        "stage",
        "outcome",
        "actor",
        "operation",
        "coverage",
    )
    csv_out.writerow(cols)
    index = [
        "Evidence timeline | Partial coverage | Newest or oldest first as selected",
        "Each row references the event in events.jsonl. Reference aliases are local to this package.",
        "Observed access decisions do not establish delivery, current access or compliance.",
        "",
    ]
    for record in events:
        cells = [str(record[col] or "") for col in cols]
        csv_out.writerow(
            [
                "'" + v if v.lstrip().startswith(("=", "+", "-", "@")) else v
                for v in cells
            ]
        )
        index.append(" | ".join(cells[:5]))
    index.extend(
        [
            "",
            "Counts by stage: " + encode(stages).decode(),
            "Counts by outcome: " + encode(counts).decode(),
        ]
    )
    report = {
        "visibility": "partial",
        "limitations": [
            "Filtered snapshot. An absent event does not prove inactivity.",
            "Refusals may be sampled. Transport writes cannot establish recipient acceptance.",
            "Historical events may lack attribution. These observations are not a compliance determination.",
        ],
        "reads_at_issue": settings.AUDIT_LOG_READS,
        "optional_reads_disabled_at_issue": (
            [] if settings.AUDIT_LOG_READS else sorted(_READ_ONLY_AUDIT_ACTIONS)
        ),
        "refusal_sampling": {"action": "authz.denied", "window_seconds": 300, "total": "unknown"},
        "last_checkpoint": checkpoint,
        "outcomes": counts,
        "stages": stages,
        "coverage": Counter(e["coverage"] for e in events),
        "missing_intervals": "unknown",
        "request_scope": scope,
        "query_version": 1,
        "unattributed": sum(e["coverage"] == "unattributed" for e in events),
    }
    files = {
        "events.jsonl": b"".join(encode(e) + b"\n" for e in events),
        "observations.json": encode(report),
        "index.txt": ("\n".join(index) + "\n").encode(),
        "timeline.csv": stream.getvalue().encode(),
    }
    key = rt.signing_key
    manifest = encode(
        {
            "format": 1,
            "projection": 1,
            "key": key_id(key.public_key()),
            "bundle": str(ref),
            "installation": str(rt.installation),
            "epoch": str(rt.epoch),
            "number": number,
            "type": "custody" if number is not None else "evidence",
            "previous": previous,
            "count": len(events),
            "created": now().isoformat(),
            "period": period,
            "files": {
                n: [len(data), sha256(data).hexdigest()] for n, data in files.items()
            },
        }
    )
    buf = io.BytesIO()
    with ZipFile(buf, "w", compression=ZIP_STORED) as z:
        for n, data in files.items():
            z.writestr(n, data)
        z.writestr("manifest.json", manifest)
        z.writestr("manifest.sig", key.sign(manifest))
    if buf.tell() > MAX_SIZE:
        raise ValueError("capacity")
    return buf.getvalue()


def verify(
    data: bytes,
    keys: tuple[Ed25519PublicKey, ...],
    *,
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
) -> dict:
    if (
        len(data) > MAX_SIZE
        or data[-22:-18] != b"PK\x05\x06"
        or not data.startswith(b"PK\x03\x04")
    ):
        raise ValueError("capacity")
    try:
        with ZipFile(io.BytesIO(data)) as z:
            if (
                set(z.namelist()) != NAMES
                or len(z.infolist()) != len(NAMES)
                or z.comment
            ):
                raise ValueError("unexpected archive inventory")
            if any(
                f.compress_type != ZIP_STORED
                or f.file_size != f.compress_size
                or f.file_size > MAX_SIZE
                or f.flag_bits
                or f.extra
                or f.comment
                or f.orig_filename != f.filename
                or (f.external_attr >> 16) & 0o170000 not in (0, 0o100000)
                for f in z.infolist()
            ):
                raise ValueError("invalid member")
            raw = z.read("manifest.json")
            if len(raw) > 32768:
                raise ValueError("manifest too large")
            m = strict(raw)
            if (
                not isinstance(m, dict)
                or type(m.get("format")) is not int
                or type(m.get("projection")) is not int
                or type(m.get("count")) is not int
                or not 0 <= m["count"] <= 10000
                or m.get("format") != 1
                or m.get("projection") != 1
            ):
                raise ValueError("unsupported format")
            trusted = next((key for key in keys if key_id(key) == m.get("key")), None)
            if not trusted:
                raise ValueError("unknown signing key")
            trusted.verify(z.read("manifest.sig"), raw)
            created = datetime.fromisoformat(m["created"])
            if (
                not created.tzinfo
                or (valid_from and created < valid_from)
                or (valid_until and created >= valid_until)
            ):
                raise ValueError("outside trusted period")
            if set(m["files"]) != FILES:
                raise ValueError("missing member")
            for n in FILES:
                blob = z.read(n)
                if [len(blob), sha256(blob).hexdigest()] != m["files"][n]:
                    raise ValueError("invalid content")
                if n == "events.jsonl":
                    if blob.count(b"\n") != m["count"]:
                        raise ValueError("inconsistent count")
                    for line in blob.splitlines():
                        strict(line)
                elif n == "observations.json":
                    obs = strict(blob)
                    if (
                        sum(obs["stages"].values()) != m["count"]
                        or sum(obs["outcomes"].values()) != m["count"]
                    ):
                        raise ValueError("inconsistent totals")
            return m
    except (
        KeyError,
        TypeError,
        BadZipFile,
        InvalidSignature,
        AttributeError,
        RecursionError,
        RuntimeError,
    ) as error:
        raise ValueError("invalid evidence") from error


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify signed files using an independently trusted raw Ed25519 public key"
    )
    parser.add_argument("bundle", type=Path)
    parser.add_argument("key", type=Path)
    parser.add_argument("--valid-from", type=datetime.fromisoformat, required=True)
    parser.add_argument("--valid-until", type=datetime.fromisoformat, required=True)
    args = parser.parse_args()
    if not args.valid_from.tzinfo or not args.valid_until.tzinfo:
        parser.error("timestamps require a time zone")
    try:
        with args.bundle.open("rb") as f:
            doc = verify(
                f.read(MAX_SIZE + 1),
                (Ed25519PublicKey.from_public_bytes(args.key.read_bytes()),),
                valid_from=args.valid_from,
                valid_until=args.valid_until,
            )
        print(json.dumps(dict(signature="valid", coverage="partial", manifest=doc)))
    except (OSError, ValueError):
        parser.exit(
            1, "Verification failed. Check files and independently trusted key.\n"
        )


if __name__ == "__main__":
    main()
