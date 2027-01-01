"""Offline v0.10.0 backup -> disabled, verified v0.11.x, v0.12.0, v0.12.1 or v0.12.2 backup. Never use a live database.

Requires Docker with local trusted images and Python 3.12 with cryptography.
Only trusted, offline PostgreSQL archives from a quiesced single installation
are supported. The new manifest is the last file written and marks completion.
"""

import argparse
import ast
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

OLD = "0001_initial_schema"
NEW = "0015_customer_experience"
CX_TABLES = {
    "cx_state",
    "cx_period",
    "cx_mandate",
    "cx_package",
    "cx_theme",
    "cx_member",
    "cx_publication",
    "cx_recipient",
    "cx_ticket",
    "cx_event",
    "cx_goal",
    "cx_command",
    "cx_intent",
    "cx_inbox",
    "cx_checkpoint",
}
MF_TABLES = {
    "mf_runtime",
    "mf_customer",
    "mf_link",
    "mf_peer",
    "mf_offer",
    "mf_slot",
    "mf_assignment",
    "mf_actor",
    "mf_request",
    "mf_decision",
    "mf_grant",
    "mf_meeting",
    "mf_command",
    "mf_outbox",
    "mf_inbox",
    "mf_checkpoint",
}
EO_TABLES = {
    "ops_read_clock",
    "ops_access",
    "ops_command",
    "ops_incident",
    "ops_policy",
    "ops_reconciliation",
    "ops_cycle",
    "ops_link",
    "ops_scope",
    "ops_state",
    "ops_fact",
    "ops_intent",
    "ops_responsibility",
    "ops_task",
    "ops_edge",
    "ops_inbox",
}
EAC_TABLES = {
    "audit_attempts",
    "audit_bundles",
    "audit_deliveries",
    "audit_holds",
    "audit_intents",
    "audit_purges",
    "audit_scope_state",
    "audit_case_items",
    "audit_consents",
    "audit_segment_items",
}
EAM_TABLES = {
    "eam_scim_sources",
    "eam_scim_credentials",
    "eam_scim_users",
    "eam_scim_groups",
    "eam_scim_members",
    "eam_scim_periods",
    "eam_scim_anchors",
    "eam_scim_bindings",
    "eam_scim_mappings",
    "eam_scim_evidence",
    "eam_scim_changes",
    "eam_scim_impacts",
    "eam_scim_incidents",
    "eam_scim_reconciliations",
    "eam_scim_outbox",
    "eam_policy",
    "eam_roles",
    "eam_user_groups",
    "eam_asset_groups",
    "eam_role_actions",
    "eam_user_group_members",
    "eam_asset_group_members",
    "eam_assignments", "eam_limits", "eam_candidates", "eam_paths", "eam_delegated", "eam_receipts",
    "eam_report_proofs",
    "eam_report_assets",
    "eam_report_recipients",
    "eam_report_files",
    "eam_reviews",
    "eam_review_decisions",
    "eam_identity_providers",
    "eam_identity_links",
    "eam_identity_mappings",
    "eam_identity_memberships",
    "eam_identity_sessions",
    "eam_session_policies",
    "eam_family_assurance",
    "eam_provider_assurance_profiles",
    "eam_session_proof_receipts",
}
POSTGRES = "postgres:17-alpine"
LIMIT = 512 * 1024**2
PDF = re.compile(r"[A-Za-z0-9_][-A-Za-z0-9_.]*\.pdf")
ENC = [
    "smtp_password",
    "smtp_from_email",
    "alert_recipient_email",
    "telegram_bot_token",
    "webhook_url",
    "webhook_secret",
    "urlscan_api_key",
]
CHANNEL = ENC + ["smtp_host", "smtp_user", "telegram_chat_ids"]
FLAGS = ["email_alerts_enabled", "telegram_alerts_enabled", "webhook_alerts_enabled"]
RESET = [
    "api_version",
    "manifest",
    "readiness",
    "last_seen_at",
    "info",
    "last_error",
    "token_hash",
    "token_prefix",
    "token_created_at",
    "token_last_used_at",
]
KEYS = ["credential_ref", "api_key_encrypted", "api_key_hint"]
DIFF = {
    "drp_audit_logs": ["envelope_version", "operation_id", "cause_id", "recorded_at", "actor_kind", "stage", "outcome", "event_class", "context"],
    "drp_connectors": RESET + ["status", "addon"],
    "source_accounts": KEYS + ["access_state", "policy"],
    "system_settings": CHANNEL + FLAGS,
    "users": ["totp_secret", "access_mode", "access_version", "local_recovery_ready"],
    "service_api_tokens": ["revoked_at"],
    "drp_refresh_families": ["revoked", "revoked_at", "revoked_reason"],
    "alert_recipient_state": ["lease_token", "lease_expires_at"],
    "jobs": ["lease_token", "lease_expires_at", "session_authority"],
    "alert_deliveries": ["lease_token", "locked_at"],
    "alembic_version": ["version_num"],
    "reports": ["template", "sections", "branding_version"],
}


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def target_version():
    """Bind the target image and output manifest to a reviewed schema."""
    source = Path(__file__).resolve().parents[1] / "backend/app/__init__.py"
    try:
        versions = [
            ast.literal_eval(node.value)
            for node in ast.parse(source.read_text(encoding="utf-8")).body
            if isinstance(node, ast.Assign) and any(
                isinstance(name, ast.Name) and name.id == "__version__" for name in node.targets
            )
        ]
    except (SyntaxError, ValueError):
        raise Refused("Invalid platform version declaration") from None
    if len(versions) == 1 and isinstance(version := versions[0], str):
        if version in {"0.12.0", "0.12.1", "0.12.2"} or re.fullmatch(r"0\.11\.(0|[1-9][0-9]*)", version):
            return version
    raise Refused("This importer requires a v0.11.x, v0.12.0, v0.12.1 or v0.12.2 checkout")


TARGET_VERSION = target_version()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def record(data):
    return f"{len(data)} {digest(data)}"


def read_bundle(path, version="0.10.0", revision=OLD):
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size < 1024,
        "Invalid manifest",
    )
    lines = path.read_text("ascii").splitlines()
    require(all("=" in line for line in lines), "Invalid manifest format")
    meta = dict(line.split("=", 1) for line in lines)
    require(
        len(lines) == 5
        and set(meta) == {"id", "version", "revision", "database", "reports"},
        "Unknown manifest format",
    )
    stamp = meta["id"]
    require(
        re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-v1", stamp)
        and path.name == f"opendrp-{stamp}.manifest",
        "Unexpected ID",
    )
    require(
        (meta["version"], meta["revision"]) == (version, revision),
        "Unsupported source version or revision",
    )

    def part(name, key):
        file = path.with_name(name)
        require(
            file.is_file() and not file.is_symlink() and file.stat().st_size <= LIMIT,
            "Missing or oversized archive",
        )
        data = file.read_bytes()
        require(record(data) == meta[key], "Archive size or checksum mismatch")
        return data

    dump = part(f"opendrp-{stamp}.dump", "database")
    require(dump.startswith(b"PGDMP"), "Expected a PostgreSQL custom archive")
    files = {}
    excluded = []
    name = f"reports-{stamp}.tgz"
    if meta["reports"] == "none":
        require(not path.with_name(name).exists(), "Undeclared report store")
    else:
        with tarfile.open(fileobj=io.BytesIO(part(name, "reports")), mode="r:gz") as tf:
            size = 0
            for item in tf:
                if item.isdir() and item.name == "reports":
                    continue
                size += item.size
                require(
                    item.isfile()
                    and size <= LIMIT
                    and item.name.startswith("reports/"),
                    "Invalid report archive member",
                )
                key = item.name[8:]
                if key in {
                    "celerybeat-schedule.db",
                    "celerybeat-schedule",
                    "celerybeat-schedule.db-shm",
                    "celerybeat-schedule.db-wal",
                }:
                    excluded.append(key)
                    continue
                require(
                    PDF.fullmatch(key) and key not in files,
                    "Unknown or duplicate report file",
                )
                files[key] = tf.extractfile(item).read()
                require(files[key].startswith(b"%PDF-"), "Invalid PDF")
    return dump, files, excluded


def docker(*args, data=None, env=None):
    result = subprocess.run(
        ["docker", *args],
        input=data,
        check=False,
        capture_output=True,
        timeout=300,
        env={**os.environ, **(env or {})},
    )
    require(
        result.returncode == 0,
        f"Docker {args[0]} failed during {args[2] if args[0] == 'image' else 'isolated operation'}",
    )
    return result.stdout


def sql(cid, statement, db="work"):
    return (
        docker(
            "exec",
            "-i",
            cid,
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            db,
            data=statement.encode(),
        )
        .decode()
        .strip()
    )


def image_id(image):
    require(image and not image.startswith("-"), "Invalid local image")
    result = docker("image", "inspect", "--format", "{{.Id}}", image).decode().strip()
    require(re.fullmatch("sha256:[0-9a-f]{64}", result), "Image unavailable")
    return result


def backend_env(password, db, key):
    return {
        "DATABASE_URL": f"postgresql+asyncpg://postgres:{password}@127.0.0.1:5432/{db}",
        "REDIS_URL": "redis://127.0.0.1:6379/0",
        "JWT_SECRET_KEY": secrets.token_hex(48),
        "ENCRYPTION_KEY": key.decode(),
        "APP_ENV": "development",
    }


@contextmanager
def empty_scratch():
    password = secrets.token_hex(32)
    cid = (
        docker(
            "run",
            "--rm",
            "-d",
            "--pull",
            "never",
            "--network",
            "none",
            "--memory",
            "2g",
            "--tmpfs",
            "/var/lib/postgresql/data:rw,size=1536m",
            "--name",
            "odrp-import-" + secrets.token_hex(8),
            "-e",
            "POSTGRES_PASSWORD",
            image_id(POSTGRES),
            env={"POSTGRES_PASSWORD": password},
        )
        .decode()
        .strip()
    )
    require(re.fullmatch("[0-9a-f]{64}", cid), "Unexpected container ID")
    try:
        for _ in range(60):
            if (
                subprocess.run(
                    [
                        "docker",
                        "exec",
                        cid,
                        "pg_isready",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                    ],
                    check=False,
                    capture_output=True,
                ).returncode
                == 0
            ):
                break
            time.sleep(0.5)
        else:
            raise Refused("Scratch database unavailable")
        sql(cid, "CREATE DATABASE work; CREATE DATABASE reference;", "postgres")
        yield cid, password
    finally:
        docker("stop", "--timeout", "5", cid)


@contextmanager
def scratch(dump):
    with empty_scratch() as (cid, password):
        docker(
            "exec",
            "-i",
            cid,
            "pg_restore",
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--single-transaction",
            "-U",
            "postgres",
            "-d",
            "work",
            data=dump,
        )
        yield cid, password


def upgrade(cid, password, image, db, revision):
    env = backend_env(password, db, Fernet.generate_key())
    cmd = "import app,sys;from alembic.config import main;sys.exit(1) if app.__version__!=sys.argv[2] else main(argv=['upgrade',sys.argv[1]])"
    docker(
        "run",
        "--rm",
        "--pull",
        "never",
        "--network",
        "container:" + cid,
        *(arg for key in env for arg in ("-e", key)),
        image,
        "python",
        "-c",
        cmd,
        revision,
        TARGET_VERSION,
        env=env,
    )


def schema(cid, db):
    raw = docker("exec", cid, "pg_dump", "-U", "postgres", "-s", "-O", "-x", db)
    return b"\n".join(
        line
        for line in raw.splitlines()
        if line and not line.startswith((b"\\", b"--"))
    )


def snapshot(cid, full=False):
    """Hash every preserved column, including IDs and relationships, without emitting rows."""
    tables = sql(
        cid, "select tablename from pg_tables where schemaname='public' order by 1"
    ).splitlines()
    statements = []
    for table in tables:
        # New installation state has no counterpart in 0.10.0. Include every
        # new table and column in the exact restoration check (full=True).
        if not full and table in ({"installation_license", "report_branding_profile", "report_branding_versions"} | EAM_TABLES | EAC_TABLES | EO_TABLES | MF_TABLES | CX_TABLES):
            continue
        require(re.fullmatch("[a-z_]+", table), "Unknown table name")
        omit = [] if full else DIFF.get(table, [])
        expr = "to_jsonb(s)" + "".join(f" - '{k}'" for k in omit)
        if not full and table == "source_accounts":
            expr = (
                f"({expr}) || jsonb_build_object('policy',policy::jsonb - 'approved')"
            )
        statements.append(f"""SELECT '{table}',count(*),encode(sha256(convert_to(
          coalesce(string_agg(h,'' order by h),''),'UTF8')),'hex') FROM (
          SELECT encode(sha256(convert_to(({expr})::text,'UTF8')),'hex') h FROM {table} s) q""")
    rows = sql(cid, ";".join(statements)).splitlines()
    return {
        table: (int(count), checksum)
        for table, count, checksum in (row.split("|") for row in rows)
    }


def reference(cid, password, image, revision=OLD):
    upgrade(cid, password, image, "reference", revision)
    # pg_restore expands PostgreSQL's array casts in two CHECK expressions.
    # Compare like for like, with no exception for constraints or extensions.
    clean = docker("exec", cid, "pg_dump", "-U", "postgres", "-s", "-Fc", "reference")
    sql(cid, "CREATE DATABASE expected", "postgres")
    docker(
        "exec",
        "-i",
        cid,
        "pg_restore",
        "-U",
        "postgres",
        "-d",
        "expected",
        "--no-owner",
        "--no-privileges",
        "--exit-on-error",
        data=clean,
    )
    require(
        sql(cid, "select version_num from alembic_version") == revision,
        "Unexpected database revision",
    )
    require(
        schema(cid, "work") == schema(cid, "expected"),
        "Database differs from expected release schema",
    )


def validate_pdfs(cid, files):
    rows = json.loads(
        sql(
            cid,
            """select coalesce(json_agg(file_path),'[]') from reports where status='completed'""",
        )
    )
    require(
        all(isinstance(n, str) and PDF.fullmatch(n) for n in rows)
        and len(rows) == len(files)
        and set(rows) == set(files),
        "Completed reports and PDF files differ",
    )


def preflight(cid, files):
    validate_pdfs(cid, files)
    checks = {
        "jobs": "status not in ('success','partial','error','cancelled','skipped')",
        "reports": "status not in ('completed','failed','cancelled','deleted')",
        "alert_deliveries": "status not in ('sent','failed','cancelled')",
        "ingestion_events": "processed_at is null",
        "report_audit_outbox": "true",
        "report_artifact_cleanup": "true",
        "alert_recipient_state": "lease_expires_at > now()",
        "source_accounts": "jsonb_typeof(policy::jsonb) is distinct from 'object'",
        "drp_connectors": "jsonb_typeof(config::jsonb) not in ('object','null')",
        "users": "(totp_enabled_at is not null and totp_secret is null) or invitation_token_hash is not null",
    }
    rows = sql(
        cid,
        ";".join(
            f"select count(*) from {name} where {where}"
            for name, where in checks.items()
        ),
    )
    for name, count in zip(checks, rows.splitlines(), strict=True):
        require(
            count == "0",
            f"Unresolved operations or unsupported state in {name}: {count}",
        )
    # Retain only typed non-secret tuning values in connector configs. Never
    # silently drop an unknown setting or print its value in the report.
    config = json.loads(
        sql(cid, "select coalesce(json_agg(config),'[]') from drp_connectors")
    )
    for row in config:
        for key, value in (row or {}).items():
            require(
                re.fullmatch("[a-z][a-z0-9_]{0,80}", key)
                and type(value) in (int, float, bool)
                and not re.search("key|token|password|secret", key),
                "Manual connector configuration review required",
            )
    return sorted({key for row in config for key in (row or {})})


def check_keys(cid, old_keys, new_key):
    require(
        old_keys and new_key not in old_keys,
        "Supply separate original and new encryption keys",
    )
    old = MultiFernet([Fernet(key) for key in old_keys])
    new = Fernet(new_key)
    values = sql(
        cid,
        "select unnest(array["
        + ",".join(ENC)
        + "]) from system_settings union all select api_key_encrypted from source_accounts",
    )
    changes = []
    try:
        for value in values.splitlines():
            if value:
                old.decrypt(value.encode())
        rows = sql(
            cid,
            "select id,totp_secret from users where totp_secret is not null order by id",
        )
        for row in rows.splitlines():
            uid, wrapped = row.split("|")
            require(re.fullmatch("[a-f0-9-]{36}", uid), "Invalid user identity")
            encrypted = new.encrypt(old.decrypt(wrapped.encode())).decode()
            changes.append(
                f"UPDATE users SET totp_secret='{encrypted}' WHERE id='{uid}';"
            )
    except InvalidToken:
        raise Refused(
            "Stored ciphertext cannot be read with the offline key ring"
        ) from None
    return changes


def clear(fields):
    return ",".join(f"{field}=null" for field in fields)


def transform(cid, changes):
    sql(
        cid,
        f"""
    BEGIN;
    UPDATE drp_connectors SET status='disabled',{clear(RESET)};
    UPDATE source_accounts SET {clear(KEYS)},access_state='unknown',
      policy=jsonb_set(policy::jsonb,'{{approved}}','false')::json;
    UPDATE system_settings SET {clear(CHANNEL)},{",".join(field + "=false" for field in FLAGS)};
    UPDATE drp_refresh_families SET revoked=true,revoked_at=now(),revoked_reason='offline migration' WHERE NOT revoked;
    UPDATE service_api_tokens SET revoked_at=now() WHERE revoked_at IS NULL;
    UPDATE alert_recipient_state SET lease_token=null,lease_expires_at=null;
    UPDATE alert_deliveries SET locked_at=null,lease_token=null;
    UPDATE jobs SET lease_token=null,lease_expires_at=null;
    {"".join(changes)}
    COMMIT;
    """,
    )


def verify_closed(cid):
    require(
        sql(cid, "select count(*) from eam_policy where id=1 and revision=1 and not protected_enrollment") == "1"
        and sql(cid, "select count(*) from users where access_mode <> 'legacy' or access_version <> 1 or local_recovery_ready") == "0",
        "Expected disabled access management with legacy accounts",
    )
    require(sql(cid, "select count(*) from users where cx_only") == "0", "Unexpected customer profile")
    for table in sorted(MF_TABLES | CX_TABLES):
        require(sql(cid, f"select count(*) from {table}") == "0", "Unexpected MSSP data")
    for table in sorted(EO_TABLES):
        require(sql(cid, f"select count(*) from {table}") == "0", "Unexpected operations data")
    for table in sorted(EAC_TABLES):
        require(sql(cid, f"select count(*) from {table}") == "0", "Unexpected audit evidence")
    for table in sorted(EAM_TABLES - {"eam_policy"}):
        require(sql(cid, f"select count(*) from {table}") == "0", "Unexpected access management data")
    require(
        sql(cid, "select count(*) from installation_license where id=1 and version=1 "
            "and sequence=0 and document is null and fingerprint is null "
            "and deployment_id ~ '^[0-9a-f-]{36}$'") == "1",
        "Expected a fresh Community installation identity",
    )
    require(
        sql(cid, "select count(*) from report_branding_profile where id=1 and current_version=1") == "1"
        and sql(cid, "select count(*) from report_branding_versions") == "1"
        and sql(cid, "select count(*) from report_branding_versions where version=1 "
                "and display_name='OpenDRP' and accent_color='#16A34A' and logo_png is null") == "1",
        "Expected neutral report branding",
    )
    checks = {
        "reports": "template <> 'standard' or sections is not null or branding_version is not null",
        "drp_connectors": "status <> 'disabled' or addon is not null or "
        + " or ".join(k + " is not null" for k in RESET),
        "source_accounts": "policy::jsonb->'approved' is distinct from 'false'::jsonb or "
        + " or ".join(k + " is not null" for k in KEYS),
        "system_settings": " or ".join(FLAGS + [k + " is not null" for k in CHANNEL]),
        "drp_refresh_families": "not revoked",
        "service_api_tokens": "revoked_at is null",
        "alert_recipient_state": "lease_token is not null or lease_expires_at is not null",
        "jobs": "lease_token is not null or lease_expires_at is not null or session_authority is not null",
        "alert_deliveries": "lease_token is not null or locked_at is not null",
    }
    rows = sql(
        cid,
        ";".join(
            f"select count(*) from {table} where {where}"
            for table, where in checks.items()
        ),
    )
    require(
        rows.splitlines() == ["0"] * len(checks),
        "Outstanding grants, leases or channel settings",
    )


def publish(output, dump, files, report):
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-v1")
    output.mkdir(mode=0o700, exist_ok=False)

    def write(name, data):
        with (output / name).open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    write(f"opendrp-{stamp}.dump", dump)
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tf:
        root = tarfile.TarInfo("reports")
        root.type = tarfile.DIRTYPE
        root.mode = 0o700
        tf.addfile(root)
        for name, data in sorted(files.items()):
            item = tarfile.TarInfo("reports/" + name)
            item.size = len(data)
            item.mode = 0o600
            tf.addfile(item, io.BytesIO(data))
    write(f"reports-{stamp}.tgz", archive.getvalue())
    write("migration.json", json.dumps(report, indent=2).encode())
    manifest = f"id={stamp}\nversion={TARGET_VERSION}\nrevision={NEW}\ndatabase={record(dump)}\nreports={record(archive.getvalue())}\n"
    write(f"opendrp-{stamp}.manifest", manifest.encode("ascii"))


def migrate(path, output, backend, old_keys, new_key):
    require(
        output is None or not (output.exists() or output.is_symlink()),
        "Target must not exist",
    )
    dump, files, excluded = read_bundle(path)
    if output:
        require(
            output.parent.is_dir()
            and shutil.disk_usage(output.parent).free
            > 2 * (len(dump) + sum(map(len, files.values()))) + 64 * 1024**2,
            "Insufficient destination space",
        )
    image = image_id(backend)
    with scratch(dump) as (cid, password):
        reference(cid, password, image)
        config = preflight(cid, files)
        changes = check_keys(cid, old_keys, new_key)
        before = snapshot(cid)
        status = sql(
            cid,
            "select count(*) from drp_connectors where status='enabled';select count(*) from drp_refresh_families where not revoked;select count(*) from source_accounts where policy::jsonb->'approved'='true'::jsonb",
        )
        report = {
            "mode": "preview" if output is None else "migrated",
            "source": digest(dump),
            "image": image,
            "counts": {k: c for k, (c, _) in before.items()},
            "preserved": digest(json.dumps(before, sort_keys=True).encode()),
            "pdf_sha256": sorted(digest(data) for data in files.values()),
            "excluded": excluded,
            "numeric_or_boolean_settings": config,
            "mfa_rewrapped": len(changes),
            "reset": dict(
                zip(
                    ["enabled_connectors", "active_sessions", "account_approvals"],
                    map(int, status.splitlines()),
                    strict=True,
                )
            ),
            "manual": [
                "new JWT and encryption keys",
                "review schedules and time zone",
                "issue fresh tokens for selected core workers",
                "review RDAP permissions",
                "select optional packages and verify agreements",
                "reconfigure channels and credentials",
                "authorize Telegram again",
                "start a single scheduler after acceptance",
            ],
        }
        if output is None:
            return report
        upgrade(cid, password, image, "work", NEW)
        transform(cid, changes)
        verify_closed(cid)
        validate_pdfs(cid, files)
        require(
            sql(cid, "select version_num from alembic_version") == NEW,
            "Unexpected target revision",
        )
        require(snapshot(cid) == before, "Unexpected changes to preserved data")
        result = docker(
            "exec", cid, "pg_dump", "-U", "postgres", "-Fc", "-O", "-x", "work"
        )
        expected = snapshot(cid, full=True)
    with scratch(result) as (cid, password):
        reference(cid, password, image, NEW)
        require(
            sql(cid, "select version_num from alembic_version") == NEW,
            "Target revision mismatch",
        )
        verify_closed(cid)
        validate_pdfs(cid, files)
        require(
            snapshot(cid, full=True) == expected,
            "Rehearsal restore differs from migrated database",
        )
    publish(output, result, files, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument(
        "--backend", required=True, help=f"Local trusted v{TARGET_VERSION} backend image"
    )
    parser.add_argument(
        "--old-keys",
        required=True,
        type=Path,
        help="Private file, one Fernet key per line",
    )
    parser.add_argument(
        "--new-key",
        required=True,
        type=Path,
        help="Private file with the new deployment's Fernet key",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Absent directory on private storage. Omit for preview",
    )
    args = parser.parse_args()
    try:
        report = migrate(
            args.manifest,
            args.output,
            args.backend,
            args.old_keys.read_bytes().splitlines(),
            args.new_key.read_bytes().strip(),
        )
    except Refused as exc:
        parser.exit(1, str(exc) + "\n")
    except (
        ValueError,
        OSError,
        tarfile.TarError,
        subprocess.SubprocessError,
        EOFError,
    ):
        parser.exit(
            1,
            "Migration failed. Verify the private bundle, permissions, keys and scratch capacity.\n",
        )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
