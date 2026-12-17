#!/bin/sh
# Restore a dump over the live database.
#
# This is the one script in the repository that destroys data on purpose, so it
# has three deliberate friction points:
#
#   1. it refuses to run without CONFIRM_RESTORE=yes;
#   2. it refuses to run while it can see another client connected, and tells you
#      what to stop — restoring underneath a running API produces a database that
#      is half old and half new and cannot be reasoned about;
#   3. it takes its own safety copy of the current database first, unless told not
#      to. Restoring the wrong dump is a mistake that is recoverable; overwriting
#      the only copy of what you had is not.
#
# Typical use, in this order:
#
#   docker compose stop backend celery-worker celery-beat connector-phishing-dnstwist \
#                        connector-pro connector-telegram-intel
#   make restore FILE=backups/opendrp-20260913T041500Z.dump
#   docker compose up -d
#
# See docs/backup-restore.md.
set -eu

PGHOST="${PGHOST:-postgres}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:?PGUSER must be set}"
PGDATABASE="${PGDATABASE:?PGDATABASE must be set}"
: "${PGPASSWORD:?PGPASSWORD must be set}"
BACKUP_DIR="${BACKUP_DIR:-/backups}"

umask 077
export PGPASSWORD

log() {
    echo "[restore] $*"
}

fail() {
    echo "[restore] FAILED: $*" >&2
    exit 1
}

if [ "${CONFIRM_RESTORE:-}" != "yes" ]; then
    fail "refusing to overwrite '${PGDATABASE}' without CONFIRM_RESTORE=yes.
       This deletes every asset, finding and audit row currently in the database.
       Re-run as:  CONFIRM_RESTORE=yes make restore FILE=<dump>"
fi

case "$PGDATABASE" in
    ''|postgres|template0|template1) fail "select the application database" ;;
esac

dump="${1:-$BACKUP_DIR/latest.dump}"
. "$(dirname "$0")/backup_set.sh"
resolve_backup_set || fail "backup set validation failed before restore"
if [ -n "$reports_archive" ]; then
    [ -d "${REPORTS_DIR:-/reports}" ] && [ -w "${REPORTS_DIR:-/reports}" ] || fail "report store is not writable"
fi
if ! pg_restore --list "$dump" >/dev/null 2>&1; then
    fail "${dump} is not a readable archive; nothing was changed"
fi

# Refuse while the platform is still connected. `pg_stat_activity` sees the API
# and worker pools, so this is a real check rather than a reminder.
others="$(psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname="$PGDATABASE" --no-psqlrc --tuples-only --no-align --command="
        SELECT count(*) FROM pg_stat_activity
         WHERE datname = current_database()
           AND pid <> pg_backend_pid()
           AND backend_type = 'client backend';
    ")" || fail "could not check active connections"
case "$others" in ''|*[!0-9]*) fail "invalid connection count" ;; esac

if [ "${others:-0}" -gt 0 ]; then
    fail "${others} other client connection(s) to '${PGDATABASE}'.
       Stop the services that hold them first, then restore:
         docker compose stop backend celery-worker celery-beat \\
                              connector-core connector-phishing-dnstwist connector-pro connector-telegram-intel"
fi

# Verify this exact timestamp, even if a new latest.id appears concurrently.
sh "$(dirname "$0")/verify_restore.sh" "$dump" || fail "scratch verification failed before restore"

if [ "${RESTORE_SKIP_SAFETY_COPY:-0}" != "1" ]; then
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    safety="$BACKUP_DIR/pre-restore-${stamp}.dump"
    log "taking a safety copy of the current database first: ${safety}"
    # Not `--no-owner` semantics to worry about here: this copy exists only to be
    # restored by this same instance in the next few minutes.
    pg_dump --format=custom --no-owner --file="$safety" "$PGDATABASE" \
        || fail "could not take the safety copy; refusing to proceed (set RESTORE_SKIP_SAFETY_COPY=1 to override)"
    log "safety copy written (${safety})"
fi

log "dropping and recreating '${PGDATABASE}'"
# Fail if a new client connected after the initial check. Quote the database
# identifier through psql and stop on errors in either statement.
psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname=postgres --no-psqlrc --quiet \
    --set=ON_ERROR_STOP=1 --set=target="$PGDATABASE" <<'SQL' >/dev/null
DROP DATABASE :"target";
SQL
psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname=postgres --no-psqlrc --quiet \
    --set=ON_ERROR_STOP=1 --set=target="$PGDATABASE" <<'SQL' >/dev/null
CREATE DATABASE :"target";
SQL

log "restoring ${dump}"
pg_restore --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname="$PGDATABASE" --no-owner --exit-on-error "$dump" \
    || fail "pg_restore reported an error; the database is in a partial state.
       The safety copy can be restored with REQUIRE_REPORT_ARCHIVE=0 CONFIRM_RESTORE=yes make restore FILE=<pre-restore dump>"

# The same manifest and archive were validated before touching the database.
if [ -n "$reports_archive" ]; then
    log "restoring report artifacts from $reports_archive"
    tar -xzf "$reports_archive" --strip-components=1 -C "${REPORTS_DIR:-/reports}" \
        || fail "failed to extract report archive $reports_archive; keep writers stopped"
fi

log "restored. Reconcile pending work with a clean broker before starting workers."
log "Then confirm: make health && make backup-verify"
