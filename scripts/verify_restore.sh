#!/bin/sh
# Prove that the newest backup can actually be restored.
#
# `pg_restore --list` (run during every backup) only shows that the archive is
# readable. It cannot tell you that the dump restores into a working schema, that
# the objects it depends on exist on the target, or that the data it carries is
# the data you expect. The only honest check is a real restore, into a database
# nobody is using, followed by reading something back.
#
# The dump is half of a backup. The other half is `reports-<stamp>.tgz`, written
# beside it by the same pass, and this script used to restore the database and
# never open it — so an empty, truncated or wrongly-rooted archive passed every
# gate the repository has, and the first person to find out was an operator whose
# restored instance listed reports it could not download. The archive is now
# listed, extracted into a scratch directory and read back the same way, on the
# same run. `REQUIRE_REPORT_ARCHIVE=1` turns "there was no archive beside this
# dump" into a failure, which is what CI sets: a job that silently stopped
# capturing the store would otherwise stay green.
#
# This runs from the same container as the backup itself:
#
#   make backup-verify
#
# It is deliberately part of CI as well. A backup path that is never exercised is
# a belief, and beliefs about backups are what turn a recoverable incident into an
# unrecoverable one.
set -eu

PGHOST="${PGHOST:-postgres}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:?PGUSER must be set}"
: "${PGPASSWORD:?PGPASSWORD must be set}"
BACKUP_DIR="${BACKUP_DIR:-/backups}"
SCRATCH_DB="${SCRATCH_DB:-opendrp_restore_check_$(date -u +%Y%m%d%H%M%S)_$$}"
umask 077
# The store's path inside this container, which is what the archive's top-level
# entry is named after: `/reports`, so the archive holds `reports/…`.
REPORTS_DIR="${REPORTS_DIR:-/reports}"
REQUIRE_REPORT_ARCHIVE="${REQUIRE_REPORT_ARCHIVE:-1}"

export PGPASSWORD

log() {
    echo "[verify-restore] $*"
}

# `psql -d postgres` because the scratch database cannot be dropped from a
# connection to itself, and the maintenance database always exists.
psql_admin() {
    psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
        --dbname=postgres --no-psqlrc --quiet --command="$1"
}

# Only remove a database we created ourselves. Reject ambiguous identifiers.
case "$SCRATCH_DB" in
    ''|[0-9]*|*[!a-z0-9_]*|postgres|template0|template1|"${PGDATABASE:-}")
        log "FAILED: unsafe scratch database name"; exit 1 ;;
esac
[ "${#SCRATCH_DB}" -le 63 ] || { log "FAILED: scratch database name too long"; exit 1; }

dump="${1:-$BACKUP_DIR/latest.dump}"
. "$(dirname "$0")/backup_set.sh"
resolve_backup_set || exit 1

# Use disk beside the dump. A report store can exceed the container's /tmp.
scratch="$(mktemp -d "$BACKUP_DIR/.verify-XXXXXXXX")" || exit 1
created=0
cleanup() {
    if [ "$created" = 1 ]; then
        psql_admin "DROP DATABASE IF EXISTS $SCRATCH_DB WITH (FORCE)" || log "FAILED: scratch database cleanup"
    fi
    rm -rf "$scratch"
}
trap cleanup EXIT
if [ -n "$reports_archive" ]; then
    tar -xzf "$reports_archive" -C "$scratch" || exit 1
    store="$scratch/$(basename "$REPORTS_DIR")"
    [ -d "$store" ] || { log "FAILED: missing report store"; exit 1; }
else
    log "note: this backup carries the database only"
fi

log "restoring $dump into scratch database '$SCRATCH_DB'"
# A collision must stop verification before cleanup becomes possible.
psql_admin "CREATE DATABASE $SCRATCH_DB" || exit 1
created=1

# --no-owner: the dump was taken with --no-owner, so ownership must not be
# applied on the way back in.
if ! pg_restore --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname="$SCRATCH_DB" --no-owner --exit-on-error "$dump"; then
    log "FAILED: pg_restore reported an error; the dump is not restorable as-is"
    exit 1
fi

# Read something back. The point is not these three values specifically: it is
# that a query against the restored schema succeeds and returns the content the
# platform cannot function without.
checks="$(psql --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" \
    --dbname="$SCRATCH_DB" --no-psqlrc --tuples-only --no-align --command="
        SELECT
            (SELECT count(*) FROM information_schema.tables
              WHERE table_schema = 'public'),
            (SELECT count(*) FROM drp_modules),
            (SELECT count(*) FROM alembic_version);
    ")" || checks=""

if [ -z "$checks" ]; then
    log "FAILED: the restored database could not be queried; schema is incomplete"
    exit 1
fi

tables="$(printf '%s' "$checks" | cut -d'|' -f1)"
modules="$(printf '%s' "$checks" | cut -d'|' -f2)"
revisions="$(printf '%s' "$checks" | cut -d'|' -f3)"

# Two built-in modules exist in every installation. Zero means the restore
# produced an empty platform that would accept no connector and store no finding.
if [ "${modules:-0}" -lt 2 ]; then
    log "FAILED: restored database has ${modules} module(s); expected at least 2"
    exit 1
fi
if [ "${revisions:-0}" -lt 1 ]; then
    log "FAILED: restored database records no Alembic revision"
    exit 1
fi

if [ -n "$manifest" ] && [ -f "$manifest" ]; then
    revision="$(psql -XAt -v ON_ERROR_STOP=1 -d "$SCRATCH_DB" -c 'SELECT version_num FROM alembic_version')"
    [ "$revisions" = 1 ] && grep -qxF "revision=$revision" "$manifest" ||
        { log "FAILED: restored revision differs from manifest"; exit 1; }
fi
if [ -n "$reports_archive" ]; then
    completed_reports "$SCRATCH_DB" > "$scratch/expected" || exit 1
    match_reports "$store" "$scratch/expected" || exit 1
    log "OK — $reports_archive report store extracted and completed PDFs checked"
fi
log "OK — ${dump} restored: ${tables} tables, ${modules} modules, ${revisions} revision row(s)"
