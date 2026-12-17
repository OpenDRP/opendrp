#!/bin/sh
# PostgreSQL + report-store backup.
#
# Runs inside a `postgres:17-alpine` container, not on the host, for two reasons:
# the client version then matches the server exactly (pg_dump refuses to dump a
# newer server, and a silently older client produces a dump that cannot be
# restored), and a self-hosted operator does not need to install a PostgreSQL
# client to be able to take a backup.
#
# Two ways to run it, one implementation:
#
#   make backup                    # one pass, then exit (BACKUP_ONCE=1)
#   docker compose --profile backup up -d backup
#                                  # same image, loops every BACKUP_INTERVAL_SEC
#
# Environment (all supplied by docker-compose.yml):
#   PGHOST PGPORT PGUSER PGDATABASE PGPASSWORD   connection (password is read by
#                                                pg_dump from the environment)
#   BACKUP_DIR          where dumps are written (a host directory or a volume)
#   BACKUP_KEEP         how many dumps to keep (default 14)
#   BACKUP_REPORTS      archive the report store too (default 1)
#   REPORTS_DIR         report store inside this container (default /reports)
#   BACKUP_ONCE         "1" = run a single pass and exit with its status
#   BACKUP_INTERVAL_SEC seconds between passes in loop mode (default 86400)
#
# A backup that has never been restored is a guess, so every dump is checked for
# readability before it is trusted, and `make backup-verify` restores the newest
# one into a throwaway database. See docs/backup-restore.md.
set -eu

BACKUP_DIR="${BACKUP_DIR:-/backups}"
BACKUP_KEEP="${BACKUP_KEEP:-14}"
BACKUP_REPORTS="${BACKUP_REPORTS:-1}"
REPORTS_DIR="${REPORTS_DIR:-/reports}"
BACKUP_INTERVAL_SEC="${BACKUP_INTERVAL_SEC:-86400}"

PGHOST="${PGHOST:-postgres}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:?PGUSER must be set}"
PGDATABASE="${PGDATABASE:?PGDATABASE must be set}"
: "${PGPASSWORD:?PGPASSWORD must be set}"
# pg_dump reads the password from the environment; keep it out of argv so it can
# never appear in `ps` output or in a container's command line.
export PGPASSWORD

log() {
    echo "[backup] $*"
}

umask 077
. "$(dirname "$0")/backup_set.sh"

run_once() (
    mkdir -p "$BACKUP_DIR" || exit 1
    if [ ! -e "$BACKUP_DIR/.monitor-start" ]; then touch "$BACKUP_DIR/.monitor-start" || exit 1; fi
    case "$BACKUP_KEEP" in ''|*[!0-9]*) exit 1 ;; esac
    [ "$BACKUP_KEEP" -gt 0 ] || exit 1
    case "$BACKUP_REPORTS" in 0|1) ;; *) exit 1 ;; esac
    stamp="$(date -u +%Y%m%dT%H%M%SZ)-v1"
    stage="$BACKUP_DIR/.building-$stamp"
    mkdir "$stage" || exit 1
    trap 'rm -f "$stage/db" "$stage/reports" "$stage/manifest" "$stage/link" "$stage/id" "$stage/before" "$stage/after"; rmdir "$stage"' EXIT
    dump="$BACKUP_DIR/opendrp-$stamp.dump"
    archive="$BACKUP_DIR/reports-$stamp.tgz"
    manifest="$BACKUP_DIR/opendrp-$stamp.manifest"
    [ ! -e "$dump" ] && [ ! -e "$manifest" ] || exit 1

    if [ "$BACKUP_REPORTS" = 1 ]; then
        completed_reports "$PGDATABASE" > "$stage/before" || exit 1
    fi
    pg_dump --format=custom --no-owner --file="$stage/db" "$PGDATABASE" || exit 1
    pg_restore --list "$stage/db" >/dev/null || exit 1
    revision="$(psql -XAt -v ON_ERROR_STOP=1 -d "$PGDATABASE" -c 'SELECT version_num FROM alembic_version')" || exit 1
    [ -n "$revision" ] || { log "FAILED: migration revision missing"; exit 1; }
    database="$(file_record "$stage/db")" || exit 1
    reports=none
    if [ "$BACKUP_REPORTS" = 1 ]; then
        if [ ! -d "$REPORTS_DIR" ]; then
            log "FAILED: report store is NOT in this backup. See docs/backup-restore.md."
            exit 1
        fi
        # A file that changes while tar reads it must not yield a successful pass.
        if ! tar -czf "$stage/reports" -C "$(dirname "$REPORTS_DIR")" "$(basename "$REPORTS_DIR")" ||
           ! tar -tzf "$stage/reports" >/dev/null; then
            log "FAILED: cannot archive or read back report store"
            exit 1
        fi
        completed_reports "$PGDATABASE" > "$stage/after" || exit 1
        if ! cmp -s "$stage/before" "$stage/after"; then
            log "FAILED: completed reports changed during backup. Retry in a quiet window."
            exit 1
        fi
        match_reports "$REPORTS_DIR" "$stage/after" || exit 1
        reports="$(file_record "$stage/reports")" || exit 1
    fi
    printf 'id=%s\nversion=%s\nrevision=%s\ndatabase=%s\nreports=%s\n' \
        "$stamp" "${OPENDRP_VERSION:-unknown}" "$revision" "$database" "$reports" > "$stage/manifest" || exit 1
    printf '%s\n' "$stamp" > "$stage/id" || exit 1
    ln "$stage/db" "$stage/link" 2>/dev/null || cp "$stage/db" "$stage/link" || exit 1
    if [ "$BACKUP_REPORTS" = 1 ]; then mv "$stage/reports" "$archive" || exit 1; fi
    mv "$stage/db" "$dump" || exit 1
    mv "$stage/manifest" "$manifest" || exit 1
    mv -f "$stage/link" "$BACKUP_DIR/latest.dump" || exit 1
    # The sole authoritative pointer changes last, on the same filesystem.
    mv -f "$stage/id" "$BACKUP_DIR/latest.id" || exit 1
    rotate
    log "done: $dump"
)

rotate() {
    # Always retain the set we just published, even if the clock went back.
    kept=1
    printf '%s\n' "$BACKUP_DIR"/opendrp-*.dump | LC_ALL=C sort -r | while IFS= read -r file; do
        [ -f "$file" ] && [ "$file" != "$dump" ] || continue
        case "$file" in *-v1.dump) [ -s "${file%.dump}.manifest" ] || continue ;; esac
        kept=$((kept + 1))
        if [ "$kept" -gt "$BACKUP_KEEP" ]; then
            log "pruning ${file}"
            rm -f "$file" "${file%.dump}.manifest"
            stamp="${file##*/opendrp-}"
            rm -f "$BACKUP_DIR/reports-${stamp%.dump}.tgz"
        fi
    done

    # Also bound pre-restore safety copies so repeated restores do not fill disk.
    safety_kept=0
    printf '%s\n' "$BACKUP_DIR"/pre-restore-*.dump | LC_ALL=C sort -r | while IFS= read -r sfile; do
        [ -f "$sfile" ] || continue
        safety_kept=$((safety_kept + 1))
        if [ "$safety_kept" -gt 5 ]; then
            log "pruning old safety copy ${sfile}"
            rm -f "$sfile"
        fi
    done
}

if [ "${BACKUP_ONCE:-0}" = "1" ]; then
    run_once
    exit $?
fi

log "loop mode: a backup every ${BACKUP_INTERVAL_SEC}s, keeping ${BACKUP_KEEP}"
while :; do
    # A failed pass in loop mode must not kill the container: the operator needs
    # the next attempt to happen, and `docker compose logs backup` already shows
    # the failure. `make backup` (once mode) is the one that reports a status.
    run_once || log "pass failed; retrying in ${BACKUP_INTERVAL_SEC}s"
    sleep "$BACKUP_INTERVAL_SEC" || exit 0
done
