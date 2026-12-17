#!/bin/sh
# Shared by backup, scratch verification and recovery. Never source a manifest.
file_record() {
    bytes="$(wc -c < "$1")" || return 1
    digest="$(sha256sum < "$1")" || return 1
    printf '%s %s\n' "$((bytes + 0))" "${digest%% *}"
}

# Completed reports have immutable, flat filenames. Never use a database
# value as a path unless it has passed the filename check.
completed_reports() {
    psql -XAt -v ON_ERROR_STOP=1 -d "$1" -c "
        SELECT CASE WHEN file_path ~ '^[A-Za-z0-9_][-A-Za-z0-9_.]*[.]pdf$'
                    THEN file_path ELSE 'INVALID' END
        FROM reports WHERE status='completed' ORDER BY id"
}

match_reports() {
    while IFS= read -r pdf; do
        [ -n "$pdf" ] || continue
        case "$pdf" in
            *[!A-Za-z0-9_.-]*|.*|INVALID) log "FAILED: invalid completed report name"; return 1 ;;
        esac
        if [ ! -f "$1/$pdf" ] || [ -L "$1/$pdf" ] ||
           [ "$(head -c 5 "$1/$pdf")" != '%PDF-' ]; then
            log "FAILED: completed report is missing or invalid"
            return 1
        fi
    done < "$2"
}

resolve_backup_set() {
    manifest=""
    folder="$(dirname "$dump")"
    reports_archive=""
    case "${dump##*/}" in
        latest.dump)
            id="$(cat "$folder/latest.id" 2>/dev/null)" || {
                log "FAILED: no latest.id. Select the timestamped dump explicitly."
                return 1
            }
            case "$id" in *-v1) ;; *) log "FAILED: invalid latest.id"; return 1 ;; esac
            dump="$folder/opendrp-$id.dump"
            ;;
        opendrp-*.dump)
            id="${dump##*/}"
            id="${id#opendrp-}"
            id="${id%.dump}"
            ;;
        pre-restore-*.dump)
            [ "${REQUIRE_REPORT_ARCHIVE:-1}" = 0 ] && [ -s "$dump" ] && return 0
            log "FAILED: safety dumps require explicit database-only mode"
            return 1
            ;;
        *) log "FAILED: select an OpenDRP dump by timestamp"; return 1 ;;
    esac
    case "$id" in ''|*[!0-9TZv-]*) log "FAILED: invalid backup identifier"; return 1 ;; esac
    [ -s "$dump" ] || { log "FAILED: no dump at $dump"; return 1; }
    manifest="$folder/opendrp-$id.manifest"
    candidate="$folder/reports-$id.tgz"
    if [ -f "$manifest" ]; then
        [ "$(wc -l < "$manifest")" -eq 5 ] &&
            grep -q '^version=.' "$manifest" &&
            grep -q '^revision=.' "$manifest" || { log "FAILED: incomplete manifest"; return 1; }
        grep -qxF "id=$id" "$manifest" || { log "FAILED: wrong manifest ID"; return 1; }
        actual="$(file_record "$dump")" || return 1
        grep -qxF "database=$actual" "$manifest" || { log "FAILED: database size or checksum mismatch"; return 1; }
        if grep -qxF 'reports=none' "$manifest"; then
            [ "${REQUIRE_REPORT_ARCHIVE:-1}" = 0 ] && return 0
            log "FAILED: REQUIRE_REPORT_ARCHIVE=1, this set is database only"
            return 1
        fi
        [ -s "$candidate" ] || { log "FAILED: missing or empty report archive"; return 1; }
        actual="$(file_record "$candidate")" || return 1
        grep -qxF "reports=$actual" "$manifest" || { log "FAILED: report size or checksum mismatch"; return 1; }
    else
        case "$id" in *-v1) log "FAILED: missing manifest"; return 1 ;; esac
        if [ ! -f "$candidate" ]; then
            [ "${REQUIRE_REPORT_ARCHIVE:-1}" = 0 ] && return 0
            log "FAILED: REQUIRE_REPORT_ARCHIVE=1 but no matching report archive"
            return 1
        fi
    fi
    reports_archive="$candidate"
    listing="$(tar -tzf "$reports_archive")" || { log "FAILED: unreadable $reports_archive"; return 1; }
    types="$(tar -tvzf "$reports_archive")" || return 1
    printf '%s\n' "$types" | awk '/^[-d]/ {next} {exit 1}' ||
        { log "FAILED: unsupported report archive entry"; return 1; }
    root="$(basename "${REPORTS_DIR:-/reports}")"
    printf '%s\n' "$listing" | awk -F/ -v root="$root" '
        $1 != root {bad=1}
        {for(i=1;i<=NF;i++) if($i=="..") bad=1}
        END {exit (bad || !NR)}
    ' || { log "FAILED: expected $root, got $(printf '%s' "$listing" | head -1)"; return 1; }
}
