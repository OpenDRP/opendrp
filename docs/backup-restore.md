# Backup and restore

OpenDRP holds an asset inventory, findings that took API quota to collect, and
an audit trail that is meant to be trustworthy. None of it is reproducible from
anything else, so a backup is not optional — and a backup that has never been
restored is a belief, not a plan.

## What is backed up

| Artefact | Where it lives | Included |
|---|---|---|
| PostgreSQL (assets, findings, jobs, audit, settings, connectors) | `postgres_data` volume | yes, `pg_dump --format=custom` |
| Shared PDF reports | report store (`reports_store` volume in production, `./reports_store` in development) | yes, `tar.gz` alongside the dump |
| Celery Beat schedule file | report store | via the same archive; harmless to lose, beat recreates it |
| `.env` (secrets) | your host | **no** — deliberately. Back it up out of band: a dump plus an `.env` is a complete copy of the platform's authority, and the two should not travel in the same file |
| Container images | registry | no — rebuild from the version tag |

The installation ID and encrypted commercial license are part of the database.
Retain the matching encryption key outside the backup archive. When restoring,
verify the installation ID and license state before enabling paid operations.
An older backup can restore the earlier signed entitlement and sequence.
See [installation licensing](licensing.md).

## Taking a backup

```bash
make backup
```

That runs `scripts/backup.sh` inside a `postgres:17-alpine` container, which is
the point: the `pg_dump` client always matches the server's major version, and
the host needs no PostgreSQL client tools at all. Output lands in `./backups`:

```
backups/opendrp-20260913T041500Z-v1.dump
backups/reports-20260913T041500Z-v1.tgz
backups/opendrp-20260913T041500Z-v1.manifest
backups/latest.id
backups/latest.dump                          # the newest dump: a hard link where the filesystem allows one, a copy otherwise
```

New backups use a UTC identifier ending in `-v1`. The matching `opendrp-<id>.manifest` records version, migration revision, sizes and SHA-256 checksums. `latest.id` is published last. Keep the timestamped dump, manifest, matching report archive and pointer together. `latest.dump` is a convenience copy. A failed report pass leaves the previous complete set selected. The backup compares completed report names before and after the dump and archive. It checks every referenced PDF in the source store and aborts if the list changed. Pause report generation and retention during maintenance. Retry a rejected pass once they have finished. Only reports marked completed are expected to have a PDF.

Verification restores the database into a temporary database and extracts the archive into a private temporary directory under the backup directory. Allow space for both copies and grant the maintenance user permission to create databases. It checks the migration revision against the manifest and checks every completed report for a regular file with a PDF header. Restore repeats this check on the selected timestamp before replacing the target. Use a clean report volume for recovery and keep an independent copy of the previous volume.

Full verification is the default. For pre-upgrade copies choose an explicit timestamped dump with the matching archive. A deliberate database-only recovery requires `REQUIRE_REPORT_ARCHIVE=0` and cannot replace a missing component listed in the manifest. Retention keeps `BACKUP_KEEP` regular copies and up to five pre-restore safety dumps. Keep independent encrypted off-host copies and separately protected application keys.

With `BACKUP_MONITOR_MODE=local` the worker expects a complete set within the interval plus two hours. For external backup tools set `BACKUP_MONITOR_MODE=external` only after enabling independent failure and recovery checks.

**A backup follows the file set you address.** The installation mounts a named
volume for the report store; the tooling overlay (`make up-tools`) replaces it
with the `./reports_store` directory in the checkout. The backup service archives
whichever one its own file set mounts, and `make backup` uses the installation file
set — the same one `make up` starts — so the dump and the report archive come from
the stack you are actually running. Taking a backup of the tooling stack without
naming it would produce a correct dump and a faithfully empty archive.

### Running it on a schedule

```bash
# The file set must match the stack that is running; this is the installation's.
docker compose -f docker-compose.yml --profile backup up -d backup
```

The same image loops every `BACKUP_INTERVAL_SEC` (default 86400) instead of
exiting after one pass, and carries a healthcheck that fails when no dump was
written within the configured interval plus two hours. Set `BACKUP_MAX_AGE_MIN` to a positive number to override the Docker check in minutes. A backup container that
quietly stopped running is the classic way a recovery fails, and Docker would
otherwise report it as healthy.

A failed pass in loop mode does not kill the container — the next attempt
matters more than the exit code, and `docker compose logs backup` has the
failure. `make backup` (single pass) does report a status, so it is what CI and
cron should call.

### Getting the dumps off the machine

`./backups` is a host directory precisely so this step is somebody else's
problem, solved with their favourite tool. Two examples:

```bash
# Any S3-compatible object store
rclone copy ./backups remote:opendrp-backups --include '*.dump' --include '*.tgz' --include '*.manifest' --include 'latest.id'

# A second host you already trust
rsync -a --delete ./backups/ backup-host:/srv/opendrp-backups/
```

The dumps are **not encrypted by the platform**. They contain the asset
inventory, findings and the audit trail in the clear — the same content as the
database, minus the disk encryption. Encrypt them at rest yourself
(`gpg --encrypt`, an encrypted bucket, or an encrypted volume) and treat them
with the same care as `.env`.

## Proving a backup restores

```bash
make backup-verify
```

This restores the newest dump into a throwaway database
(a new `opendrp_restore_check_…` database), checks that the schema, the module registry and the
Alembic revision row all came back, and then drops the scratch database. A dump
that fails this is not a backup, and finding that out now is the entire point.

The same run lists the paired report archive. It is
extracted into a scratch directory and checked against all completed reports. An
archive that cannot be read blocks recovery. A missing archive fails by
default. Only an explicitly database-only set or a legacy database-only dump
can use `REQUIRE_REPORT_ARCHIVE=0`.
It runs in CI against a freshly seeded database and a one-report store on every
push, so both halves of the backup path are exercised continuously rather than
remembered during an incident.

## Local access recovery

Treat a restored database as a snapshot of authority. It may contain a valid
session, assignment or subscription that somebody revoked after the backup.
The restore command cannot reconstruct those decisions. For installations
with [isolated access management](access-management.md), compare the
assignment sources and effective access for each restored scope.

1. **Isolate the installation.** Close sign-in and outbound delivery. Stop
   API writers, workers, schedulers, packages and automatic backups. Confirm
   that no other clients are writing. Record the UTC cut, installation ID,
   application revision, schema head and policy revision. Keep a verified
   dump, matching report archive and manifest together. Preserve encryption
   keys separately. Retain independent evidence of later changes.
2. **Restore offline.** Use empty isolated storage and matching software.
   Verify both checksums and run the restore check. Compare the installation,
   schema, account modes, group membership, assignments, audit history,
   branding and PDF hashes. Restricted PDFs in the closed integration live
   in PostgreSQL with their proofs. The file archive holds shared PDFs.
   A partial set stays offline.
3. **Contain restored credentials.** Keep the matching encryption keys.
   Rotate `JWT_SECRET_KEY` on every process and clear
   `JWT_PREVIOUS_SECRET_KEYS`. Revoke restored refresh families and outstanding
   invitations. Quarantine service tokens and reissue only for individually
   approved integrations. Their creators' roles do not determine their access.
   Record the changes in the recovery log and check that old credentials fail.
4. **Recover a local administrator.** Verify an existing active local recovery
   Admin on the isolated installation. If needed, use
   `python -m scripts.manage_admin reset --help` in the matching backend
   environment. Target that account only. Complete the required password
   change and MFA on a private connection. Keep public and federated sign-in
   closed. Preserve the audit trail and the last recovery account.
5. **Reconcile the gap.** Compare trusted records after the cut with the
   restored state. Reapply revocations, disabled accounts, group and asset
   changes, disclosure limits and document removals. Check effective access
   and audit each change. Verify the current signed license for this
   installation, its sequence and grace deadline. Keep managed accounts
   restricted even when the license is unavailable. If records are missing
   or disagree, keep affected access and delivery closed pending a decision
   by the responsible administrator.
6. **Reconcile work.** Use a fresh dedicated broker and matching workers.
   Check pending and uncertain jobs by ID before retrying. Recheck the
   initiator, scope, audience and current access. In the closed integration,
   reuse the committed report ID after an uncertain dispatch. Verify the
   proof, bytes and permitted readers at download. Keep unknown results
   unavailable. Review notification recipients, digests and pending deliveries
   individually before enabling schedules.
7. **Reopen in stages.** Check readiness, local recovery, an authorized
   read, a revoked read and shared and restricted report access. Record the
   results. Restore sign-in only after reconciliation. Start compatible
   workers next and enable approved outbound delivery last.

Never run an earlier binary or worker against a newer database. A downgrade
past the archive or access migrations requires unused state and a successful
migration guard. Stop on a refusal. Preserve the current data and use a
matching build. A verified pre-upgrade set also requires reconciliation.
If the target cannot enforce the restored restrictions or preserve evidence,
keep access closed and recover forward.

## Restoring over the live database

Restoring is destructive and the script behaves accordingly: it refuses without
explicit confirmation, refuses while another client is connected, and takes a
safety copy of the current database before touching it.

```bash
# 1. Disable active packages using the host installer, then stop every platform writer.
docker compose -f docker-compose.yml --profile "*" stop backend celery-worker celery-beat connector-core connector-phishing-dnstwist backup

# 2. Restore. The script asks for CONFIRM_RESTORE=yes.
CONFIRM_RESTORE=yes make restore FILE=backups/opendrp-20260913T041500Z-v1.dump

# 3. Complete offline containment and use a clean broker.
# Keep this API private during the local access recovery checks.
docker compose -f docker-compose.yml up -d backend
docker compose -f docker-compose.yml exec -T backend curl -fsS http://localhost:8000/api/v1/ready
```

`CONFIRM_RESTORE=yes` is read by the script, which runs inside the container, so
the Makefile passes the value through to it — the confirmation is a deliberate
friction point, not a variable that quietly goes missing.

Use the same project and overlays throughout. Follow [package recovery](deployment.md#optional-packages) before restarting optional workers. Keep external access closed while checking the restored data.

Notes:

* `RESTORE_SKIP_SAFETY_COPY=1` skips the pre-restore dump. Only use it when the
  database is already known to be worthless — the safety copy is what makes
  "wrong dump" recoverable.
* If the restore fails halfway, the database is in a partial state. The message
  the script prints tells you exactly what to do: restore the
  `pre-restore-*.dump` file with `REQUIRE_REPORT_ARCHIVE=0`. Retain the original report volume independently.
* Isolate the old Redis volume. Never replay old broker tasks over restored data.
  Review pending jobs and deliveries before starting the remaining services.

### Restoring the report archive

`make restore` mounts the report store read-write for this run only. The script validates the exact set before replacing the database, then extracts its reports. Use a fresh report volume for disaster recovery. Check file ownership and open a known PDF before enabling schedules. If recovery fails, keep writers stopped and retain the original volume and safety dump.

## Recovery objectives

| | Target | Why |
|---|---|---|
| RPO | your `BACKUP_INTERVAL_SEC`, default 24 h | backups are periodic, not continuous. Change the interval if that is too much to lose |
| RTO | measure in a recovery drill | Include sign-in, PDF checks and a test notification |

Log the real numbers from your own drill in this table rather than inheriting
someone else's estimate.

## Quarterly drill

Time the complete rehearsal, including retrieval of the off-site copy.

1. `make backup` on the production host.
2. Copy the complete timestamped set and `latest.id` to a
   machine that is *not* the production host.
3. Use a separate Compose installation with empty volumes and the matching
   local application images. Start the database with
   `docker compose -f docker-compose.yml up -d --wait postgres redis`.
   Initialize the empty report volume with the backend image's ownership
   using `docker compose -f docker-compose.yml create --no-build --pull never backend`.
   Leave the backend and all other writers stopped.
4. `CONFIRM_RESTORE=yes make restore FILE=<the copied dump>` — against the
   throwaway stack. The restore command extracts the paired reports.
   Keep external destinations disabled and use a local mail sink.
5. Follow [local access recovery](#local-access-recovery). After offline
   containment, start the isolated API with `docker compose up -d --wait backend`.
   Check readiness,
   sign in and verify the asset count, recent audit entries, a finding, a
   protected setting and the digest of a known PDF. Check for unfinished
   jobs, reports and deliveries. After reconciliation, start the remaining
   services and confirm one test delivery at the local sink.
6. Confirm that the offsite copy is actually offsite — open the object store and
   look, rather than trusting the job's exit code.
7. Record the wall-clock time it took and put that number in the table above.

If step 5 fails, the drill has done its job: a backup that does not restore is a
discovery worth making quarterly rather than during an outage.

### Temporary grants in the isolated application

Stop writes, API processes, workers, retries and schedules. Record the UTC
snapshot time, installation identity, policy revision, version of the
application and archive checksums. Restore the database and shared files
into empty isolated storage. Keep ingress and delivery closed. Discard
stale sessions and broker state. Verify all delegation limits, candidate
IDs, source versions, retired paths, individual grants, receipts and audit
records. Compare the database against separately verified records of any
later revocations, removals, disabled accounts or subscription changes.
A snapshot cannot attest to events after its creation.

Maintain quarantine whenever records are incomplete. A responsible local
administrator must resolve uncertain access before reopening. Replay
confirmed reductions using current previews. Check effective access at
the current UTC time, including overlapping independent sources, restricted
PDFs and the recovery account. Start only matching workers on a fresh
broker. Recheck each pending job by ID and verify cancellation or completion
before allowing delivery. Never load old executables against this schema.

### Reconciling access reviews

Preserve snapshots, decisions, receipts, the policy revision and mandatory
audit records together with grants and the report archive. Restore into a
closed installation. Verify installation identity and reviewer eligibility.
Compare the recorded target IDs, versions and applied decisions with trusted
records of later revocations. Invalidate restored sessions and keep workers,
delivery and user traffic stopped during reconciliation. Recheck any pending
reviews against current authorization and time. Reapply verified reductions
through a fresh preview, including dependent grants. A backup alone cannot
prove which decisions occurred later. If evidence is missing, keep access
restricted until a responsible local administrator resolves the gap.


### External identity recovery

After restoring a database with the external identity schema, keep all
user ingress, worker processes and external deliveries stopped. Use the
matching backend image and the trusted local recovery account to quarantine
the restored identity state:

```sh
python -m scripts.manage_identity --admin-email admin@example.com quarantine --installation <verified-installation-uuid> --confirm-closed-ingress
```

The command prompts for the local password and authenticator code, and
records a mandatory policy audit event. It suspends external identity
links, revokes their sessions, disables mappings and retires restored
membership sources. Reconcile verified changes after the backup date
before authorizing the provider, each identity, each mapping and each
source again. A fresh verified login is required for a new lease. Where
later evidence is incomplete, retain the quarantine. Manual permissions
also require the existing independent recovery checks. Never restore
external group evidence directly into manual membership.

See [Audit evidence](audit-evidence.md) for event semantics, protected handling and recovery in isolated integrations.

For an attached customer installation, follow the [customer workspace](customer-workspace.md) isolation and recovery steps as well.
