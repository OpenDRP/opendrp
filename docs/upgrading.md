# Upgrading OpenDRP

This document is the operator's checklist for moving a running installation to a
newer release, and for getting back to the previous one. It describes the
supported procedure, not every possible one.

Plan a maintenance window. Keep the installation closed to users until the
automated checks and a test notification have succeeded. The API applies
migrations under a PostgreSQL advisory lock at startup.

## Choosing a path to v0.12.2

Keep v0.11.1 pinned until the v0.12.2 release and its images are verified.
The v0.12.0 build stopped before publishing images. The v0.12.1 build
published candidates only. Skip both tags and all candidate images when
upgrading production installations.
The Connector SDK and the package catalog contract remain at 0.12.0.

This checkout targets v0.12.2. Use local builds for rehearsal until a release
is published. Review [Elastic License 2.0](../LICENSE) and its [scope](../LICENSING.md)
before adopting this code, especially if customers access the service.
Previously received AGPL copies retain their terms while you comply with them.
Pulling `latest` can cross this licensing boundary automatically.

- **New installation** — follow [deployment](deployment.md) with empty volumes.
- **v0.11.1 to v0.12.2** — use [the upgrade](#the-upgrade) below. The same
  procedure supports v0.11.0. Pin the exact target, keep the old images and
  take a verified snapshot. Equal versions, downgrades and unreviewed targets
  are refused. For [rollback](#rolling-back), restore the matched snapshot
  with the previous version and its keys.
- **v0.10.0** — use the offline procedure below directly with the target
  checkout. Never start the new backend on the original volumes.

## Moving from v0.10.0 to v0.11.0

**Breaking change.** Use this procedure once for a single v0.10.0 installation. Skip the ordinary in-place upgrade and downgrade steps below for this transition.

1. Schedule downtime, stop writes and scheduling, drain workers and take a matching database and report backup with its manifest. Save configuration, encryption keys, image digests and the original volumes separately. Verify restoration on an isolated copy. Keep the original offline.
2. Prepare Docker with local PostgreSQL 17 Alpine (`postgres:17-alpine`) and a trusted v0.11.x or v0.12.2 backend matching the exact version of the target checkout, plus Python 3.12 with cryptography. In a private directory outside the checkout store the old Fernet keys one per line and a fresh target key separately. Use restricted permissions. Set `PRIVATE` to the absolute directory, `MANIFEST` to the original manifest path and `BACKEND` to the local target image. Preview first, then use a new output directory.

```sh
python3 scripts/migrate_v010.py "$MANIFEST" --backend "$BACKEND" --old-keys "$PRIVATE/old.keys" --new-key "$PRIVATE/new.key"
python3 scripts/migrate_v010.py "$MANIFEST" --backend "$BACKEND" --old-keys "$PRIVATE/old.keys" --new-key "$PRIVATE/new.key" --output "$PRIVATE/converted"
```

3. Stop on any discrepancy. Require a completed output manifest with the exact target version and revision `0012_audit_evidence` for a checkout with the audit evidence schema, and a successful rehearsal restore. Restore the converted database and report archive together into **new** volumes with a separate project, fresh broker, scheduler state and signing secrets. Configure the new encryption key before starting the target. Keep notifications, scheduling and external traffic closed during verification.
4. Check accounts, roles, MFA, assets, findings, history, audit and downloaded PDF checksums. Sign in again. Connector tokens, provider credentials and approvals, notification credentials and active sessions do not transfer. Reconfigure channels and test with a private sink. Issue fresh credentials for the three [base functions](../README.md#first-party-connectors). Explicitly review and enable each eligible optional integration separately. Review schedules before allowing work.
5. Before admitting writes, either switch traffic once or stop the target and restore the original v0.10.0 stack with its original keys, data and files. Never run both schedulers. Later writes require manual reconciliation. There is no reverse migration.

## Versioning and where a version lives

Releases are Git tags of the form `vX.Y.Z`, published as container images at
`ghcr.io/<owner>/opendrp/<image>:X.Y.Z`, with an SBOM and build provenance
attached (see `.github/workflows/release.yml`).

The platform version is declared in `backend/app/__init__.py` and reported by
`GET /api/v1/health`. The base images ship with that platform version.
`scripts/check_version_consistency.py` checks platform metadata separately
from the SDK. Platforms v0.11.0 and v0.11.1 use SDK 0.11.1 and connector protocol 2.
The v0.11.1 patch keeps the 0.11.0 package catalog contract. Existing approved
packages retain their pinned images. Upgrading from v0.11.0 requires no offline
data conversion.
Optional packages have their own versions and pinned image digests. Check
compatibility against the package manifest before updating each one.

An installation pins the release through `OPENDRP_VERSION` in `.env`:

```dotenv
OPENDRP_VERSION=0.12.2
```

Left unset, Compose resolves every `opendrp` image to `:latest`. The wizard always
writes a pinned version, and the application refuses to start without one when
`APP_ENV=production`, so an unset value survives only in a checkout you are
building locally. `latest` is a moving target, and "the same version" stops being a
statement anyone can check. Pin the version.

## Before you upgrade

Review the [access modes](access-management.md) and record global accounts,
independent service credentials and a tested local recovery administrator.
The normal upgrade does not convert accounts or enroll employees. Keep the
policy revision with the backup inventory and [reconcile later changes](backup-restore.md#local-access-recovery)
before reopening a restored installation.

Check each package with `python setup.py connectors status <package>`.
For an interrupted operation, inspect the saved state and run
`python setup.py connectors recover <package>` to restore the selection
disabled. Never delete `pending.json` to bypass recovery.

Platform v0.12.2 does not support 0.1.x add-ons. On the **previous
installation**, save the private package directory securely. For each selected
package, including a disabled one without a running container, run
`python setup.py connectors disable <package>` and then
`python setup.py connectors remove <package>`. Confirm that the worker has
stopped and the selection is clear. Removal retains settings and history.
If a restored database still has a selection, use the matching previous
installation to clear it before retrying.
Do not delete private files or edit package versions to bypass these checks.

Upgrade without add-ons. After checking the new installation, install each
reviewed 0.2.0 package separately when available. Verify its catalog hash
independently and review its provider terms, permissions and image digest.
Grant fresh consent and verify entitlements before activation. The code
license does not grant rights to use a provider's service or data.

Review named accounts in Settings before switching versions. Existing approvals and limits remain in place. Missing or unapproved accounts require explicit approval, even if an old file sets `AUTO_APPROVE_PROVIDER_ACCOUNTS=true`. Existing Hudson Rock tokens remain active on upgrade. New installations must choose `breaches-hudsonrock` explicitly to send domains to Hudson Rock. Disable the worker and remove its token if this transfer is unwanted.


**Take a backup, and know that it restores.** An upgrade is the one operation
where the previous state is not recoverable from the repository, because the
schema moves with the images.

```bash
make backup          # pg_dump + report store into ./backups, then verified as readable
make backup-verify   # restores the newest dump into a throwaway database and checks it
```

`docs/backup-restore.md` covers off-host copies, retention and what is *not* in
the dump.

**Read `CHANGELOG.md` for the releases you are crossing**, not just the target
one. Configuration keys, migration steps and log shapes change there, and the
entry is curated for exactly this purpose. Entries that need operator action
carry an explicit warning.

**Check `.env.example` for new keys.** A release that adds a setting ships its
default in `.env.example`; compare it with your `.env`. In production a missing
*required* value is a startup failure rather than a silent fallback — that is
intentional, and it is why this step is early in the list.

The mechanical form of this step reads the diff for you, without writing
anything:

```bash
python setup.py --check
```

It reports settings the template defines and your file does not mention (each
with a default), keys your file has that the template never documents (a typo is
silent otherwise), any value still holding a placeholder, and the production
rules the application enforces at startup — the Fernet key's shape, the cookie flag, the subnet nesting. `--repair` then fills exactly the
empties and placeholders, leaving every value that already works alone.

## The upgrade

1. Before changing files, record the current application version, image IDs
   (`docker compose images`), profiles, TLS overlay, schema revision and backup
   ID. Save the source revision, Compose files, encrypted configuration and
   secrets separately. Verify an independent off-host copy. Compare a test PDF
   digest, asset and finding counts, non-default schedules, provider approvals
   and connector token prefixes before and after the change.
2. Stop incoming writes, drain pending jobs and deliveries, and close external
   access. Keep PostgreSQL and Redis running. Start with a healthy installation.
   Keep the original project name, volumes and profiles. Use the new maintenance
   scripts and set the target version in `.env`. For an unpublished build set
   a distinct local image prefix, e.g. `OPENDRP_IMAGE_PREFIX=local/opendrp`.
3. Run **one** command from the project root. For a source build use
   `python scripts/upgrade.py --build`. For an available published version use
   `make upgrade`. Do not pull an unpublished version.

The command compares configured services with running services, includes a
running Caddy overlay, prepares application images, stops writers and scheduled
backups, and checks the database for unfinished jobs, reports and deliveries.
If the queue has not drained, migration stops. Resume the unchanged version
under maintenance, reconcile outstanding work and repeat the checks.

The command saves a full snapshot labelled with the original version under
`backups/pre-upgrade/`. It verifies the exact timestamped set before starting
the new version and prints the verified dump path. Regular scheduled backups
rotate separately. The pre-upgrade directory has its own rotation on subsequent
upgrades using the same `BACKUP_KEEP` count. Keep the verified set off-host.

The command keeps existing images and data services. It waits up to five minutes
per startup group and checks API version, database, Redis and audit readiness
before starting workers. Worker and Beat health checks and a fresh heartbeat
from each enabled connector with a token are required. A disabled standalone
dnstwist container stays stopped. A final API version and readiness check runs
after restoring the selected profiles and TLS. No tokens are reissued.

After the checks, sign in through the usual HTTPS address. Compare the saved
values and verify a scheduled job and exactly one test delivery at a controlled
receiver. Do not reopen on a failed check. Keep the pre-upgrade copy outside
automatic retention. Test both a successful transition and a readiness failure
on an isolated copy before scheduling production maintenance.

## Schema revisions

Published v0.12.2 uses `0002_connector_addon` after `0001_initial_schema`. The Licensing Foundation migration `0003_installation_license` adds a fresh installation ID and starts in Community. Back up before upgrading. Restore the database with its encryption keys to preserve an activated license and installation ID. The subsequent `0004_report_branding` revision adds a neutral report presentation profile and marks existing report records as standard. Existing PDFs and queued report identifiers are preserved. The schema does not enable the executive renderer. To return to the previous schema, restore the verified pre-upgrade backup into a separate installation rather than discarding presentation data. The revision alone does not sanitize settings, invalidate sessions or reconcile unfinished work. Development revision `0005_access_management` adds disabled access policy storage. Existing accounts retain their roles and legacy access mode. No emergency local credential is inferred from existing password hashes. Use the existing local administrator CLI to establish a known recovery credential. The new policy row must exist before startup, and no route enables managed enrollment. Report and job data remain unchanged. Where an EAM membership or assignment refers to a user or asset, deletion requires explicit policy revocation first. This keeps the revision and audit transaction responsible for changes to access. Historical report proof IDs survive asset removal. A downgrade is accepted only while the policy is pristine, all accounts are legacy at their initial access version, and the new EAM tables are empty. Local recovery confirmation is intentionally not carried back to the old schema. If any EAM state has been used, keep the newer schema and restore a verified compatible backup in an isolated environment. Do not start an older binary against a database containing managed users or unreconciled policy state. Verify local recovery access, sessions, queued jobs and archived files before reopening ingress. Use the offline conversion above for the v0.10.0 boundary.

Development revision `0006_report_archive` stores restricted bytes inside PostgreSQL. Existing shared files stay on disk. Stop producers and workers, then back up both stores and preserve installation identity. Test recovery in isolation with a fresh broker. Reconcile revocations, recipients and outstanding jobs before any read or retry. Downgrade requires an empty restricted archive, including outstanding and cancelled requests. Otherwise restore a verified pre-change snapshot in isolation. Never point earlier software at this schema.

### Values worth checking by hand

**A setting that moves keeps neither an alias nor a fallback, by design.** The old
name is simply not read, and `python setup.py --check` reports it as *not
documented in .env.example* — which is the intended instruction rather than a
silent default. Recreate the container that reads it afterwards
(`docker compose up -d <service>` — a plain `restart` keeps the environment the
container was created with).

**The seeded rows are part of the schema.** `ingestion_service` selects the write
path from `drp_modules.storage->>'adapter'`, and an adapter it does not recognise
sends every finding of that module to the generic table instead of its own — no
error, just the wrong table. Two gates make that class of drift impossible to ship
unnoticed: `python -m scripts.check_schema_drift` compares the ORM models with the
schema the revisions build (no database needed), and the PostgreSQL migration test
suite compares `Base.metadata` with a migrated database *and runs the startup
seeder against it*. Both run in CI. `make check-backend-migrations` runs them on demand, inside the
running backend container, so it needs the installation up (`make up`) rather than
just checked out.

`scripts/check_migrations.py` enforces that every revision has a `downgrade()`
and that a deliberately empty one says so, so a release cannot ship a migration
that has no way back. A downgrade is still a schema change: it is only safe
together with the images that match it, which is what the next section is about.

### Source accounts and uniform connector labels

Keep historical connector identities and aliases. For new coverage, review the [optional packages](deployment.md#optional-packages) individually. A historical account confers no new access.

## The broker password and the network split

Two properties of the stack an operator has to know about, both about the same
boundary: the containers that hold a credential.

**Redis is the Celery broker, and it requires a password.** Not a cache that can
be thrown away: anything able to open a socket to it can push a task the worker
executes with the platform's own database credentials, read the payloads of every
other participant, and clear the rate-limit counters. Compose requires the value,
so the stack will not come up without it:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put the result in `.env` as `REDIS_PASSWORD`; Compose builds `REDIS_URL` from it
(`redis://:${REDIS_PASSWORD}@redis:6379/0`). The application refuses to start with
a non-loopback `REDIS_URL` that carries no password, so a deployment that is not
run through Compose is covered by the same rule. Rotating it later is two moves:
change the value, then `docker compose up -d --force-recreate redis backend
celery-worker celery-beat` — the broker and its clients must agree, so recreate
them together rather than one at a time.

**The stack is three networks, not one.** `opendrp-edge` carries the frontend and
the API; `opendrp-net` carries the API, the workers, PostgreSQL and Redis;
`opendrp-connectors` carries the API and the connector containers. A connector is
code this platform did not write, and it does not sit on the network that holds
the broker and the database — it has the token it was issued and the API, and
nothing else.

The subnets are `OPENDRP_EDGE_SUBNET` / `OPENDRP_DATA_SUBNET` /
`OPENDRP_CONNECTOR_SUBNET`, carved out of `OPENDRP_NETWORK_SUBNET` (the parent
range named by `TRUSTED_PROXY_IPS`). If your host already uses `172.18.0.0/16`,
set all four variables to a free range before the first start. The application
validates the relationship at startup: a sub-app outside the parent is a startup
error rather than an audit trail that quietly records nginx's address instead of
the client's.

## The audit trail

The audit trail is stored in the append-only `drp_audit_logs` table (bounded by
`AUDIT_RETENTION_DAYS`) and streamed as structured JSON to stdout for external
SIEM ingestion. (The cryptographic hash chain and `AUDIT_CHAIN_KEYS` were
retired in `v0.7.0`.)

## Optional: requiring a second factor by role

MFA is available to every account out of the box, but enrolled is not the same
as required: with the default, a stolen administrator password is still enough
for every admin route. Set this in `.env` to make the second factor a condition
of using an administrator account:

```bash
REQUIRE_MFA_FOR_ADMINS=true
```

What it does and does not do:

- An administrator with no enrolled authenticator is refused **every route except
  the ones that enrol one**, with `403` and `mfa_required` in the detail, and each
  refusal is audited as `auth.mfa.required` (with `reason: require_mfa` — the
  marker and the action are shared with the account-level gate, and this is what
  tells a reader which of the two refused).
- **It is asked at sign-in.** The sign-in response reports
  `mfa_required_by_policy`, so the frontend goes straight to the onboarding page
  and asks for the factor there, instead of the operator reaching the dashboard and
  meeting a refusal on the first page that happens to be protected.
- `/auth/mfa/*` stays reachable, so the account can enrol itself.
- **Analysts can be covered too, with `REQUIRE_MFA_ROLES=admin,analyst`.** The
  flag above adds `admin` to whatever that list names, so the two are read
  together rather than one replacing the other. An installation that wants the
  factor from everyone names all three roles; a viewer without a factor would then
  be held at the onboarding step, which is a deliberate choice rather than a
  side effect.
- **The recovery path is the setting.** There is no self-service reset, by design
  — a self-service reset is a bypass of the second factor — and
  `manage_admin onboarding-off` does not release this requirement, because it is
  not a flag on the account. An administrator who cannot enrol is released by
  setting `REQUIRE_MFA_FOR_ADMINS=false` in `.env` and then recreating the
  containers that read it:

  ```bash
docker compose up -d --force-recreate backend celery-worker celery-beat
  ```

  A *recreate* rather than a `restart`, the same as for every other setting:
  Compose fixes a container's environment when it is created. Separately,
  `python -m scripts.manage_admin mfa-off -e <email>` remains the recovery for a
  *lost device*: it clears the factor, and the account enrols a new one.

The default is `false`: turning it on is a decision, not a side effect of
deploying. An administrator meets it at sign-in, and then everywhere — not on
admin routes only.

## A password an administrator sets is temporary

This is not a setting: it is what the platform does with a credential that one
account chose for another, and it is the first thing an operator meets after an
administrator creates their account.

**A password typed for somebody else would otherwise stay in force forever.**
`manage_admin create`, `manage_admin reset`, creating a user over the API and
resetting a password as an administrator would all leave that password valid
indefinitely. Whoever typed the command would keep a working credential for an
account they do not own — in their shell history, their chat message, the runbook
that quotes the example password.

**So those actions mark the password as temporary**
(`users.must_change_password`), and clearing another account's second factor marks
the factor as owed again (`users.must_enrol_mfa`). Until the account completes the
step, the API answers `403` with `onboarding_required` for every authenticated
route except `/auth/me`, `/auth/password`, `GET /auth/mfa` and — once the password
step is done — the two enrolment endpoints. Sign-in itself keeps working, and the
frontend sends the operator straight to the page that completes the step:

- **Password first, then factor.** The enrolment endpoints re-check the password,
  so a factor cannot be attached while a temporary password is in force. The order
  is enforced by the server, not by the screen.
- **The installation's policy is a third reason to land on this page.** With
  `REQUIRE_MFA_FOR_ADMINS=true` an administrator who has no factor is asked at
  sign-in and reaches nothing else until one is enrolled — the same gate with one
  more reason. See "Optional: requiring a second factor by role" above.
- **Changing the password ends the account's other sessions** (refresh families
  revoked with reason `password_change`) and returns a fresh access token, so the
  operator is not signed out by the action that was asked of them.
- **A signed-in session is frozen, not just warned.** An account whose password is
  reset while a tab is open is refused from that moment, because the flags are read
  from the database on every request rather than carried in the token.
- **The one case the page cannot finish by itself:** a session that was already
  open when the password was reset does not know the temporary password. The page
  says so and offers sign-out: sign in again with the temporary value the
  administrator gave you, and the same page completes the change.
- **Audit trail.** The change is audited as `auth.password.changed` (`was_required`
  says whether it was demanded or voluntary, `refresh_families_revoked` how many
  sessions ended), a refused change as `auth.password.change_failed`, and the
  creation/reset/factor-clear events carry `onboarding_required` in their details.
  The routine 403 refusals are structured log events (`credential_onboarding_required`),
  not audit rows: the state they report was audited when it was created.

**Releasing an account that cannot complete the flow** — a temporary password
applied faster than it could be changed, a deployment with no authenticator app
ready yet, an account that has to be used before its owner reaches it:

```bash
docker compose exec backend python -m scripts.manage_admin onboarding-off --email user@example.com
```

`manage_admin list` shows what each account owes before you do that, so the state
is visible without a browser session. Clearing the flags does not weaken anything
by itself — the flags grant no privilege — but it does leave the administrator's
password in force, which is exactly the situation the flags exist to make visible.

**Nothing happens to an account until an administrator acts on it.** Nothing sets
these flags by running the platform; the next administrator action on an account
is what starts the flow for it.

## A recovery no longer grants administration

`manage_admin reset` used to end with two side effects nobody asked for: the
account became an `admin`, and it became active. A support reset on a viewer was
therefore a grant of administration over users, audit and settings, and a
`reset` or `unlock` switched a deliberately deactivated account back on. Neither
happens now. Roles and activity change only when a flag asks for it, and the
command prints every field it changed:

```bash
# change the password only — role and active flag are left as they are
docker compose exec backend python -m scripts.manage_admin reset --email user@example.com --password "NewStrongPass456!"

# say so when the change is wanted
docker compose exec backend python -m scripts.manage_admin reset --email user@example.com --password "NewStrongPass456!" --role analyst
docker compose exec backend python -m scripts.manage_admin reset --email user@example.com --password "NewStrongPass456!" --ensure-admin
docker compose exec backend python -m scripts.manage_admin reset --email user@example.com --password "NewStrongPass456!" --activate
docker compose exec backend python -m scripts.manage_admin unlock --email user@example.com --activate
```

If a runbook step relied on `reset` or `unlock` reactivating an account, add
`--activate` to it: the command now reports the account as still deactivated
rather than quietly fixing it. `create --force` overwrites the password and
likewise leaves the account's activity alone.

Two more differences worth knowing before the first upgrade:

- **The CLI uses the API's password policy.** It accepted 8 characters while the
  API required 12, so an installation could be bootstrapped with a password its
  own API would have refused. `create` and `reset` now validate with the same
  `validate_password_strength`, which means a short password in an old runbook is
  refused instead of accepted.
- **Every command writes an audit row.** `create`, `reset`, `unlock`, `mfa-off`
  and `onboarding-off` write `user.created`, `user.password_reset`,
  `user.unlocked`, `user.mfa.reset` and `user.onboarding.cleared`; `list` writes
  the same `users.list` read event the API writes. The row carries
  `details.source = "cli"`, `details.actor` naming the operating-system user, the
  target account in `details.target_user_id`/`details.target_email`, and
  `user_id = null` — a host operator is not a platform account, so a SIEM rule
  that selects on `user_id` will not see these rows. A mutating command whose row
  cannot be written fails rather than applying without a trail, which is why the
  backend container needs the same database access it already has.

The user API changed with it: the `toggle-active` operation on a user
(`PATCH …/users/{user_id}/toggle-active`) is gone. Activation is changed through
`PUT /api/v1/users/{user_id}` with
`{"is_active": false}`, the one operation that already audits the change as
`user.updated` — a script still calling the old route gets a `404`.

## Rolling back

Keep traffic closed. Record the failing phase and sanitized diagnostics.
If failure occurred before migration and all containers are unchanged, check
the old configuration and restart the stopped containers. Otherwise:

1. Stop every application process including connectors, worker, Beat and
   backup. Preserve the failed installation and its logs for diagnosis. Retain
   any changes made since the snapshot separately for manual reconciliation.
2. Use the saved Compose project, old images by recorded ID, profiles, TLS
   configuration and keys. Verify schema compatibility before starting the API.
   If in doubt, restore the exact verified pre-upgrade database and matching
   reports to isolated clean volumes using [the recovery procedure](backup-restore.md).
   With the current maintenance scripts, select the exact recorded dump using
   `CONFIRM_RESTORE=yes make restore FILE=backups/pre-upgrade/opendrp-20260913T041500Z-v1.dump`
   with your own timestamp. Use the saved application images only after the
   restored data has passed verification.
   Never downgrade the baseline to `base`, which drops the schema.
3. Use a fresh dedicated Redis volume for the restored installation. Keep
   prior queues isolated. Reconcile pending database jobs and deliveries against
   receiver records with outbound access blocked before enabling workers.
4. Repeat the readiness, sign-in, protected-setting, PDF and schedule checks
   against the original version. Route a synthetic notification to a test sink,
   confirm one receipt, and only then reopen. Record recovery duration and
   the latest change recovered.

## Rotating secrets

A secret that leaked is only a problem for as long as it is still accepted. That
makes rotation an operational capability, not a fire drill, and the platform is
built so that each of these can be done without losing stored data or signing
everyone out.

The sections below are the per-secret procedures, with the verification each one
needs. `python setup.py --force` does the mechanical part of all three at once —
it generates the new values and moves each replaced one into the matching
`*_PREVIOUS_*` list, so nothing they signed or encrypted stops verifying — and it
writes a timestamped backup of the file first. What it cannot do is the part that
depends on the running installation: `rewrap` and `status` after an
`ENCRYPTION_KEY` change, and an `ALTER ROLE` after a `POSTGRES_PASSWORD` change,
because the database volume keeps the password it was initialised with. It says
so when you run it.

### `ENCRYPTION_KEY` — the Fernet key for secrets at rest

It encrypts `system_settings.smtp_password`, `smtp_from_email`,
`alert_recipient_email` and `telegram_bot_token`, every provider key stored on a
source account (`source_accounts.api_key_encrypted`) and the TOTP secret of every
enrolled account (`users.totp_secret`). Two keys can be configured at once:
`ENCRYPTION_KEY` encrypts, and `ENCRYPTION_PREVIOUS_KEYS` (comma-separated) is
used only to decrypt.

**An enrolled authenticator is inside the procedure, not beside it.** A TOTP
secret is encrypted with the same key when the account enrols
(`users.totp_secret`), so `rewrap` re-encrypts it and `status` counts it alongside
the settings columns and the source-account keys. That is what makes the four
steps below sufficient: while a key that wrote a live factor is still listed in
`ENCRYPTION_PREVIOUS_KEYS`, `status` reports that value as readable under a key
other than the first, and the rotation is not finished until it does not. Drop the
key anyway and the factor is unreadable: that account is refused at its
second-factor step with `mfa_secret_undecryptable` in the log, because an
unreadable secret cannot answer "can this account prove possession". The way back
is `python -m scripts.manage_admin mfa-off -e <email>`, after which the account
enrols a new factor under the current key.

```bash
# 1. Generate the new key and the .env lines to paste.
docker compose exec backend python -m scripts.rotate_keys generate

# 2. Put the new key in ENCRYPTION_KEY and the old one in
#    ENCRYPTION_PREVIOUS_KEYS, then recreate the API containers so the new
#    key is loaded (`make restart` is down + up, which recreates them).
make restart

# 3. Re-encrypt what the old key wrote, then check nothing still depends on it.
docker compose exec backend python -m scripts.rotate_keys rewrap
docker compose exec backend python -m scripts.rotate_keys status

# 4. `status` says every value it counts is readable with key [0]: drop
#    ENCRYPTION_PREVIOUS_KEYS, recreate again, done. That count includes the
#    TOTP secret of every enrolled account (see above).
```

**A second-factor recovery code is derived from this key too.** Since the
user/RBAC round the digests in `users.mfa_recovery_codes` are HMAC-SHA256 keyed
from `ENCRYPTION_KEY` under a label of its own, so they are *not* re-encrypted by
`rewrap` (there is nothing to rewrap: the stored value is already a digest) and
they are **not** counted by `status`. What keeps a printed list working during a
rotation is `ENCRYPTION_PREVIOUS_KEYS`: every configured key verifies, the first
one signs. Dropping the previous key therefore retires the codes that were issued
under it — the account still signs in with its password and a live TOTP code, and
`POST /api/v1/auth/mfa/recovery-codes/rotate` issues a fresh list under the
current key. An installation that drops a previous key without rotating the codes
leaves those accounts without a recovery path until they do, which is the same
class of exposure as dropping a key a TOTP secret was written with, only with a
working way back.

Two properties are worth knowing before you start. `rewrap` **aborts** if it
meets a value no configured key can read — it will not skip it, because the next
step deletes a key. And a key listed in `ENCRYPTION_PREVIOUS_KEYS` must still be a
valid Fernet key: a typo is reported rather than worked around.

### `JWT_SECRET_KEY` — the signing secret

Rotating this would normally sign every user out, refresh tokens included — that
is what makes it get deferred. Listing the old secret in
`JWT_PREVIOUS_SECRET_KEYS` keeps verification working against both:

```bash
docker compose exec backend python -m scripts.rotate_keys generate --jwt
# paste both lines, then recreate the API containers so they reload them
make restart
```

Existing sessions keep working. Withdraw the old secret after
`JWT_REFRESH_TOKEN_EXPIRE_DAYS` (3 by default) — removing it from the list is what
invalidates the tokens signed with it, and until then it is still a live
credential, so a rotation triggered by exposure needs it removed sooner at the
cost of those sessions.

<!-- AUDIT_CHAIN_KEYS rotation retired in v0.7.0 SMB simplification -->

### Connector credentials and provider API keys

- **Connector tokens** are per connector, stored only as a SHA-256 digest, and
  rotated one at a time: `make connector-token-rotate NAME=phishing-dnstwist` (the
  Makefile writes the new value into the connector's `.env` variable), then
  recreate that connector:
  `docker compose up -d connector-phishing-dnstwist`. No other connector is affected,
  and no core secret is involved.
- **Provider keys** are scoped to an installed package. Disable that package, rotate the key with the provider, and repeat [verification and activation](deployment.md#optional-packages). Keep the provider key out of the base environment.

Connector scan jobs use a lease and active heartbeat. Upgrading or restarting a
connector can therefore recover an interrupted job automatically. The job is
retried only up to `CONNECTOR_JOB_MAX_ATTEMPTS`; after that it is marked `error`
so an operator does not get an infinite retry loop.

### PostgreSQL password

`POSTGRES_PASSWORD` in `.env` is only read when the database container is
*created*; changing it alone does nothing on an existing volume. The role's
password has to be changed inside PostgreSQL as well:

```bash
# Substituting these with $VAR only works in bash: cmd.exe and PowerShell pass the
# literal text. Use the POSTGRES_USER and POSTGRES_DB values from .env (both are
# `opendrp` in the template).
docker compose exec postgres psql -U opendrp -d opendrp -c "ALTER ROLE opendrp WITH PASSWORD 'the-new-password'"
# then set POSTGRES_PASSWORD in .env and recreate the API containers
make restart
```

`POSTGRES_PASSWORD` is also not stored encrypted anywhere: it is read from the
environment by every process that connects.

### If a credential was exposed, rotate in this order

1. `JWT_SECRET_KEY` — the exposed value may be a signing secret; sessions are the
   widest blast radius.
2. `ENCRYPTION_KEY` — every stored alert secret, provider key and enrolled
   authenticator secret is readable with it.
4. Connector tokens, one at a time.
5. Provider API keys, at the provider.
6. `POSTGRES_PASSWORD`, last: it is the one that requires recreating the
   writers, and doing it last means the value that leaked is already inert.

The GitHub secret-scanning gate (`.github/workflows/ci.yml`, the `secrets` job)
catches a committed credential, but nothing catches a leaked one, which is why
this list exists.

### Temporary access schema

Development revision `0007_delegation` follows `0006_report_archive`.
It preserves existing assignment IDs, modes, periods without limits and
enrollment settings. New delegation tables start empty. Keep older API
and worker processes stopped. Verify the head before starting matching
binaries. Upgrading does not enable the closed application. See
[temporary access](access-management.md#temporary-access-in-a-closed-installation).

Downgrade is restricted to a verified equivalent state with no delegation
decisions, candidates, paths, receipts or assignment history that would be
lost. If the guard refuses, keep access closed. Rehearse restoration of a
consistent backup and reconcile later changes before opening access.

### Access review history

Development revision `0008_access_reviews` follows `0007_delegation`.
The snapshot and decision tables start empty. Upgrading preserves existing
sources and periods. Keep older processes stopped and verify the current
head before startup. A downgrade to the previous revision requires both
review tables to be empty. Never delete history to satisfy this check.
See [access reviews](access-management.md#access-reviews-in-the-closed-application).

### External identity schema

Development revision `0009_external_identity` follows `0008_access_reviews`.
It adds independent identity, mapping, membership and session tables. Existing
accounts and manual grants are preserved. Stop older binaries and rehearse
backup restoration with sign-in closed. Downgrade is refused when identity
history exists. See [external identity](access-management.md#external-identity-in-the-closed-application).

### Development revision 0010_session_policies

This revision follows 0009_external_identity. It creates the session policy,
family assurance, provider assurance profile and one-time confirmation receipt
tables without enabling a policy or inferring authentication evidence for existing
sessions. It preserves existing Community sign-in and access state. The downgrade
guard refuses to remove any nonempty session policy, assurance, profile or
confirmation table.

The explicitly isolated test composition includes policy drafts, verified-factor
evidence, local confirmation and provider-profile administration. It is still
under development. Policy activation, controlled recovery and the complete
operation and browser matrices must be accepted before exposing the new
administration surface in an ordinary installation. Confirmation values are
short-lived and bound to a current family and a particular operation; the
database stores only their digests. They do not confer grants.

Restored session evidence is not proof of a current sign-in. On an isolated
EAM restoration with ingress and workers stopped, the host operator can run
the following explicit quarantine command against the restored database:

\`\`\`sh
python -m scripts.manage_admin session-quarantine --installation <deployment-id> --revision <restored-revision> --confirm-closed-ingress
\`\`\`

The command checks the installation and revision and atomically revokes
restored human session families, invalidates their assurance generations,
quarantines external memberships and advances the audited policy revision.
It preserves session and confirmation history. Keep ingress closed, reconcile
changes made after the snapshot, use a fresh isolated Redis volume and
invalidate the pre-restore JWT signing authority before reopening. Confirm a
fresh working local recovery administrator and current access policy. The
command neither reconciles missing post-snapshot evidence nor reopens ingress.

The nullable `jobs.session_authority` column is internal. Regulated jobs
carry the submitting family, installation, credential and policy revisions,
the operation and the original proof deadline. Connectors and report workers
recheck those bounds. They cannot renew a confirmation. The offline importer
requires the column to be empty for older jobs and full restores compare it.
A nonempty binding also prevents a downgrade.

In the isolated composition, the server classifies each global API operation
by method and route template. A fresh confirmation can be required for an
export, disclosure, report or administrative action. The client must wait for
a deliberate continuation and submit the unchanged request with its single-use
confirmation. Changed inputs, expired confirmations or changed permissions
require a fresh decision. Passive polling and reads do not extend idle time.
A service token does not inherit a human confirmation.

If incompatible factor requirements have removed every local recovery path,
close ingress and stop workers. Verify the installation and the affected
administrator, policy version and access revision independently. On the host,
run the following command with the current values.

```sh
python -m scripts.manage_admin recover-session-policy --installation <deployment-id> --revision <revision> --policy <policy-id> --version <policy-version> --administrator <local-admin-id> --confirm-closed-ingress
```

Enter the designated local administrator's password and a fresh local TOTP
at the prompts. The command refuses if another local path remains, the
selected rule does not block that account or retiring it would not restore
local sign-in. It retires only the selected policy, revokes the administrator's
families and records the decision. It does not remove the factor or issue
a session. Keep ingress closed until a fresh local MFA sign-in and policy
reconciliation have succeeded.

### Development revision 0011_scim_provisioning

This revision adds empty directory and security history tables after
0010_session_policies. It leaves existing accounts and permissions alone.
Provisioning is confined to the isolated access application. Stop writers,
workers and old binaries before upgrading. Rehearse on an isolated restore.
Downgrade refuses any directory history. Never clear it to force rollback.
See [the provisioning runbook](scim.md) before restoring an earlier backup.

See [Audit evidence](audit-evidence.md) for event semantics, protected handling and recovery in isolated integrations.
