# Upgrading OpenDRP

This document is the operator's checklist for moving a running installation to a
newer release, and for getting back to the previous one. It describes the
supported procedure, not every possible one.

Plan a maintenance window. Keep the installation closed to users until the
automated checks and a test notification have succeeded. The API applies
migrations under a PostgreSQL advisory lock at startup.

## Versioning and where a version lives

Releases are Git tags of the form `vX.Y.Z`, published as container images at
`ghcr.io/<owner>/opendrp/<image>:X.Y.Z`, with an SBOM and build provenance
attached (see `.github/workflows/release.yml`).

The platform version is declared once, in `backend/app/__init__.py`, and
`GET /api/v1/health` reports it — that endpoint is the authoritative answer for
"what am I running". The connector images are built and tagged from that same
release, and each connector registers that version as its `api_version`, so a
connector's row in **Settings → Connectors** names the release it came from.
`scripts/check_version_consistency.py` fails the build when that value,
`backend/pyproject.toml`, the newest `CHANGELOG.md` entry, the connector SDK
(its `__version__`, the `SDK_VERSION` it registers with, and
`connectors/base/pyproject.toml`) or `frontend/package.json` disagree, and the
release workflow refuses to publish a tag that does not match the code, so a tag
cannot name a version the images do not report.

The connector protocol revision is a different number: `protocol_version` is an
integer describing the shape of the connector protocol and is deliberately not
compared with the release.

An installation pins the release through `OPENDRP_VERSION` in `.env`:

```dotenv
OPENDRP_VERSION=0.10.0
```

Left unset, Compose resolves every `opendrp` image to `:latest`. The wizard always
writes a pinned version, and the application refuses to start without one when
`APP_ENV=production`, so an unset value survives only in a checkout you are
building locally. `latest` is a moving target, and "the same version" stops being a
statement anyone can check. Pin the version.

## Before you upgrade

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

## The schema and its single revision

`backend/alembic/versions/` holds one revision, `0001_initial_schema`, and it has
no parent. It creates the whole schema in one step — identity, assets, phishing,
breaches, DNS Security observations, exposure inventory, modules, findings, jobs,
connectors, source accounts, settings, the audit trail with its archive, the alert
queue and the report lifecycle — and seeds the built-in modules, the connectors
this release ships and the source accounts they draw on. A fresh installation
applies it once through the normal `alembic upgrade head` startup path, and
`docker compose exec backend alembic heads` confirms it inside a running
installation: there is no intermediate state left to rehearse and no
revision-by-revision checklist to read, because the schema a deployment runs is
the schema this release describes.

Nothing in the baseline deletes anything. The providers this platform does not
ship (Censys, FOFA, Criminal IP) are simply not seeded, and their provider code is
not in the repository; observations already recorded for them stay readable as
evidence.

The two index families described below are the only part of the baseline that
behaves differently on a populated database than on an empty one, so a populated
database still moves in a maintenance window — the collapse changed the shape of
that window, not whether one is needed.

### A database created by an earlier build

A database an earlier build of this repository created already holds this schema.
Alembic cannot move it on its own, because the revision id recorded in
`alembic_version` names a file this release no longer ships, and `alembic upgrade
head` refuses to start rather than guess what that file would have done. Adopting
it means recording the revision the database is already at:

```bash
make backup                       # the dump is what makes this reversible
docker compose exec backend python -m scripts.migrate
```

`scripts/migrate.py` recognises a recorded revision outside the script directory,
logs `migration_adopted` and records `0001_initial_schema`: nothing is created and
nothing is dropped. A revision it cannot place is refused rather than guessed at,
which is the case of a database this project did not create.

When the API container is not running, the same step by hand is the row itself —
`alembic stamp` cannot do it, because stamp reads the recorded revision before it
writes and stops on the id this one command exists to replace:

```bash
docker compose exec postgres psql -U opendrp -d opendrp -c "UPDATE alembic_version SET version_num = '0001_initial_schema'"
```

Recording the revision states a decision; it does not check one, so confirm the
equality first.
`make check-backend-migrations` runs both halves of that check inside the running
backend container — the ORM models against the schema the revision builds, and
`Base.metadata` against a database migrated from scratch — and
`tests/test_alembic_migrations.py` does the same round trip in a disposable
database. If`make backup` or `make backup-verify` did not succeed, stop here rather than recording the revision: restoring that dump is the only path back.

Then add only the integration variables `.env.example` has gained; existing
provider and worker secrets must be preserved. Two of them are new and optional —
Compose's defaults apply when the file omits them: `MIGRATION_LOCK_TIMEOUT_MS`
bounds how long the upgrade waits for a lock before failing with PostgreSQL's own
`lock_timeout` error (the alternative is a container that is merely "unhealthy"
while the startup migration blocks, with nothing naming the wait), and
`MIGRATION_STATEMENT_TIMEOUT_MS` is `0` on purpose, because the index builds below
are legitimately the longest statement this platform runs. Configure DNS sources
through the [DNS connection guide](dns-security.md#connect-the-workers) and paid
passive providers through the
[source intelligence guide](source-intelligence.md#opt-in-setup).
Schedules dispatch ready sources independently, but disabled or unconfigured
entries stay blocked, and provider workers still need explicit enablement and an
approved source-account budget. The base Compose startup does not enable optional
worker profiles.

> For legacy pre-`v0.8.0` databases adopted from an older baseline snapshot, run
> `make check-backend-migrations` to verify there is no schema drift against
> `0001_initial_schema` (refer to git history of `docs/upgrading.md` at tag
> `v0.8.1` if you ever need incremental manual DDL adoption snippets).

### The baseline's index families take a write lock

Building an index is not a lock-free operation: `CREATE INDEX` holds a lock that
blocks writes to the table for the duration of the build, and Alembic runs the
whole revision in one transaction. The baseline creates the indexes behind asset
matching, the asset list order and substring search, and — over expressions rather
than columns — the ones the matching rule itself compares. On an installation with
a large `drp_findings`, `drp_phishing_domains` or `source_observations` table those
builds are the longest part of the upgrade, so run it in a maintenance window
rather than during peak ingestion; a fresh database builds them in milliseconds.
`CREATE INDEX CONCURRENTLY` is not an option here: it cannot run inside a
transaction, and therefore not inside an Alembic revision.

The baseline also installs the `pg_trgm` extension, which its substring-search
indexes use, and `uuid-ossp` for the UUID defaults. The role that runs migrations
must therefore be allowed to create extensions in the database — which is the case
in the shipped Compose deployment, where the application role owns the database.
`downgrade()` drops the indexes and deliberately leaves both extensions installed:
an extension is database-wide, and another index or an operator's own query may be
using it.

The expression indexes exist because the matching rule never compares a stored
column: it compares `lower(rtrim(trim(x), '.'))`, and an index on the bare column
cannot serve that predicate. Without them the involvement counters on the asset
list and the `has_findings` filter fall back to scanning the module tables —
measurably (2000 assets, 100k breaches: 7.6 s for a page of 20
rows, and a `statement_timeout` refusal when the same rule was used as a filter).
The expression has to stay character-for-character equal to the one
`app/services/asset_matching.py` renders; a test compares the stored definition
so a refactor of the helper cannot silently orphan the indexes.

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

The labels are one scheme, and the baseline seeds exactly it. Every bundled
connector is named `<module>-<provider>` — `phishing-dnstwist`, `phishing-shodan`,
`phishing-netlas`, `breaches-hibp`, `dns-rdap`, `dns-resolver`, `dns-ctlogs`,
`dns-tlsprobe`, `dns-virustotal`, `dns-shodan`, `dns-netlas` — with a `-<task>` suffix where one provider serves
several sources, as in `exposure-netlas-endpoints`, and the module id is the word
the job type uses (`dns.rdap`, not `dns_security.rdap`). Compose service names
follow the label (`connector-phishing-dnstwist`, `connector-core`).

Each seeded row also carries its earlier label as an alias, and the first alias is
what the source identity is derived from: a connector image that registers under
the name it was built with still authenticates, still owns its job type, and still
attaches its observations to the same provider, so an upgrade does not fork a
source's history. The same holds for `CONNECTOR_NAME` values and issued-token
labels. `dns_security` remains accepted as an alias for the module id and for a
connector's type, and the `schedule_dns_security` column keeps its name. Provision
new connectors with the current label rather than an earlier one, which would be a
second identity for the same source.

A provider account is separate from an individual module worker. Existing
account groups are created with `approved: false`, so explicitly review Settings
→ Connectors → Provider accounts and set a conservative requests/minute and
daily budget before enabling a provider worker. Credentials stay in each
worker's environment/secret manager; `credential_ref` stores only the variable
name. Jobs freeze account limits, connector config, manifest and target assets
when queued, so editing a policy affects future jobs only.

The breach worker is one of them. `breaches-hibp` used to sit outside this
mechanism: its row declared no provider, so a revoked key produced a short list
that read like "no breaches" and its requests were not drawn from any account.
On the first start after the upgrade the startup seeder creates the `hibp`
account with `approved: false` and binds the connector to it, for an adopted
database as well as a fresh one. Until you open Settings → Connectors → Provider
accounts and approve that policy, a breach scan is refused as
`account_policy_unapproved` — a named reason in the Jobs page rather than an
empty result. Approve it with a requests/minute you are willing to spend (10 is
the worker's own default and matches the conservative reading of the lowest paid
HIBP tier); `HIBP_API_KEY` in the worker's environment remains the credential,
and a key stored on the account takes precedence over it.

Breach identity is per source account: `(source_id, breach_name, matched_email)`,
with the partial-index domain fallback where a provider reports no address. Two
providers reporting the same incident are two rows, which is the point — the same
breach seen twice is evidence, not a duplicate. Run
`python -m scripts.check_schema_drift` before the deployment and perform the
PostgreSQL migration round-trip in a disposable test database before rollout.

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
- **Provider keys** (`SHODAN_API_KEY`, `HIBP_API_KEY`, `DNS_SECURITY_CTLOGS_API_TOKEN`, `DNS_SECURITY_VT_API_KEY`) live either in a connector
  container's environment or on the source account that owns the credential
  (`PUT /api/v1/connectors/accounts/{account_id}/api-key`), where the ciphertext is
  covered by the `rewrap` above. Rotate them at the provider, update whichever of
  the two holds the key, and recreate the affected connector:
  `docker compose up -d connector-pro`.

Both cases need a *recreate*, not a restart: Compose fixes a container's
environment when it creates it, so `docker compose restart` keeps the value the
container started with (the same reason the Compose file's own comments give
`up -d` rather than `restart`). For a provider-key change in the tooling
stack, use `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --force-recreate connector-pro`.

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

### Confirming a provider plan before a capability spends

Two workers now treat the plan entitlement as an operator statement rather than as
something implied by a switch. This is a behaviour change on upgrade, and it is
deliberate: a capability that is on but not permitted would spend an account's credits
and break the vendor's terms at the same time.

* **Shodan.** The five capabilities added with the budget wave — page body, certificate
  subject, HTML hash, organisation/network pivots and the free host lookup — no longer
  run on their toggle alone. Set `provider_terms_acknowledged: true` in the connector's
  configuration form, or `SHODAN_TERMS_ACKNOWLEDGED=true` in the service environment.
  The three historical questions (`ssl`, page title, favicon) keep running unchanged:
  they were already being asked when this gate arrived.
* **Netlas.** An `http.body` search runs only when `http_body_acknowledged: true`
  (registry config) or `INTELLIGENCE_HTTP_BODY_ACKNOWLEDGED=true` (environment). On an
  installation that relied on the previous default, the body question stops until the
  statement is made; certificate, title, favicon, WHOIS and MX questions are unaffected,
  and a scan with a brand but no acknowledgement reports
  `licence_acknowledgement_required` in its summary (`partial` when the other questions
  still produced findings, `skipped` when they produced none).

Both refusals send nothing to the provider, so an upgrade cannot spend a credit before
the operator has confirmed the plan. Nothing in the database changes and no SQL is
needed.
