# Security model

What this page is for: to state the trust boundary once, so that a control is never
described as stronger than it is. The deployment's secret store is the `.env` file on
the Docker host — nothing else holds a secret, and anything that can read that file
has already won. Everything inside the Compose file set is **one** trust domain:
`docker compose exec` into any container reaches the same network as the API, and the
database credentials in the API's environment are the platform's. Connector containers
are the exception by design, and they are the reason the network is split: a connector
is code this platform did not write, and it is given a token, not a database login.

Layers of configuration — which setting lives in `.env`, in the UI, or in a connector's
own `.env` — are in [configuration.md](configuration.md). The deployment procedure that
turns this page into a running installation is in [deployment.md](deployment.md).

Installation licensing uses a separate offline Ed25519 trust set. Only the
administrator of an ordinary installation may preview and replace a license.
The signed document is encrypted in the database and license responses exclude
it. The license does not modify user permissions or provider approvals. See
[installation licensing](licensing.md) for expiry and recovery limits.

## Enforced by default

**Containers run with the kernel's help, not with root privileges.** The services that
run the platform's own code (API, worker, scheduler, connectors, archiver) carry
`security_opt: no-new-privileges`, `cap_drop: [ALL]` and, where they do not need to
write to their own filesystem, `read_only: true` with explicit `tmpfs` mounts for the
paths each one writes (nginx's cache and pid file, the rendered HSTS include, the
connector liveness file). The datastores and the web server carry the same
`no-new-privileges`/`cap_drop` treatment, and the web server is read-only as well.
`docker-compose.yml` is the source of truth for which service carries which of these —
read the service block before assuming a control is on, because a missing line is
invisible at runtime.

**Images are not root.** The API, the worker, the scheduler and the connectors run as
an unprivileged user (`opendrp`, and uid `10001` in the connector images). Generated
report PDFs land in a shared `reports_store` volume created with mode `0700` and owned
by that user, so one container's rendering cannot be read by another service that has
no business reading it.

**The network is split three ways, and the split is the connector sandbox.**
`opendrp-edge` carries the browser-facing nginx and the API. `opendrp-net` carries
PostgreSQL, Redis and the processes that use them. `opendrp-connectors` carries only
the connectors and the API — a connector has no route to a datastore, whatever it does
with the token it was issued. The four subnets are named in `.env`, and the application
refuses to start if a network lies outside the parent range: the failure that would
otherwise be silent is every audit row recording nginx's address instead of the
client's.

**Redis is authenticated, because it is not "just a cache".** It holds the Celery
broker, the rate-limit counters and the scan leases, so a process that can reach it can
push work the worker executes with the platform's own database credentials. The broker
password is required by the Compose configuration, and `scripts/check_compose_healthchecks.py`
fails a build whose `REDIS_URL` has no password — a password no client sends is
decoration.

**Secrets live in the environment, and only there.** Provider API keys are never
stored in the core settings table; they are read from the connector-scoped names in
`.env` (`SHODAN_*`, `HIBP_*`, `DNSTWIST_*`, the intelligence providers). Secrets an
operator enters in the UI (SMTP password, Telegram token) are encrypted at rest with
`ENCRYPTION_KEY` via `MultiFernet`, and sender and recipient addresses are masked in
API responses. Rotation is a three-step, reversible procedure — new key first, old key
in `ENCRYPTION_PREVIOUS_KEYS`, `python -m scripts.rotate_keys rewrap`, then drop the old
key once `status` reports nothing depends on it ([upgrading.md](upgrading.md)). A value
that is not a valid Fernet key is a startup failure in every environment: a derived key
cannot read what the real key wrote, and tolerating the typo turns "the stored secrets
became unreadable" into a mystery. The one-time second-factor recovery codes are
HMAC-SHA256 digests keyed from the same value under a label of its own (previous keys
verify, so a printed list survives a rotation that still lists the old key): a copy of
the database alone is not enough to produce a code that verifies, and the codes are
checked without a slow hash, which is why they are not `bcrypt` — [description.md](description.md)
records that choice beside the rest of the second-factor behaviour.

**Connector credentials are digests.** A connector token is issued by the core and
stored only as a digest; the connector name reported back is a diagnostic hint, and
only the stored digest authorizes anything. The core logs every refusal, which is what
makes a mis-keyed connector findable:

```bash
docker compose logs --tail=50 backend | grep connector_credential_rejected
```

**An invitation link is a digest, and it is spent once.** The account an administrator
creates by invitation carries no password the administrator ever knows: the core stores
only the SHA-256 digest of a 256-bit token and shows the plaintext once, so a database
copy holds no usable link. Accepting the invitation is what sets the first password, and
it clears the digest, resets the sign-in lockout, revokes any refresh family that already
existed and writes `auth.invitation.accepted` in the same transaction; an unknown link and
an expired one answer identically, because a difference between the two would let the
public endpoint test whether an address was invited. The link is mailed only when SMTP
and a non-loopback origin are configured, since a link to `localhost` in a mail is a link
to the reader's own machine.

**The connector segment is a trusted segment, and its transport must be `https` outside
it.** A connector holds a token that can claim and report work, and the core reads it as
that connector — so anything able to read the segment's traffic can replay the token, and
anything able to rewrite it can answer as the core. The Compose file set puts connectors on
`opendrp-connectors`, which by design does not reach a datastore, but that is a network
boundary, not a cryptographic one: on one host it is one trust domain, and plain `http`
there is a statement about who else runs on the host. Any `CORE_URL` that reaches the core
across another host or another network must be `https`; the connector SDK warns at startup
when it is given a plain `http` URL that is neither loopback nor a single-label container
name, because a token sent in clear on a shared network is already disclosed.

**Sessions are cookie-bound and MFA is available.** `AUTH_COOKIE_SECURE=true` is
required in production, the refresh cookie is not sent over plain HTTP, and
`REQUIRE_MFA_FOR_ADMINS` turns the second factor from a feature into a gate
(`MFA_ISSUER` names the enrolment key so two installations are distinguishable).
Enrolling a factor ends every other session in the same transaction, because a
refresh token minted before the enrolment would otherwise keep signing in without
a code; an access token already minted stays valid for its remaining minutes, which
is bounded by `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` rather than by the factor.

**Every important event is auditable.** Audit
rows are written as JSON with the five fields the SIEM contract names (`timestamp`,
`user_id`, `action`, `ip_address`, `details`) to both stdout and `drp_audit_logs`:
each row is persisted to the append-only `drp_audit_logs` table (bounded by
`AUDIT_RETENTION_DAYS`) and streamed as structured JSON to stdout for external
SIEM / log-collector ingestion.

**Rate limiting has four layers, and the outermost one is in this repository.** Login
attempts are bounded per IP (`app/core/rate_limit.py`), manual actions per user and
scope (`app/core/manual_rate_limit.py`, from `users.rate_limit_minutes`),
authenticated request volume per account (`app/core/request_rate_limit.py`, from
`AUTHENTICATED_RATE_LIMIT_PER_MINUTE`), and connector-protocol traffic per source
address (`600` requests a minute, checked before the connector token is resolved, so
an invented token costs no database lookup; `app/api/deps.py`). The connector bound is
sized against normal polling — twelve workers polling every five seconds is 144
requests a minute — so it never throttles a healthy installation. All four are
**fail-open** on a Redis outage,
by their own design, on the grounds that locking every operator out is worse than
losing the throttle for the duration; that is why the nginx edge limits in
`docker/nginx/` exist as the bound that does not depend on Redis. The values are
recorded in [configuration.md](configuration.md), and the Redis keys, subjects
and windows in
[observability.md](observability.md#rate-limit-keys) — a lockout is investigated
by reading the key, not by reading the module.

**HSTS is off until an operator turns it on.** Both the API and the UI's nginx read the
same `HSTS_ENABLED` / `HSTS_MAX_AGE` / `HSTS_INCLUDE_SUBDOMAINS`, so the header cannot
disagree with itself depending on which service answered. The default is off because
the promise cannot be withdrawn early: an internal installation with a self-signed
certificate would become unreachable for every browser that had already seen it.

**Container logs are bounded.** The `x-logging` anchor in `docker-compose.yml` caps
each container at 10 MB × 5 files. That bound is a debugging convenience, not a
retention policy — durable audit history belongs in the collector and the SIEM
([observability.md](observability.md)).

## Roles, and what each may do

Three roles, four capabilities, one table. `backend/app/core/permissions.py` is
the only place the mapping lives; a route names a capability through a dependency
in `backend/app/api/deps.py` instead of repeating a list of roles, so “what may an
analyst do?” is answered by reading one file rather than the route table. The
previous shape was three predicates — and the one named `require_viewer_plus`
accepted every role, so it read like a boundary while checking nothing.

| Capability | viewer | analyst | admin | What it reaches |
|---|---|---|---|---|
| `self_service` | yes | yes | yes | Your own account only: password, second factor, sessions, own security activity. Every role holds it, including a role added later, because the holder's own credential is their business; the sign-in gate already refuses the account everywhere else while that credential is out of order |
| `view_platform` | yes | yes | yes | Reads: dashboard, inventory, findings, reports, alert lists, exports. The audit trail is *not* in this set — its read routes are administrator-only |
| `analyse` | no | yes | yes | Running scans, triaging a finding, promoting an observation into a monitored asset, deleting a breach, phishing or DNS finding |
| `administer` | no | no | yes | Accounts and roles, settings, connector tokens, the audit trail, deleting an asset, a report or a job |

The split stops at four because those are the levels the platform enforces. A
narrower audience is a capability added to that table and pointed at the route —
not a fifth `if` in a router.

**Every route is checked on every run, not remembered once.**
`backend/tests/test_route_access_gate.py` walks the application's real route
table — following the routers FastAPI includes lazily, and including the alias
the DNS module serves with `include_in_schema=False`, which is exactly where a
missing gate would hide — and fails a route that carries neither a capability nor
one of six named public reasons (liveness, readiness, sign-in, refresh, logout,
the metrics scraper). The connector protocol is recognised by its own
dependency and asserted to stay under `/api/v1/connectors`, so that exemption
cannot spread to a browser route. The exception list is checked in both
directions, because a stale entry is where the next ungated route gets buried,
and every `UserRole` member has to appear in the capability table: a fourth role
added to the enum without being placed there fails the gate instead of silently
inheriting everything that used to read “viewer+”. The `Access` column in
[api.md](api.md) is compared with the same table, so the reference cannot drift
from the code in either direction.

**A refusal leaves a trace.** A `403` used to be invisible in the audit trail: a
viewer asking for an administrator route was answered and forgotten.
`authz.denied` now records `path`, `method`, the account's `role` and the
`required` capability, **once per account, method and route per five-minute
window** — the cheaper it is to be refused, the more rows a client ignoring the
`403` would otherwise write, and those rows land on the database that serves the
rest of the platform. When Redis is unavailable the window is enforced
in-process instead, so an outage duplicates a signal rather than losing it. A
second factor refused by policy keeps its own action, `auth.mfa.required`.

**A host operator is not an administrator.** `manage_admin` writes its own audit
rows (`user.created`, `user.password_reset`, `user.unlocked`, `user.mfa.reset`,
`user.onboarding.cleared`) with `details.source = "cli"` and the operating-system
user that ran the command, and a mutating command whose row cannot be written
fails instead of applying. It also changes no role and no active flag unless it
is asked to with `--role`, `--ensure-admin` or `--activate`: a password reset
used to promote the account and reactivate it, which meant a support reset was
silently a grant of administration.

## Access lifecycle in development

Managed enrollment is disabled. There is no public policy writer or managed
data route. Existing account roles and the session lifetime described above
continue to apply to ordinary accounts.

The internal managed boundary binds a signed login to a live session family
and account version. Conversion revokes prior families in the audited policy
transaction. A managed sign-in retains its mode across identity provider
logins. Directory group mappings cannot restore a global role. The local
second factor and credential setup gates still apply. A managed account
without a grant, or past paid access and grace, retains account self-service
and logout. Its stored role grants no installation data. Administrative
recovery uses a separate local administrator.

Every new protected use reads the account, policy revision, assignments and
current license. An uncertain decision stops access. A policy writer and a
protected use serialize at the database transaction boundary. After a
revocation commits, the next request must use the new state even in an open
tab. A client may still have bytes delivered earlier. Keep transactions short.
Long operations must bind the requesting identity, original bounds and revision,
then recheck on retry and before release. Never release bytes before the
required audit and transaction commit. No public managed file delivery is enabled.

Service API tokens represent independent automation. The creator is recorded
for provenance. Changing or removing that account does not revoke automation.
Review integrations and revoke their credentials explicitly. A service token
cannot impersonate a managed account. Scheduler maintenance and connector
processing use their own service authority. That authority does not permit
delivery of a user's export or reuse of a previous authorization decision.

### Scoped data in development

The internal data service checks active assignments for each action and
asset in the same transaction as the use audit. Disabling the last grant
closes the operation. Continuation pages require the previous policy revision.
After a conflict, discard the page, suggestions and counts and start again.
A revision is a consistency check. Every request still needs a live session
and a new decision.

An asset grant names an inventory UUID. Findings store matching strings.
For a protected projection each required key must resolve to a single
canonical inventory entry across the installation, of the expected type,
created before the observation and unchanged since then. A later inventory
edit can hide an older finding even when the edit only changed criticality.
This conservative rule also excludes unproven spelling variants and cases
where one asset was deleted and another was created under the same name.
Every linked asset must pass. In particular, a breach with a mailbox needs
both that mailbox and the matching domain, and a DNS value used as a second
identifier needs its own evidence. Exposure rows linked to a phishing
candidate and candidates with conflicting source associations are excluded.

Lists, details, history, search, filter choices and charts share the SQL
selection. The public projections for sorting and matching contain only
approved labels and categories. A separate permission on every linked asset
can add validated contact values, selected data classes or a URL origin.
Raw responses, descriptions, URL credentials, paths and parameters stay out.
Inline JSON and CSV require export permission in the same scope and fail
above 1,000 rows. Status changes lock and check the full batch before writing.
The audit records each affected ID and the status transition in that transaction.

These internal adapters provide no access to alerts, saved reports, job
metadata, notifications or file delivery. Those channels require a separate
check of the exact result, its audience and current access at delivery time.

### Restricted reports in development

The internal archive is separate from the shared file store. Registration of
its worker is explicit and disabled in the application. The legacy report
list, download, deletion, retention, task and job paths do not distribute
restricted results. Existing shared PDFs keep their original audience.
A scheduled digest gathers its own data and never receives a restricted PDF.
No mail, notification, public link or deferred CSV channel is enabled.

A manual request names one assigned group and an explicit set of recipients.
The service freezes the installation, verified human session, policy revision,
asset IDs, hashes of projected source records, field level and presentation.
The queue carries only the report ID. Retry an uncertain dispatch with that
same ID. The worker checks the original session and current grants before
rendering and again at publication. A new grant cannot enlarge the snapshot.
A change to the source evidence or loss of required access cancels generation.
A lost broker message can leave an outstanding request for reconciliation.
The executive template also requires its own feature entitlement.

Only a successful transaction publishes the bytes, their SHA-256, the ready
state and the audit event together. Files are rendered in memory. The database
is trusted storage. Checksums detect inconsistent data but do not protect
against an operator rewriting both content and evidence.

Only the initiator may see a job, subject to the document rules. The author
must be in the audience to read the result. Each managed reader needs current
report access to every covered asset and the required disclosure level.
Missing or changed evidence hides the result. Request a new report against
the current inventory. A current human administrator of the same installation
can read a verified ready document even after paid access ends. This exception
does not authorize generation. An administrator can explicitly remove the
restricted record and its bytes. Review outstanding requests and archive
growth separately from shared file retention. Follow the [upgrade and
recovery instructions](upgrading.md) before restoring access.

## What the operator must verify after deploying

The repository ships the controls above; it cannot ship the ones that depend on the
host around it. Check these before considering an installation production-ready.

1. **A TLS terminator, and its address in `TRUSTED_PROXY_IPS`.** The API resolves the
   client address itself, walking `X-Forwarded-For` from the right and believing only
   addresses in `TRUSTED_PROXY_IPS`. Compose appends this deployment's own subnet
   automatically; add any *additional* proxy range by hand. A proxy that sets no such
   header — or one whose address is not listed — gives every audit row the proxy's
   address instead of the user's, which is a quiet, permanent loss of evidence.
   `docker/nginx/reverse-proxy.example.conf` is a working configuration for that role.
2. **Ports published on loopback** unless a proxy on another host has to reach them.
   `FRONTEND_PORT`, `BACKEND_PORT`, `POSTGRES_PORT` and `REDIS_PORT` are the *host*
   bindings; the browser origin is `CORS_ORIGINS`, which is the terminator.
3. **`HSTS_ENABLED=true` only once the certificate in front of the host is one your
   users' browsers already trust**, and never while the installation is still served
   under two origins.
4. **Alert secrets entered in Settings, provider keys only in `.env`.** Neither belongs
   in the other place: a provider key in the settings table is a key the UI can be made
   to reveal, and an SMTP password in `.env` is one the UI cannot rotate.
5. **One connector token per connector and module** (`make connector-token NAME=… TYPE=…`).
   A token pasted into the wrong `CONNECTOR_TOKEN_*` variable looks exactly like a
   connector that is not running.
6. **Ship audit stdout to an external SIEM / log collector.** The SIEM's copy of
   that stream is the independent witness outside the host that holds the database
   ([README.md](../README.md#operations)).
7. **Backups: run, verify, copy off the host, and encrypt them at rest.** Encryption is
   the operator's responsibility and the archive contains the audit table and the
   encrypted settings ([backup-restore.md](backup-restore.md)).
8. **Key rotation on a schedule** — `JWT_SECRET_KEY` and `ENCRYPTION_KEY`
   each keep previous values so that rotation is reversible.
9. **No placeholders left.** `python setup.py --check` reports a documented key your
   file lacks, a key your file has that the template never documents, a leftover
   `REPLACE_WITH_…`, and the production rules the application enforces at startup.
10. **Resource limits against the set you enabled.** The limits in
    `docker-compose.yml` are per service and are *caps*; the sum across the services and
    profiles you actually run is the number that has to fit on the host
    ([configuration.md](configuration.md)).

## Accepted risks, and what bounds each one

| Risk | What bounds it |
|---|---|
| Rate limits fail open when Redis is unavailable. | The nginx edge limits in `docker/nginx/` do not depend on Redis, and every block is recorded in the audit trail (the first rejection of each window, so the audit write cannot itself become the amplification). |
| Secrets are visible to anything that can run `docker inspect`. Docker secrets are deliberately not used. | The host `.env` file and access to the Docker socket *are* the trust boundary; the residual is stated rather than hidden, and the Compose comments say so where the secret is declared. |
| The local audit table is mutable by a host/DB root. | Ship the structured JSON audit stdout stream to an external SIEM or log store in a separate account. |
| One Redis holds the broker, the counters and the scan leases, and persistence is deliberately disabled. | A restart loses in-flight tasks and counters rather than restoring a half-written queue; findings are durable in PostgreSQL *before* delivery, and the scheduler re-creates the periodic work, so the backlog is delivered once Redis, `celery-beat` and `celery-worker` are back. |
| `dnstwist` is a distribution package whose CLI the connector parses (JSON fields, fuzzer vocabulary, resolved-address dictionary). | The package is pinned to an exact Debian version in `connectors/dnstwist/Dockerfile`, and to the same one in `backend/Dockerfile`, so a base image whose archive serves another release fails the build. The connector also checks `dnstwist --version` at startup and exits non-zero — with both versions and the fix in the line — if it is not the release it was written against (`_EXPECTED_DNSTWIST_VERSION`; `backend/tests/test_dnstwist_cli_version.py`). A version change is therefore a deliberate edit in this repository rather than something that arrives silently and shows up as fewer findings. |
| A send whose acceptance is unknown (a timeout or a lost response after the provider may have accepted it) is sent again when its recipient hold ends. The provider offers no idempotency key that would stop it. | The hold is `ALERT_RECIPIENT_HOLD_SECONDS` (default 900 s), so the second send comes no sooner than the window. Each ambiguous row shows in `/api/v1/alerts/health` and `opendrp_alert_deliveries{status="ambiguous"}`, and an administrator can end the hold early after reconciling it with the recipient's log (`POST /api/v1/alerts/recipients/{key}/release`). |
| No WAF, no external load balancer, no HA: single PostgreSQL, single Redis, one scheduler, a local report store. | Documented as limitations with dates in [production-readiness.md](production-readiness.md), and the exposed surface is bounded by the terminator, the loopback bindings and the edge limits. An installation that needs HA replaces those components rather than scaling containers. |

## Scoped access in an isolated integration environment

See [Access management](access-management.md) for role prerequisites,
disclosure levels, revocation and the two-department example.

The ordinary application does not mount the access management router, load
the closed browser entry point or register the restricted report task.
The integration composition requires a separate application, broker, database
and worker for each installation. Use synthetic identities only.

The browser reads the signed-in account's scope and policy revision from its
access profile. See the isolated application's OpenAPI schema for this operation.
The server checks the account on every request. Administrative changes require
a current global administrator, a reviewed server preview and the same policy
revision at confirmation. On conflict, review the new effect before saving.
A local recovery administrator must review global accounts, automation and
delivery channels before enabling protected enrollment. New employees then
start without data permissions. Existing global accounts keep their roles
until explicitly converted. Grant removal remains available after expiry.

A restricted report request names its scope and recipients explicitly.
The broker carries only the report ID. The worker checks the original upper
bound and current access. A send with uncertain acknowledgement requires
reconciliation by ID before retry. A reader must still belong to the audience
and cover every included asset and field, even when reading their own report.
Human global administrators of this installation may read verified documents
without acquiring the right to generate a commercial report. Revocation
cannot recall bytes already received. Do not forward restricted results to
shared delivery channels.

## Where the numbers live

- Resource limits and the database connection budget: [configuration.md](configuration.md).
- Log sinks, the audit line contract and SIEM delivery: [observability.md](observability.md).
- What to do when a service will not become healthy: [README.md](../README.md#operations).
- Backup, restore and retention: [backup-restore.md](backup-restore.md).
- Upgrades, key rotation and the two-replica proof: [upgrading.md](upgrading.md).
