# OpenDRP Connectors

OpenDRP uses a **core + connector** architecture (inspired by OpenCTI
import connectors): the platform core (FastAPI backend) owns all data,
while *connectors* are independent containers that fetch data from external
sources and submit normalized findings back to the core.

```
┌───────────────── Core (backend) ─────────────────┐
│ API, assets, jobs, dedup, alerts, audit, UI data │
└───────▲──────────────────▲───────────────▲───────┘
        │ register/poll/submit (HTTPS)      │
┌───────┴──────┐   ┌───────┴──────┐  ┌───────┴──────┐
│ (any source) │   │ (any source) │  │ (any source) │
│ type:        │   │ type:        │  │ type:        │
│ phishing     │   │ phishing     │  │ breaches     │
└──────────────┘   └──────────────┘  └──────────────┘
```

## How a connector works

Every connector runs the shared SDK (`connectors/base`) loop:

1. **Register** itself with the core (`POST /api/v1/connectors/register`)
   using its own `CONNECTOR_TOKEN` credential. The connector is provisioned on
   the core first (row + token together), because the credential *is* its
   identity — see "Credentials" below.
2. **Poll for work** (`GET /api/v1/connectors/me/work`) — the core
   atomically hands out one pending scan job (204 when the queue is empty).
3. **Scan** its external data source (dnstwist binary / Shodan API / HIBP API).
4. **Submit findings** in batches (`POST /api/v1/connectors/me/findings/{job_id}`)
   — the core validates, dedups, enriches, and fans out alerts. Breach
   connectors can also submit incident catalogue snapshots via
   `POST /api/v1/connectors/me/catalogue/{job_id}`.
5. **Report completion** with a JSON summary (`POST /api/v1/connectors/me/complete/{job_id}`).

A connector is **stateless**: it holds no DB credentials and cannot write to
the database directly. Disable it in the UI and it simply stops receiving work.

## The connector-facing API

Everything the SDK calls lives under `/api/v1/connectors/` and is authenticated
with this connector's own token (`X-Connector-Token`, plus the optional
`X-Connector-Name`, which only has to agree with the credential — see
[Credentials](#credentials)). There is deliberately **no** "who am I" endpoint:
the credential *is* the identity, so a `GET /connectors/me` would only be a
second place for it to be misread. `GET /connectors/me/control` is what a worker
asks when it needs to know whether it should be working.

These routes are the SDK's contract rather than the operator API, so they are
kept out of the platform's route overview on purpose: an operator reads
*connectors and modules*, not the wire protocol one worker speaks. The
operator-side equivalents are JWT-authenticated and documented in the
[main README](../README.md) — `POST /connectors/provision`,
`POST|DELETE /connectors/{id}/token`, `GET /connectors/health` and
`GET /connectors/modules` among them.

| Method | Path | Called by the SDK as |
|---|---|---|
| `POST` | `/connectors/register` | `register()` — at start-up |
| `GET` | `/connectors/me/work` | `poll_work()` — claims one job, `204` when idle |
| `POST` | `/connectors/me/findings/{job_id}` | `submit_findings()` |
| `POST` | `/connectors/me/catalogue/{job_id}` | `submit_catalogue()` — a source's own incident catalogue |
| `POST` | `/connectors/me/complete/{job_id}` | `complete()` / `report_failure()` |
| `POST` | `/connectors/me/heartbeat` | `heartbeat()` and the job-lease loop |
| `POST` | `/connectors/me/quota/provider` | `reserve_provider_request(bucket)` |
| `POST` | `/connectors/me/quota/virustotal` | retired — answers `410 Gone`; reserve `lookup` on the route above |
| `POST` | `/connectors/me/readiness` | credential and capability state |
| `GET` | `/connectors/me/control` | `enabled` and the operator's config |
| `GET` | `/connectors/me/credential` | the provider key bound to this connector's account |

### `POST /connectors/register`

The payload is the connector describing itself, and identity still comes from
the credential: a name that is neither the credential's own name nor one of its
aliases is refused with `403` rather than creating or rewriting another
connector's row (registration upserts by name).

```json
{
  "name": "phishing-dnstwist",
  "connector_type": "phishing",
  "api_version": "0.12.0",
  "protocol_version": 2,
  "info": {"version": "0.12.0", "python": "3.12.11", "hostname": "…", "platform": "linux"},
  "default_job_type": "phishing.dnstwist",
  "finding_kind": "phishing",
  "asset_types": ["domain"],
  "config_schema": {"scan_certificates": {"type": "bool", "label": "…", "default": true}}
}
```

`api_version` and `info.version` default to the worker's `SDK_VERSION`.
The platform and SDK have independent release numbers. The wire protocol
remains at revision 2. Registration reports the worker version. It cannot
approve a package or grant access to a provider.

The response is the connector's registry row — including `token_prefix`, the
public prefix of the credential in use, and never its digest. Registering again
with the same declaration is how a worker heals itself after the core's data was
reset, which is why the SDK registers on every start-up and not once per
lifetime.

### SDK releases and the add-on catalog

The external package contract is platform 0.12.0, SDK 0.12.0, schema 1 and
protocol 2. The host checks each package version against its own reviewed
descriptor. The planned versions of `hibp`, `urlhaus`, `openphish` and
`ransomware-live` are all 0.2.0. Inventory entries alone do not authorize
installation. A managed worker must report the SDK in its approved record.

Packages from the 0.1.x line are unsupported. Before [upgrading the
platform](../docs/upgrading.md#before-you-upgrade), recover interrupted
operations, disable the packages and remove their selections on the old
installation. This includes selected packages with no running container.
Install reviewed 0.2.0 packages separately after upgrading, once available.
Verify the catalog checksum and image digest and obtain fresh approvals
for each record. Provider terms and data rights apply independently.

The [Elastic License 2.0](base/LICENSE) covers the original SDK, its dependency
list and its portable tests starting with SDK 0.12.0. Dependencies keep
their own terms. Download all five SDK release assets together. Run
`sha256sum --check SHA256SUMS` in that directory before installation.

### `GET /connectors/me/work`

`204` means nothing is queued; the SDK then sleeps `POLL_INTERVAL_SEC` (default
`5`) instead of spinning. A claim answers with the job and, crucially, its lease:

```json
{
  "job_id": "…",
  "lease_token": "…",
  "lease_seconds": 180,
  "protocol_version": 2,
  "job_type": "phishing.dnstwist",
  "connector": "phishing-dnstwist",
  "module": "phishing",
  "config": {},
  "params": {"config_snapshot": {}, "manifest_snapshot": {}},
  "created_at": "2026-10-11T09:00:00Z"
}
```

Work is claimed for the connector the credential identifies and one job per
poll, so a leaked token cannot drain another connector's queue and two workers of
the same connector never receive the same job. A response without `lease_token`
is refused by the SDK rather than run: acting on a job it could not have claimed
is the one thing a worker must never do.

### `POST /connectors/me/findings/{job_id}`

Headers `X-Connector-Lease: <lease_token>`, optional `X-Connector-Batch-Index`
and `X-Connector-Batch-Total`, body a JSON **array** of findings. The SDK numbers
every batch of a job and sends the total when it submits a complete list, so the
core's audit rows for one scan are an ordered sequence with a denominator; a
worker that streams as it scans sends the index and leaves the total out rather
than guessing.
The batch is bounded at 500 items (a longer array is `400`), and every item is
validated against the finding kind the connector's own manifest declares before
anything is persisted — a payload outside that schema is refused, never reshaped.
Ingestion is idempotent core-side (the dedup key is unique, `phishing_domain` for
phishing and the breach plus matched email/domain for breaches), which is what
makes it safe for the SDK to retry a batch whose response was lost: it retries
transport failures (network, `408`, `425`, `429`, `5xx`) and never authentication
or validation errors.

The response carries the `accepted` and `rejected` counters and a bounded
per-item `errors` list whose entries name the index, a code and whether a retry
could help:

```json
{"accepted": 40, "rejected": 1, "errors": [{"index": 7, "code": "invalid_observation", "retryable": false}]}
```

The SDK treats `rejected > 0` or `accepted != <batch length>` as a protocol error
and fails the job, so a silent partial write cannot be reported as a clean scan.

`DEFAULT_SUBMIT_BATCH` (500) is what the SDK uses when `run_scan` returns findings
instead of submitting them itself, and `submit_findings` refuses a larger body
locally rather than letting the core reject it whole. A worker may choose a
smaller batch, but the reason has to be stated, because each batch costs one HTTP
request and one audit row: dnstwist returns its findings and takes the default;
shodan streams 25-row batches while paginating a wide search and the DNS Security
workers submit 50 observations at a time, both so a long scan shows progress; HIBP
submits its paste and stealer-log phases in 200-row batches so a sweep cut short
by the scan budget keeps every batch already delivered, and its catalogue path
uses `DEFAULT_CATALOGUE_BATCH` (the core's own 500).

### `POST /connectors/me/catalogue/{job_id}`

Header `X-Connector-Lease: <lease_token>`, body a JSON **array** of catalogue
entries — the incidents a source knows about, whether or not any address of the
platform's is in them. Bounded at 500 items per batch, validated against the
entry schema before anything is stored, and answered with the diff the **core**
computed:

```json
{"received": 200, "created": 3, "updated": 1, "unchanged": 196, "new_incidents": 1, "empty": false}
```

The diff is the core's because the provider has no "added since" question to
ask: a worker reads the catalogue (HIBP answers `/breaches` with its whole corpus,
so the worker bounds how many entries it stores with `max_catalogue_entries`) and
the platform decides which incidents it has never seen. The job's params carry the
checkpoint to sweep against, under `params.catalogue`:

```json
{"catalogue": {"source": "hibp", "incidents": 812, "last_synced_at": "2026-10-16T03:00:00+00:00", "stale": false}}
```

With `last_synced_at` set, a worker asks the cheap question first (HIBP's
`/latestBreach`) and only sweeps when the answer is newer than the checkpoint; with
it `null` — a source this installation has never synced — the sweep is what tells
the core where it stands. `new_incidents` counts the entries that named a domain
somebody monitors and had never been stored before: each one queues **one**
notification, before an address of that domain has been scanned, and a repeated
sweep of the same catalogue announces nothing. `empty: true` is the source
answering a catalogue with nothing in it, which is not the same sentence as "this
domain is clean" — the platform keeps both apart on purpose.

### `POST /connectors/me/complete/{job_id}`

```json
{"ok": true, "summary": {"new_discovered": 12}, "lease_token": "…"}
```

`ok: false` with an `error` string (at most 4000 characters, control characters
refused) marks the job failed; what the job history shows is this `summary`. The
lease token is mandatory on both paths: only the claim that is still current may
close a job, so a worker whose lease expired cannot finish — or reopen — work
that has moved on.

### `POST /connectors/me/heartbeat`

An idle heartbeat is `{}` and only refreshes `last_seen_at`; the SDK sends at
most one every 30 seconds. A heartbeat that names a job carries
`{"job_id": …, "lease_token": …}` and renews **that job's** lease — the core
requires the token before it moves the expiry, and keeping the lease fresh is
what stops a long scan (a DNSTwist sweep, a wide Shodan search) from being
reclaimed while it is still running. The SDK's job loop renews every
`JOB_HEARTBEAT_INTERVAL_SEC` (default `15`, clamped to `5`–`30`) and cancels the
scan if the lease is lost. Response: `{"status": "ok", "server_time": "…"}`.

### `POST /connectors/me/quota/provider`

A reservation, not a report. Query parameters are `job_id` (the claimed job) and
`bucket` (the operation being charged — a provider connector may charge only one
of the operations it declared at readiness, which for the shipped workers are
`search`, `lookup` and `certificate`; `reserve_virustotal_request()` uses
`lookup`), plus the `X-Connector-Lease` header.
One call checks and charges the per-minute, daily and per-job windows in a single
atomic operation against the **account's** budget, so two replicas of the same
source account cannot each spend the same quota.

```json
{"reserved": true, "account": "…", "billing_credits": "unknown", "request_budget": 100}
```

A refusal is explicit rather than a silent overspend: `429` with `Retry-After`
when a window is exhausted, `403` when the job lease is not active, the account
is not operator-approved or the connector has no provider identity, `409` when
the source is disabled or the scan's deadline has passed, `400` for a bucket the
provider's declared operations do not include, and `503` when the quota backend
is unreachable. Treating any of them as "carry on" is spending a budget nobody
agreed to.

### `POST /connectors/me/quota/virustotal`

Retired, and answers `410 Gone`. It is kept only so that a connector built
against an older SDK fails loudly instead of silently bypassing the shared
budget: the lease-bound `/connectors/me/quota/provider` above replaces it.

### `POST /connectors/me/readiness`

The connector reports what it observed about its own provider credentials, so the
UI can tell "nothing found" apart from "the key is wrong":

```json
{"credentials_configured": true, "credential_state": "valid", "provider_error": null,
 "capabilities": ["ssl", "http_title"], "operations": ["search"]}
```

`credential_state` is one of `unknown`, `valid`, `invalid` or `unsupported`, and
`provider_error` is a coarse enumeration (`invalid_credentials`, `ip_restricted`,
`access_denied`, `credits_exhausted`, `rate_limited`, …) rather than the
provider's raw text, which routinely carries the key. Capability and operation
names are namespaced lowercase identifiers and are deduplicated core-side. A
later readiness signal does **not** erase a recent actionable error unless the
connector reports `credential_state: "valid"`, so an idle report cannot quietly
clear a real failure. Response: `{"status": "ok", "enabled": true}`.

A connector may also publish **the source's own names for the classes of data it
reports**, which is how a page shows a provider's vocabulary instead of one this
platform invented:

```json
{"data_class_labels": {"Passwords": "Passwords", "Browser histories": "Browser histories"}}
```

It is optional — a source that publishes none contributes nothing and the reader
falls back to the stored name — bounded (200 entries, 128 characters a key and 256
a label), merged across the module's enabled connectors, and never vendor-specific
in the core: the field is a map of plain strings, so the same payload serves a
breach source, a phishing source or one this release has never seen.

The *shape* is the SDK's, not each worker's: `ConnectorBase.report_readiness()`
builds it from `CAPABILITIES`, `OPERATIONS` and `CREDENTIAL_ENV`, and every
shipped worker declares at start-up and again after a scan (once per job: a
worker that already reported mid-scan does not post twice). A worker with no
provider key declares an empty `CREDENTIAL_ENV` — dnstwist is compute-only — so
`credentials_configured: false` there means "this source needs none" rather than
"somebody forgot the key". `tests/test_connector_readiness_contract.py` runs all
six workers through this contract, including that a refused readiness post never
fails the scan that produced findings.

### `GET /connectors/me/control`

What a worker asks before doing provider work, and what it can re-read to pick up
an operator's change without being restarted:

```json
{"enabled": true, "config": {"scan_certificates": true}}
```

`enabled` is the conjunction of the connector's own switch and its module's, so
disabling a module in Settings stops every worker feeding it rather than only the
one that was clicked. `config` is the per-connector settings object the registry
holds — the same one the manifest's `config_schema` renders as a form — which is
the reason a connector reads its operator-editable settings from the core instead
of from its own environment.

### `GET /connectors/me/credential`

Where a passive-intelligence worker gets its provider key. The key is stored
once, per source account, encrypted with the core's `ENCRYPTION_KEY` — this route
is what lets a connector read it without the key being repeated in every
container's environment. Only the connector bound to the account can ask for it,
and the answer is never cacheable:

```json
{"configured": true, "api_key": "..."}
```

`{"configured": false}` means no key is stored for the account; a worker reports
that as `credentials_configured: false` rather than treating a missing key as an
empty result. Each disclosure is audited by connector and account and never by
value. The SDK does not call this automatically — `connectors/intelligence` asks
for it on start-up and after a credential rejection, and falls back to the
provider variable in its own environment when the core holds no key.

None of these routes paginates: work is one job per poll, a finding batch is
bounded at 500 items and a quota reservation is a single unit. That is the whole
contract a connector author has to satisfy — one job, one bounded batch, one
reservation, each proved by the lease it was issued.

## Self-declared manifest

A connector announces what it is at registration, so the core never carries a
list of known connectors. The SDK sends this declaration from environment
variables:

| Variable | Meaning |
|---|---|
| `CONNECTOR_TYPE` | module the connector feeds — must exist and be enabled in the core's module registry (`drp_modules`); the core refuses an unknown id and lists the ones it has |
| `CONNECTOR_JOB_TYPE` | **required.** The scan job type this connector **alone** claims, e.g. `phishing.dnstwist`. A connector that declares none could claim no work, so the SDK refuses to start without it |
| `CONNECTOR_FINDING_KIND` | which core finding schema its submissions validate as (defaults to the module's kind) |
| `CONNECTOR_ASSET_TYPES` | comma-separated inventory sections to receive, e.g. `domain,email_account` |
| `CONNECTOR_CONFIG_SCHEMA` | JSON of operator-editable settings: `{"scan_certificates": {"type": "bool", "label": "…", "default": true}}` |

A module the platform ships with (`exposure`, `phishing`, `breaches`, `dns`) writes to its own typed
tables. A module an **operator declares** at runtime stores findings in generic
JSON storage (`drp_findings`), deduplicated on the fields its declaration names —
so a new source can be onboarded without a core release, a migration or a
frontend change. Either way the connector's declaration is the only thing it
needs to supply; the module record supplies the rest.

The core stores the manifest and uses it as the source of truth:

* **work isolation** — a job is claimed by unique job type, so a connector can
  never pick up another connector's (or another module's) scan;
* **validation** — submissions are validated against the declared finding kind,
  and the declared config schema drives the config API (declared defaults are
  materialized, unknown keys are dropped, declared types are enforced);
* **UI** — `GET /connectors/modules` reports the modules and job types that are
  actually registered, and Settings renders the connector's config form from the
  declared schema, so a new connector appears in job history and becomes
  configurable without a frontend change.

## Credentials

Every connector authenticates with a credential of its own — there is no
platform-wide connector secret. A single shared value could be replayed as any
connector and could not be revoked for one of them alone, so the core issues a
token per connector and keeps only its SHA-256 digest.

Provisioning creates the registry row *and* the token together (a connector
cannot register itself before one exists), and it happens against a running
core:

```bash
docker compose exec -T backend python -m scripts.manage_connector_tokens issue phishing-dnstwist --type phishing --env CONNECTOR_TOKEN_DNSTWIST
docker compose exec -T backend python -m scripts.manage_connector_tokens issue phishing-shodan --type phishing --env CONNECTOR_TOKEN_SHODAN
```

A bundled connector is named `<module>-<provider>` — `phishing-dnstwist`,
`breaches-hibp`, `dns-rdap` — with a `-<task>` suffix when one provider exposes
more than one worker (`exposure-netlas-endpoints`). A connector that predates the
scheme keeps its former label as an alias, so the registry identity it already has
and the token already issued for it keep working.

A connector of your own follows the same shape: the name is the value you set as
`CONNECTOR_NAME`, and `--type` must be a module the core already knows.

```bash
docker compose exec -T backend python -m scripts.manage_connector_tokens issue <name> --type <module> --env CONNECTOR_TOKEN_<NAME>
```

The CLI prints `<VAR>=<token>`; paste that into the worker's `CONNECTOR_TOKEN`
and recreate the container — `docker compose up -d connector-<name>`. A plain
restart is not enough, because a container keeps the environment it was created
with. On a host with `make`,
`make connector-token NAME=<name> TYPE=<module>` does the issuing *and* updates
`.env`, so a fresh checkout is one command per worker. The plaintext is shown
once and cannot be retrieved — only rotated:

```bash
make connector-token-rotate NAME=<name>          # or the CLI 'rotate'
docker compose exec -T backend python -m scripts.manage_connector_tokens revoke <name>
docker compose exec -T backend python -m scripts.manage_connector_tokens list
```

A worker whose `CONNECTOR_TOKEN` is empty or still the `.env.example`
placeholder does not break the stack: it exits at startup with
`Missing required environment variables: CONNECTOR_TOKEN`, and the core rejects
any token it never issued. Compose deliberately does not interpolate-require the
value, because that would make every `docker compose` command fail — including
the `exec` that issues tokens — on an unprovisioned checkout.

`revoke` cuts a connector off without deleting its registry row, configuration or
job history. The same operations are available to admins over the API
(`POST /connectors/provision`, `POST|DELETE /connectors/{id}/token`) and from
**Settings → Connectors** in the UI.

Identity comes from the token, so the SDK treats a `401`/`403` as fatal: it logs
the exact recovery command and exits instead of retrying, since only an operator
can issue a replacement token. The optional `X-Connector-Name` header is only
checked for agreement with the credential.

The core names the refusal on its own side too. A stale token is logged as
`connector_credential_rejected` with the connector name the token carries, the
path it was presented on and the caller's address — once per connector per
minute, so polling cannot flood the log:

```bash
docker compose logs --tail=50 backend | grep connector_credential_rejected
```

That line is the fastest way to answer "which key stopped working", because the
label it reads is what an operator typed wrong, not what a connector claimed.

**The health page answers two different questions.** `GET /api/v1/connectors/health`
reports, per connector, what the worker said about itself and what the core decided
about its account. The worker's report is `readiness` (`credential_state`,
`provider_error`, declared capabilities); the core's decision is `blocked_reason`,
admin-only like `last_error`, which is `provider_account_missing` when a provider
connector has no bound source account, `account_policy_unapproved` when the account
exists but no operator approved it, and `null` otherwise — including for a
compute-only worker such as dnstwist, which needs no key. The same response also
carries `quota_remaining`, `quota_budget` and `quota_reason`, read from the
account's own counter rather than from the provider, so an operator checking health
spends no request; `quota_reason` names `provider_account_missing` or
`quota_backend_unavailable` instead of showing a fake zero. The four keys stay
present and null for a viewer.

## Enabling connectors

DNS resolution, TLS checks and the separate DNSTwist worker form the default installation. RDAP requires explicit approval. [DNS worker credentials](../docs/dns-security.md#connect-the-workers) belong to the platform.

Use `python setup.py connectors list` to review optional packages. Each approved package has its own image, settings, verification, consent and lifecycle. The [deployment guide](../docs/deployment.md#optional-packages) covers HIBP and local feed exports. A blocked source has no live coverage. Retain its historical records according to the applicable agreement.

## What one provider call costs

Every worker makes its provider requests through one client in the connector SDK
(`connectors/base/opendrp_connector/provider.py`), so the *mechanisms* are the same
everywhere: a pace before each attempt, a reservation against the account's quota
before each spend, a streamed read that stops at a body bound, and a
`Retry-After` read in either documented form (seconds or an HTTP date). The
*numbers* are not shared, and that is deliberate — a request costs a different
amount at each vendor, so how many attempts are worth spending and how long a scan
may wait for one answer differ too. Each worker states its own; none of them
inherits a shared default by accident.

Four questions, and the answer each worker gives:

| Worker | Attempts | Longest single wait | Body bound | A `Retry-After` longer than that |
|---|---|---|---|---|
| `shodan` | 3 | 30 s | 2 MB | waited out at the ceiling, then retried |
| `dns_security` | 4 | 60 s | 2 MB | abandoned as `http_<status>_retry_later` |
| `intelligence` | 3 | 5 s | 2 MB | waited out at the ceiling, then retried |
| `exposure_endpoints` | 3 | 5 s | 2 MB | waited out at the ceiling, then retried |

Why the answers differ, in the order the table lists them:

- **Shodan bills a query credit per search page and about one request per second**
  on a free plan, so three attempts with a 30 second ceiling is a worker willing
  to spend the *next* credit on a transient failure but not to string one job out.
  A refusal that names credits is classified (`quota_exhausted`) rather than
  retried, which is what keeps a retry from being a second charge for a definite
  answer.
- **DNS Security's providers are cheap per call but its scan is not**: the CT-log
  phase may make at most a hundred requests per scan (a keyless plan's hourly
  allowance), so a single slow answer is worth waiting out for up to a minute — and
  beyond a minute the call is abandoned with a name, because a provider asking for
  an hour must not silently become an hour-long job.
- **Intelligence and the endpoint worker ask many small questions per target**, and
  their per-scan budgets are small (twenty requests by default). A five second cap
  keeps one slow answer from eating the target list, which is a worse outcome than
  a refused request.

Two rules apply to every row. A body is never decoded past its bound — the read
stops at the limit and the failure is reported as `response_too_large`, not as an
empty result. And a body is never read through `.content`, `.text`, `.json()` or
`.aread()` outside the SDK: `scripts/check_connector_body_bounds.py` fails the
build on that, because six separate defects in this repository were exactly that
shape.

The numbers above are pinned by `backend/tests/test_connector_provider_limits.py`,
which also checks this table against the code — changing a worker's attempts, wait
or bound without changing this page fails CI.

## Writing a new connector

1. Create `connectors/<name>/main.py`:

```python
from opendrp_connector import ConnectorBase

class MyConnector(ConnectorBase):
    # What the core may queue to this worker, and the provider buckets it charges.
    CAPABILITIES = ("domain",)
    OPERATIONS = ("search",)
    CREDENTIAL_ENV = ("MY_CONNECTOR_API_KEY",)

    async def run_scan(self, work: dict):
        # work = {"job_id", "job_type", "connector", "config", "params"}
        findings = [
            {"phishing_domain": "example-login.com",  # for type=phishing
             "matched_asset": "example.com",
             "ip_address": "1.2.3.4",
             "detection_source": "my_connector"},
        ]
        await self.submit_findings(work["job_id"], findings)
        return [], {"new_discovered": len(findings)}

if __name__ == "__main__":
    MyConnector().main()
```

2. Add a Dockerfile that installs `connectors/base/requirements.txt` with
   `--require-hashes`, copies `connectors/base`, and installs `/opt/sdk` with
   `--no-deps --no-build-isolation` (see existing connectors).
3. Add a compose service with `CONNECTOR_NAME=<name>`, the matching
   `CONNECTOR_TYPE`, and the manifest variables above (`CONNECTOR_JOB_TYPE`,
   `CONNECTOR_FINDING_KIND`, `CONNECTOR_ASSET_TYPES`, `CONNECTOR_CONFIG_SCHEMA`).
4. Start it: `docker compose up -d connector-<name>` — it appears in the
   Connectors panel and starts receiving work when enabled.

No core, HTTP-schema or frontend change is required: the connector declares its
job type, its finding kind, the inventory it consumes and its settings, and the
platform adapts.

## Finding schemas

**Phishing** (`connector_type=phishing`):
`phishing_domain` (required) and `matched_asset` (required), plus `ip_address`,
`web_ports`, `original_domain`, `observed_at`, `detection_source` (defaults to
the connector name) and `metadata`.

**Breaches** (`connector_type=breaches`): provider-neutral fields plus
`matched_email` and/or `matched_domain` (at least one required).
Core fields: `breach_name` (required), `title`, `domain`, `breach_date`,
`pwn_count`, `description`, `data_classes`, and
`exposure_kind` (`breach` — the default and the only class that existed before the
field did — `paste` or `stealer_log`). The class is a *closed* set: a value outside
it fails validation, because a class nothing recognizes would be stored on the page
under a heading nobody chose. Declare it whenever your source reports more than one
kind of exposure, and put the source's own identifier for the exposure inside
`breach_name` (`paste:<id>`, `stealerlog:<site>`) — the module's dedup keys are
`(source_id, breach_name, matched_email)` and `(source_id, breach_name,
matched_domain)`, so the class travels beside the identity rather than replacing it,
and a re-report of the same paste updates its row instead of adding another one.

**DNS observations** (`connector_type=dns`): `observation_type` (required, one of
`dns_record`, `rdap`, `certificate`, `certificate_check`, `vt_subdomain`,
`vt_resolution`, `hostname`, `passive_dns`) and `subject` (required, a hostname or
an IP address), plus `record_type` (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `CAA`, `SOA`,
`RDAP` or `TXT`), `value`, `expires_at`, `status` (`current` by default, or
`historical`, `expired`, `unknown`) and `metadata` (at most 10 000 bytes once
serialized).

**Exposure** (`connector_type=exposure`): `subject` and `matched_asset` (both
required), `hostname`, `port` (1–65535, required), `transport` (`tcp` by default,
or `udp`), `protocol` (`unknown` by default), `observed_at` and `metadata`.

Anything your source knows beyond that goes in the payload's free-form field —
`metadata` for phishing, `attributes` for breaches — a flat payload of scalars or
string lists, e.g.
`{"is_verified": true, "masked_password": "ab****cd", "source_id": "FEED-9"}`.
The core does not model any vendor's field set, so you declare your own; keys
must be lowercase identifiers (`^[a-z][a-z0-9_]{0,63}$`), at most 32 keys, and
control characters are rejected. Attribute values are stored and returned
verbatim (booleans, numbers, strings, lists of strings), and the UI renders
declared attributes with friendly labels for the well-known ones and humanized
labels for the rest. Every payload model refuses fields it does not declare and
refuses unrecognized values rather than reshaping them, so a phishing batch that
spells its extra values `attributes`, or a breach batch that spells them
`metadata`, is rejected instead of silently losing them.

Dedup is enforced core-side: a phishing domain already in the DB refreshes its
existing row (`updated`, or `unchanged` when the scan supplied nothing new)
rather than creating a second one; breach rows are unique per source account,
breach name and matched email, and a domain-only finding — one with a matched
domain and no matched email — is unique per breach name and matched domain.
