# Directory provisioning in the isolated access application

This guide describes a development profile for a single independent OpenDRP
installation. The default application and its browser entry point do not mount
provisioning. No external directory certification is implied. Use synthetic
identities in an isolated integration lab.

## Connection budget and individual admission

Budget up to five additional PostgreSQL connections per isolated API
process. Four simultaneous requests per source share a Redis limit. An
additional connection can check credentials and record a refusal during
contention. A saturated database can still return 503. Retry a 429 or 503
with backoff, then reconcile against the authoritative directory before
attempting another write. Keep the local recovery pool separate.

An administrator may preapprove a specific prepared record with a unique
anchor. The first verified login binds the pair and leaves admission pending.
A later fresh sign-in with local TOTP can consume the approval if the actor,
identity, policy and source still qualify. Otherwise the administrator must
review that pair. A provisioned group alone cannot provide a second factor.

## Before connecting

Keep an independent local recovery administrator with a tested password and
local second factor. Verify protected enrollment and the installation ID before
enabling a source. Confirm the exact OIDC issuer, client, organization and
attribute contract out of band. Use separate deployments for different
customers, including installations operated by an MSSP.

Configure an HTTPS SCIM_BASE_URL ending in `/scim/v2` and a dedicated random
SCIM_PEPPER of at least 32 characters outside the database. Keep this key
separate from application signing keys and user secrets. Use a trusted TLS
listener with a valid certificate and a restricted inbound network. Preserve
the configured host. Strip client-supplied proxy identity headers. Disable
query, header and body capture in logs and traces. Reject compressed requests
and enforce body and connection limits at ingress. Reserve administrator and
recovery capacity independently. Do not point a real directory at this lab.

In Access management, open External identity and SCIM provisioning. Configure
a source and review its organization. Review and enable the source separately.
Use the smallest credential scope. D covers discovery, U and G read users and
groups, W and H write them. X permits narrowly constrained reductions when
ordinary access is unavailable. Require a new password and TOTP confirmation
bound to each reviewed command. Copy the secret directly to the provisioning
client's secret store. It appears only once. A lost response requires a new
rotation. The default lifetime is 90 days, up to 180 days. Rotation retains at
most two credentials, for at most 24 hours of overlap. Test discovery using
the replacement before revoking the first key. Isolate the source immediately
if directory data or trust decisions may have been compromised.

## Client profile

Use one opaque Bearer credential. Browser cookies, user JWTs, service tokens
and connector tokens have no directory authority. Discovery uses
`ServiceProviderConfig`, `ResourceTypes` and `Schemas`. Use SCIM JSON.
The Users and Groups collections accept GET, POST and POST to their
`.search` paths. Resource paths accept GET, PUT, PATCH and DELETE.
The base path supports a combined search with both read scopes.

- Use a printable ASCII userName with no spaces. Send active explicitly.
  An omitted value on creation creates an inactive record. The externalId
  attribute is optional. Names and email addresses do not identify a person.
- For Entra, provision the immutable employee object ID as externalId only
  after checking its scope and reuse policy. Match it against the verified
  organization and object claims from the independent interactive OIDC path.
  The subject is a separate issuer-specific value. Exclude guests. The array
  removal profile accepts an explicit members list on remove. Use ordinary
  filtered removals on the standard profile.
- For Okta, disable password synchronization before selecting its profile.
  Only a create-time placeholder is discarded. Do not send real passwords.
  Use independent human verification when no immutable anchor is available.
- Use server-generated user IDs as group members. Never use nested groups.
  PUT with omitted members preserves the current set. An explicit empty array
  requests removal of all edges. Group PATCH normally returns 204.
- Use one-based startIndex and count up to 100. Stable resource order applies
  to one directory state. Reread after concurrent writes. Use attributes or
  excludedAttributes. User groups are request-only and require G. Supported
  filters use typed eq clauses joined by and, up to four clauses. Bulk,
  sorting, arbitrary expressions and password changes are unavailable.
- Read the full resource before a conditional write. Use the current strong
  ETag with If-Match. A projected representation has its own tag. Read again
  after PUT. A request without a client validator still runs under server
  locks and lifecycle checks. For a repeated command use the same optional
  Idempotency-Key and payload. Investigate conflicts before resubmission.
  Retry transient 429 or 503 responses with bounded backoff. Never retry an
  access expansion blindly after a lost response.

## Employee access

A directory row starts without a password, application session or data access.
The interactive login remains OIDC. A matching new employee under a trusted
automatic profile still needs individual approval. Existing people require
explicit independent review of the verified link. Membership-only links
cannot take over an existing employee's lifecycle. Grant full lifecycle
control only after checking every consequence of disabling the account.

A controlled group requires both the provisioned edge and a current matching
OIDC assertion issued after approval. Use a fresh interactive login. The
lifetime is bounded by 15 minutes and by the proof's own expiry. Neither a
local refresh nor directory traffic renews that proof. This interval starts
from verification in OpenDRP. It does not bound delivery time from the
upstream directory. Manual grants remain independent. A directory membership
cannot qualify a delegate, authorize a delegation recipient or expand the
population of a session policy.

An owner suspension disables human access and revokes families. A return to
active only requests review. Deletion ends a period. A rehire needs a new
period and an independent decision. Do not reopen old grants or transfer
report archives. Review delayed group additions as pending requests. Service
API tokens have their own independent lifecycle.

## Incidents and recovery

At a source or deployment threshold the entire current dangerous command is
refused. Earlier successful commands stand. The threshold is the ceiling of
one fifth of the confirmed population, bounded between two and ten. Review
both the rolling 15-minute window and cumulative losses. Check incident
history and the independent directory inventory. Use targeted protective
disables when waiting would leave unauthorized access. Never replay a held
command automatically. A missing or untrusted inventory requires continued
isolation. Keep the reference to the independent review free of sensitive data.

Enterprise and MSSP use access.scim in active or grace. After loss of the
feature, ordinary reads and expansions stop. With X an unexpired, unrevoked
credential can request a strictly negative change for a known ID. Local
protection and recovery retain their purpose-bound checks.

Upgrade from 0010_session_policies to 0011_scim_provisioning with writers
stopped. A populated directory blocks downgrade. Restore a complete verified
backup into a separate isolated installation, with new secrets and empty
broker state. Run the host restore quarantine before allowing traffic.
Reconcile employment events, lost privileges, policy revisions, credential
changes, terminated grants, incident decisions and report audiences since
the backup against an independent record. Keep affected paths closed until
the comparison is complete. Revoke the old provisioning credentials. Require
new approvals, fresh MFA and a new verified OIDC login. Confirm denial with
old tokens and links before reopening the installation.

## Independent reconciliation input

Pause writers and use a separately verified export from the same organization.
Use the current source ID, generation and starting sequence shown in the
source status. Canonical rows are arrays sorted by kind, ID and member ID.
Use lowercase UUIDs. Each group is `["group",id,""]`, each requested edge
is `["member",groupId,userId]` and each live user is `["user",id,active]`
with a JSON boolean. Hash the compact UTF-8 JSON array
`[sourceId,generation,sequence,rows]` with SHA-256. Use the same lowercase
hex digest and independent review reference across all fragments.

Each fragment supplies generation, sequence, zero-based ordinal, total row
count in count and an array named rows. Send 1,000 rows per fragment except
the last. Send one empty fragment for a verified empty source. Convert each
canonical row to an object with kind and id, plus member for a membership or
active for a user. The administrator confirms each fragment under the current
policy revision. A gap, mismatched row or concurrent directory change requires
a new export. An incident requires explicit review of its ID on the last
fragment. Resolving it only permits reviewed future operations. It does not
replay the refused command.

## Isolation and capacity

Reserve the five directory connections described above per isolated API process.
Keep the main pool and local recovery reachable independently.
Limit unauthenticated traffic, concurrent bodies and request lifetime at the
TLS ingress. Keep the upstream request deadline below 120 seconds. A shared
Redis limiter admits up to four requests per source, with read and write bursts
of 20 and 10 and sustained rates of two reads and one write per second.
Retry a 429 or 503 with backoff and check current state before resending changes.

Only an isolated worker can register the confirmation task through
`register_directory_task` in `app.services.scim.delivery`. Dispatch
`directory.confirm` on the installation's private queue periodically and
monitor pending entries. Authority changes commit in PostgreSQL before the
response. A delayed task can confirm or discard a recorded reduction only.
