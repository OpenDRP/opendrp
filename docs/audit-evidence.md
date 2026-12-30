# Audit evidence in isolated integrations

## Read the journal

Community administrators keep the existing audit log, action list, CSV and JSON export, five-field stdout stream and age setting. The success filter now excludes refusals, failures and observations with insufficient evidence. For example, `authz.denied`, `access.denied` and `auth.password.change_failed` belong to the failure filter. Historical SCIM observations with a missing outcome stay unknown. Unfiltered queries include them. Add `include_stage=true` to the log request to distinguish decisions from outcomes. Older records have no verified stage. No migration infers the past from today's permissions.

A password sign-in identifies the primary, TOTP or recovery path. An OIDC sign-in records the verified path and applicable assurance profile version. Where captured, a family, assignment, identity link, provider generation or review decision is a case-local reference. Times under boundaries are observed UTC limits. They cannot establish continuing permission. A restricted report submission, publication, cancellation and download authorization have separate stages. A prepared file response remains pending with respect to receipt. A failed queue submission has a failed outcome.

Each new row carries a server event ID, operation and attempt information. Caller request IDs are correlation hints. Database insertion time can precede commit. A queued request, permission to download, a published artifact, and delivery to a recipient are distinct facts. Read logging may be disabled, and duplicate refusals can be suppressed. A missing row proves neither inactivity nor delivery. Transactional logs are published to stdout after commit. A crash can still interrupt publication. The closed status endpoint reports process-local sampling counters, which reset on restart. They cannot count requests across replicas or recover an unlogged interval. Monitor local readiness independently of the external receiver.

## Review an investigation

The additional Access management panel exists only in a deliberately composed integration. Ordinary application startup registers neither the evidence API nor its worker. Use a local global administrator with a live password family and a current second factor. Choose a UTC interval of up to 31 days, narrow by class or action, preview the result, then confirm that exact operation. The upper endpoint is exclusive. If the selection exceeds 10,000 events, split it by time. Pages contain at most 100 rows, ordered by time and ID. Start a new preview after a change of policy, license, identity or epoch. A changed selection invalidates confirmation.

A case is queued locally. Return to status before the proof expires. Start over if issuance was cancelled. Each download needs separate confirmation. Copies expire after 24 hours subject to holds. Revocation prevents another download and cannot retrieve bytes previously handed out. Use a protected channel. The reviewer receives a signed ZIP containing a timeline, event index, JSON lines, observations and detached signature. Random aliases are meaningful within that case. Never attach report bytes, credentials or unrestricted logs to a reviewer case.

Obtain the raw 32-byte Ed25519 public key and its authorized interval through an independent channel. From the backend directory use the offline checker with the appropriate dates, for example

```sh
python -m app.services.evidence.packages case.zip trusted-public.bin --valid-from 2026-01-01T00:00:00Z --valid-until 2027-01-01T00:00:00Z
```

Check the installation, epoch and scope separately. A signature covers the manifest and the exact content named there. A signed creation time cannot independently establish when a file existed. Keep previous public keys and periods with the custodian. Compare signed segments to independent receipts before making statements about continuity. Verification of earlier copies stays available without a subscription.

## Integration contract

Use separate per-installation signing material and an independent custodian public key. Keep private keys outside the database, broker and backup. Never reuse authentication or subscription keys. Only test or integration composition may call `attach_evidence` after the Access router and `register` on its own Celery application. Use the same runtime and trust generation in both processes. Do not use a shared customer database or receiver.

In the isolated router, append `audit/evidence` to the configured v1 API base. GET `status` returns visible capabilities, holds, copies, delivery counters and coverage gaps. POST to `cases`, `queries`, `downloads`, `revocations`, `segments`, `reconciliation` or `controls` with the suffix `/preview` and a strict command. POST to the corresponding `/apply` with the preview reference, digest and purpose-bound reauthentication receipt. Case submission returns 202. POST `queries` with the approved reference and optional opaque cursor for a page. Never log receipts or signed request bodies. No direct URL grants file access.

The audit features use Licensing Foundation checks in Enterprise and per-customer MSSP installations during active and grace periods. Loss of entitlement stops new paid processing. Keep existing protections, local pause, revocation, two-person release, custody acknowledgement and reconciliation. Recheck the recipient and approve a new generation after a license replacement. Renewal alone does not authorize replay.

## Operate retention and delivery

The free age limit defaults to 365 days. Zero disables age pruning. An extension cannot shorten that protection. A hold covers an interval and optionally a class, including ambiguous older records. Check previous disposal counts before claiming a hold covers prior history. Release requires two different currently authorized administrators approving the same version. An absent second approver leaves the hold in place. Archive members awaiting external acknowledgement and outstanding delivery work may keep rows longer. Budget storage for protected rows, evidence bytes, pending work and WAL.

Register only operator-controlled TLS targets by alias, hostname, pinned address, port and dedicated CA. A changed trust input needs a new approval. Monitor quota warnings, oldest work, failed attempts and generation changes. At the limit, investigate the gap before resuming. Drain work under the approved destination. Reconcile older generations separately. Receivers must deduplicate by installation, epoch and event ID. A successful socket write does not establish durable receipt. JSON stdout remains independent.

## Upgrade and recover

Drain old writers and cleanup jobs before revision `0012_audit_evidence`. Verify the current schema and back up both data and custody records. Do not start old cleanup code on the upgraded schema. Downgrade refuses populated evidence. Use an independently verified compatible restore if rollback is needed.

Before restoring, isolate the network, scheduler, workers, files and broker. Assign a fresh external epoch, preserve the old inventory, and run the existing access and session recovery procedure with the installation offline. Rotate credentials and independently reconcile later revocations, policy, SCIM, grants, sessions and restricted reports. Freeze the evidence scope before serving requests. Keep old bundles in quarantine. Verify each segment against the previous digest, installation, period, trusted key and membership. Compare the complete ordered inventory twice, including changes during the freeze. Submit a separately signed reconciliation with the surviving holds and any later protections. Missing evidence keeps the gate closed. A signed history never grants an entitlement. Record irreversible gaps and approve delivery separately after recovery. See [Backup and restore](backup-restore.md).
