# Customer workspace in isolated integrations

This guide is for synthetic integration environments. The ordinary application
does not expose a customer workspace. A licence alone cannot attach one.
Review the [project licence scope](../LICENSING.md), independent permissions
for each source, brand and document, and the [service administration
boundary](service-administration.md) before any transfer. No live service or
offering to third parties is authorized here.

## Customer workflow

Use the invitation issued by the local administrator. Sign in on the
customer installation, finish the account setup and enrol a second factor.
An invitation does not publish data. Wait for individual admission and an
explicit decision about each item. An existing local account with the same
address requires local review. Do not share a login.

Open **My service** at `/customer` in the dedicated integration interface.
Counts include only approved, available items. A missing item or a zero count
does not establish the absence of risk. The source and recipient rights can
change between requests. The workspace may close while you are viewing it.
Sign in again if prompted. If the provider is unreachable, only eligible
local request history can remain visible.

* Assets use local aliases. Ask for review using the selected card.
* Documents are separate approvals for existing restricted reports. Confirm
  the download with your own credentials. Store a downloaded file securely.
  Revocation cannot erase an existing copy.
* Request clarification within a support package. Keep the local reference.
  Registration records a local request. A handover entry records a
  coordinator's attestation. Neither event proves that an external desk
  accepted work. No automatic forwarding or external ticket is created.
* Inspect the request timeline. Answer a clarification or review the
  proposed outcome. Acceptance closes this request. A dispute preserves the
  earlier decision. The timestamps are UTC. Targets are internal indicators.
  They carry no promise of resolution or financial compensation.
* Sign out on a shared device. A user change, a failed authorization check
  or a hidden page closes the in-memory view.

## Local administration

An authorized local administrator opens a service period for an existing
pair. Verify both installations, current authority, capacity, terms and
expiry independently. Record the digest of the approved evidence and the
local service mandate. Select a versioned monitoring or support package.
Changing targets affects future requests. Waiting for details does not stop
the clock. The first response and the first proposal have separate deadlines.

Issue one invitation to a new employee. Deliver the one-time secret through
an independently approved channel. Never put it in a ticket, a log or a
screenshot. Verify the employee and the completed enrolment before admission.
Use a separate local designation for a coordinator. Assign requests explicitly.
Before enabling a handover or accepting a result, verify that each participant
is covered by an enforced session policy with a usable second factor. Test
confirmation independently for the coordinator and each customer. Signing in
with TOTP alone does not issue an operation receipt. Without the required
policy or a fresh receipt the operation remains blocked.
The provider receives no automatic access to requests, users or reports.

Verify the source, manual assignment, whole scope, selected recipient, expiry
and evidence before approving a card. A publication cannot supply a missing
assignment. Review the preview and confirm the exact change. After a conflict
obtain current state and review it again. Do not retry with another identity.
Maintain separate rights for source material, restricted reports and each
brand mark. Upload only approved PNG files. Keep the OpenDRP name, notices
and original report attribution. No custom domains or sender substitutions
are included. If a right is uncertain, withdraw the item.

Use local isolation to stop access during an incident. Preserve the audit
record, outstanding deadlines and holds. Revoke affected members and
terminate pending work before transferring service. Never copy a past
audience, invitation or request history into a new pairing.

## Integration and recovery

The test host composes the access, evidence, operations and service layers
before attaching the customer router. It supplies a trusted local observation
of the paired provider. Check its binding and expiry independently. Do not
source it from an HTTP parameter. Register the inbox worker only in the
customer installation with an isolated broker and database factory.
The dedicated closed entry selects the customer view at build time.
The ordinary entry has no portal activation switch.

The closed router adds the `customer` prefix under API v1. Use `me` before loading a screen.
`cards/query`, `reports/query` and `tickets` use opaque references. An
administrative command includes a unique key and current revision. Preview
first. Confirm the resulting challenge and apply with a single-use receipt.
Only submit a receipt with its original request and family. No request
selects an installation. Treat denials as final for the current screen.

Apply migration `0015_customer_experience` after `0014_mssp_foundation`
with old writers stopped. Existing employees retain their mode. Verify the
single migration head, schema drift and backup before allowing writers.
A populated installation refuses downgrade. Do not clear customer records
to enable old software. Restore a compatible isolated snapshot instead.

Follow [backup and restore](backup-restore.md). Stop ingress and workers,
retire the old instance and isolate the restored copy. Run the service host
quarantine with the attached customer workspace. Reconcile all later
revocations, assignments, documents, holds, requests, unfinished intents
and brand decisions under an independent freeze. Do not restore a queue
or replay a notification from the old pairing. Verify the local recovery
path. Any gap, uncertain origin, moved upper bound or unavailable evidence
keeps the affected workspace closed. After the underlying service recovery,
require an independent current inventory and a second administrator's
review. Closing the old period does not grant a new one. Re-establish trust,
check rights and make fresh decisions before admitting anyone.

## Local priorities and routing

A local administrator can set optional high priority targets on a support package.
Each must be positive and no longer than its corresponding normal target.
New requests start at normal priority. Review the request reference and use
the confirmation step to change priority. An outstanding deadline can only
move earlier, measured from registration against the original package version.
A missing target stays unset. Recorded results, breaches and earlier priority
events remain in the local history. Reopening creates a separate request.

Local administration shows a count of overdue requests without a currently
eligible coordinator. Each request contributes at most once, even with two
overdue goals. Assign an eligible coordinator through the protected routing
operation. The alert contains no report link, customer text or contact details.
These are internal targets. They do not modify incident deadlines or measure
provider response time.
