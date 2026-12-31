# Enterprise Operations in isolated integrations

See [service administration](service-administration.md) for separate operator approvals in isolated integrations.

## Before opening an incident

The normal application has no Operations router, scheduler or menu. The host of a test installation supplies the protected access composition, the evidence runtime and its own broker. The host attaches the operations router explicitly and registers the tasks on that worker only. Do not connect a test installation to customer services.

Upgrade from `0012_audit_evidence` to `0013_operations`. The migration creates empty tables. It grants no rights and starts no timers. Use a local recovery administrator in a verified password session to initialize an empty installation. Confirm the installation and recovery epoch against the evidence runtime. Establish an active manual team and explicit operator permissions for its assets. Publish four target intervals per priority and select two different coordinators before declaring a timed incident.

Both commercial editions use one database and one trust boundary per installation. The core entitlement is `incidents.case_management`. Timers require `incidents.sla` as well. An active subscription or grace period still requires access to each operation and every linked asset. A team assignment grants no permissions. Managed operators also need their underlying access. Reviewers and sensitive operations require independent authority. A service token cannot act as a human operator.

## Work a case

1. Open **Operations** and select the relevant observation family and asset. Check the signal references and the impact, urgency and priority before declaring an incident. Declaration leaves the source record, verdict, status and suppression unchanged.
2. Select an eligible team. A member of the manual group can acknowledge a queued case and take responsibility. Start work separately. Assignments and changes of priority require a preview. Check the targets and version before confirming. After a conflict, load the case again.
3. Add tasks with deadlines. A child or explicit dependency must finish before its dependent can finish. Use a reason code and a reference to reviewed evidence. Keep notes brief. Do not enter credentials, personal details or raw response bodies. File attachments and automatic external ticket delivery are outside this integration.
4. Waiting and pausing require a next review time. Both count towards elapsed time. Record a proposed outcome and ask an independent operator to check the result. A second login by the same person does not satisfy independence. Rejection returns a correction for further work. A false positive or duplicate requires a separate decision. An accepted risk expires within 90 days and is tracked separately from a verified fix.
5. Archive closed records logically. Reopen with a fresh cycle after review. Recheck the underlying observations if their content changes. Never substitute a recreated asset for the original reference.

## Interpret the queue and reports

Every time is UTC. Reaction, start and correction run from declaration. Verification runs from the first submission. Finishing exactly at the deadline is on time. A pending correction can become late if the verifier rejects it. Raising urgency can shorten outstanding targets. Lowering it cannot erase an overrun. For example, a one-hour target starting at 09:00 UTC warns at 09:48 UTC and is overdue strictly after 10:00 UTC, including any waiting time.

Workers lease committed intents in bounded batches. Delivery rechecks the epoch and current recipient access. A retry reuses the intent. Investigate failed delivery and missing eligible recipients locally. Redis contains opaque task arguments. Treat successful enqueueing and actual visibility as separate observations.

Reports show the population visible now. An empty denominator has no percentage. Compare open workload separately from completed work, exceptions, repeat cycles and coverage. Request a limited period for CSV. The server refuses more than 1,000 rows or 2 MiB. Narrow the interval instead of using a partial file. The export omits notes and raw source data. Existing executive reports and restricted PDF permissions remain separate.

## Transaction and recovery contract

Use the Operations tag of the isolated application’s OpenAPI document for the installed routes. The public application does not register this interface. Use a fresh UUID in `Idempotency-Key` for a command, preserve it for a retry and send the current quoted version in `If-Match` for direct edits. A privileged preview binds the family, action, complete target set, installation, revisions and short expiry. Reauthenticate for that digest and use the same key for apply. Never write a receipt or a bearer token to diagnostic output. CSV issuance needs a new confirmation for another download.

Data and existing deadlines survive loss of entitlement. Stop new work when authority cannot be established. Keep protective revocation and local recovery available. Recheck permissions before resuming. Subscription renewal alone does not authorize an operator.

Before restoring a backup, isolate the installation and stop its dispatchers. Preserve independent records of changes after the backup. Restore the whole database, rotate the external epoch, and quarantine Operations. Cancel stale leases, revoke previous permits, reconcile identity, sessions, holds and audit history, then compare incidents, task decisions, closures, exceptions, responsibilities and deadlines with independent records. Keep the installation frozen if any interval is missing. A signature on a restored inventory alone cannot establish completeness. Verify two passes with the external custodian, perform the local administrator review and reauthorize assignments explicitly. Do not downgrade a populated Operations schema. Restore a verified complete backup in isolation instead.

See [audit evidence](audit-evidence.md) for the surrounding journal and recovery controls.

## Repeated reads in isolated PostgreSQL deployments

Revision 0013 creates an empty ops_read_clock. The default application does
not install triggers or enable the Operations API. During isolated maintenance
a schema owner can call install_read_fence in app.services.operations.read_window
on the public schema and commit before serving traffic. Stop writers and
readers for this step. The function installs statement triggers on the six
source and nine operations relations used by the readers. Verify installation
after restore and restart the application with a fresh epoch. Never disable
triggers, change their definition, or use replication mode during service.

Each committed write to a covered relation changes the set of random markers,
including raw writes, cascades and truncation. Concurrent writers skip locked
markers during compaction. No sequence watermark or asynchronous invalidation
is assumed. Without the full set of enabled triggers or a marker, readers
perform the full projection. Direct schema administration is a trusted operation.

A process retains at most 16 first pages or metric results per engine.
Reuse requires an identical current marker set, installation, epoch, audience,
actor, family, rights, teams, revisions, feature state and query. Each request
still locks and checks current authorization and session deadlines. Reads
with cursors or dynamic phase or overdue filters always rebuild. The reuse
interval is at most 30 seconds. Projected page flags and open durations advance
with UTC. A panel near any rolling cohort, goal, risk or follow-up boundary
must rebuild. Large cold reads after invalidation can be slower than repeated
reads. Worker activity can invalidate repeated reads. Measure both profiles.

The incident screen requests `include_timeline=true` for the first 50 facts.
The server applies the timeline disclosure checks and the detail audit in
one transaction. Facts cannot exceed the returned incident version.
The separate timeline endpoint still accepts the next cursor.
