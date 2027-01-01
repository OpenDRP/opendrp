# Service administration in isolated integrations

This integration is for synthetic installations only. It does not authorize hosting, live customer service, access to sources or distribution. Review [licensing](../LICENSING.md) and the rights for each service separately. The default application has no service listener, UI, scheduler or cross-installation session. Applying migration `0014_mssp_foundation` after `0013_operations` creates empty tables and marks existing users as ordinary accounts. A document alone does not enable service administration.

## Set up independent environments

Use one dedicated provider installation and one independently controlled installation per organization. Give each a distinct database role, deployment, broker, worker, cache, scheduler, file and archive roots, credentials, key material, network and browser origin. Deny direct access to the other installations, including backups and management interfaces. Use independent budgets. The only service traffic is outbound from a customer agent to a dedicated provider listener. Never forward browser cookies, tokens, URLs, anchors from a request or customer files. Do not share the parent-domain cookie. Keep TLS keys outside database backups. Require a trusted clock, current revocation information and an external inventory capable of fencing a restored copy before enabling contact.

Use the protected enrollment, [evidence](audit-evidence.md) and [operations](enterprise-operations.md) runtimes. A test host supplies a fixed mode, evidence runtime, external incarnation, generation, registered peers and a live inventory check. Call the host initialization service under an independent deployment approval. Attach the human endpoints with `attach_mssp` only to the dedicated isolated composition. Register `register_mssp` once on its local worker with a session factory for that installation. Never register these jobs on the ordinary worker. Expose only workforce authentication, security and provider endpoints on a provider origin. Use independent network policy and a separate process for the control listener. Verify the deployed route and task inventory before use. Do not treat UI routing as an isolation boundary.

Use an independently verified organizational mandate. The provider holds its own MSSP document with its assigned capacity. Each customer holds its own MSSP document with one seat. During grace, keep existing links within their approved scope. New enrollment, team assignments, reservations and rotations require active authorization. If a check fails, withhold the projection. Local incident response, revocation and exit must remain available. License replacement uses the existing signed document format and sequence checks.

## Connect and review

1. Both administrators compare the deployment, organization reference, agreement reference, generation, purpose and certificate fingerprints out of band. Configure a dedicated CA, current CRL, server DNS name, port, local certificate and key on the appropriate host. Use TLS 1.3 with mutual authentication. The server receives only the registered customer certificate for each agreement. Set independent client pins on the provider and a server pin on each customer.
2. Register the mandate in **Customers**. Preview the proposed change. Perform local MFA and confirm. Transfer the one-time offer through the approved private channel within 15 minutes. Never place it in a URL or ticket. The local agent presents it with `local_pair`. A lost reply requires checking the durable state before recovery.
3. Each side confirms independently. The provider reserves a seat and the customer agent synchronizes and acknowledges it. Wait for both sides to show a connected agreement. Reserved and disconnected installations still count against capacity.
4. A provider administrator assigns an operator and a distinct supervisor from the same active team. The operator requests a review. A supervisor confirms the specific request. On the customer side an administrator enrolls a new dedicated managed representative and separately verifies the person and request before binding. No automatic identity matching is performed. Require MFA enrollment. Configure the minimum independent manual asset and findings permissions and the local incident read permit. Do not reuse a former employee's identity.
5. Use **Service agreement** to select and confirm a local incident. Shorten the approved window if appropriate. The maximum is 60 minutes for review and 15 minutes for urgent work. Existing shorter limits continue to apply. A new request is required for a different incident. The provider sees no local case identifier.
6. Sign in separately on both origins. The operator creates a meeting code in the original provider family. Use the code at the customer within two minutes. The representative may see a local opaque case code, state, priority and next deadline only. Opening an individual case cannot authorize a search, report, attachment, export or background action. Each read calls the provider again, with a two-second decision window, and checks the complete local case scope and audit transaction. A previously displayed screen or an already transmitted response cannot be recalled.

## Interruptions and recovery

Use **Suspend** for a planned interruption. Both parties must agree to resume. Use **Isolate** and stop the local service channel immediately on suspected compromise. Revoke the employee at the source and close local representative families. An operator losing contact must obtain a new approval for revoked work. A timeout does not prove retirement. Keep the slot until a separate reviewer has evidence of withdrawal. Do not reassign a historical pair to a new organization.

Before restoring, stop old writers, fence the original, verify the complete database and file manifests, and keep listeners, delivery and automation stopped. Use a fresh broker. Run the local quarantine procedure before exposure. Reconcile [access](access-management.md), SCIM, external trust, credentials, delegation, reviews, outstanding deliveries, recipient rights, archive holds, evidence and incident deadlines against independent post-backup records. Recheck the external high-water mark under a freeze. Resolve unexplained slots and withdrawals. Missing or changing evidence must leave service administration closed. Use a fresh incarnation, newer generation and replacement certificates. Retain termination history. Obtain fresh approvals before service resumes. Test ordinary local administrator access independently of provider availability.

The migration refuses downgrade when profile restrictions or service history exist. Restore a verified compatible backup in isolation instead. Do not truncate history to enable downgrade. This integration has no billing, shared customer data plane, white-label functionality or customer portal.

## Local host checkpoints

The isolated host supplies the recovery administrator with an independently frozen
list of service events, its lower and upper sequence numbers, the actual licence
version and the complete set of outstanding reservations. Record the deployment,
both incarnations, the freeze identifier, withdrawals and the highest generations
outside the backed-up database. Refuse missing positions, an unexplained link,
a changed freeze, a reused certificate or a licence-version mismatch. Resolve
these at the independent source before retrying. Never fill missing events from
the recovered database. The local proof covers the exact result of
\`recovery_target\`. Successful reconciliation places eligible links in the
registration phase. Each still needs a new invitation and both approvals.

A customer changing providers terminates the old agreement first. A separate
reviewer confirms the inventory, right to transfer, local emergency access,
withdrawal of old access and acceptance of the agreed materials. Keep protected
history and holds locally. Verify a new mandate and the installation's current
signed document. Prepare an independent provider identity, customer reference,
link, host incarnation and certificate. The recovery administrator confirms
\`handover_target\` with local MFA. The isolated host passes both configurations
and the independent record to \`handover\`. Stop old agents before switching.
Check the old host and operator are rejected and start pairing from scratch.
A missing or changing record must leave the old service closed.

For an attached customer installation, follow the [customer workspace](customer-workspace.md) isolation and recovery steps as well.
