# Access management in the isolated application

**Development scope.** This guide describes the closed integration of Enterprise
Access Management (EAM) for one installation. The ordinary web app, API and
worker do not expose this workflow. A license or schema upgrade alone cannot
turn it on. Use separate test databases, brokers, workers and synthetic data.
MSSP inherits Enterprise capabilities within one installation. Departments
share an administrator and infrastructure. They provide no customer isolation,
independent customer administrators or customer portal.

## Who gets access

Community runs without a key. Existing Admin, Analyst and Viewer accounts
remain in **legacy** mode on upgrade. They retain their original platform
permissions and shared report archive. In particular, Viewer is a global
reader. Use a **managed** account when access must follow assignments. Its
previous global role does not add permissions, even with no assignments.

Before enrollment, verify a working local recovery Admin. In the closed app,
an authorized local administrator opens **Access management** and reviews
**Protected enrollment**. Check remaining global users, service credentials,
delivery channels and the shared archive. Review the current inventory and
confirm with the required credentials. If it changes, repeat the review.
Keep the last active global Admin and a working local recovery Admin.

Once protected enrollment is enabled, new employees start in managed mode
without data access, including those created through OIDC. Group mappings
cannot grant them a global role. For existing eligible staff, use **Preview
conversion** and confirm the effect separately. Do not convert the recovery
account. Review independent service credentials separately. Changing their
creator's access does not revoke them.

## Roles and scope

An active assignment links one employee or one flat employee group to one
role and one explicit asset group. An empty group grants no access. Check
each action against each asset. A role in one department cannot extend the
same action to another department. Duplicate grants overlap. Removing just
one source can leave access in place.

Include every prerequisite in the role, including indirect prerequisites.

| Action | Requires | Effect within the assigned assets |
| --- | --- | --- |
| `assets.read` | None | List and inspect permitted assets |
| `findings.read` | `assets.read` | Read findings with confirmed asset links |
| `findings.triage` | `findings.read` | Change status on supported records |
| `dashboard.read` | `findings.read` | See totals recomputed for this scope |
| `reports.read` | `findings.read` | Read eligible restricted reports |
| `reports.generate` | `reports.read` | Request a report for one allowed group |
| `exports.create` | `assets.read` | Export supported rows. Findings also require read access |
| `sensitive.read` | `assets.read` | Allow additional approved fields on otherwise readable data |

Custom roles cannot confer platform administration. Select only the fields
needed. Sensitive access in South cannot expose a North contact. Credentials,
raw provider responses and arbitrary metadata remain outside the projection.
A record with an ambiguous link stays hidden. Multi-asset changes require
complete coverage. One unavailable item prevents a mixed batch from applying.

## Example with two departments

1. Create asset groups **North** and **South**. Add the corresponding asset
   to each and include **Shared** in both. Leave **Orphan** unassigned.
2. Create separate employee groups for North and South and add the respective
   managed employees. Review each change on the server before confirming it.
3. Create a Reader role for North and an Analyst role for South from the
   templates. Both include asset, finding and dashboard reads. Only Analyst
   includes triage. Assign each group its role and matching asset group.
4. Inspect **Effective permissions** and the assignment sources. A member
   of both groups sees Shared once and may triage South and Shared, but
   cannot triage North or see Orphan. Check a direct assignment separately.
5. Preview revocation of the South assignment. Review losses, remaining
   sources, sessions, pending work and affected reports. If the policy
   revision changed, review the refreshed result before confirming. Verify
   that North and Shared remain readable through the North group and that
   no other assignment retains triage. The next request uses current access.
   Files or bytes already received cannot be recalled.

## Reports and expiration

Keep the shared archive for its existing legacy audience. In the closed
application, select an allowed asset group, template, disclosure level and
explicit recipients for a restricted report. Include the author if they
should read it. Recipient IDs must be verified within this installation.
An Executive Risk Brief also requires the `reports.executive_brief`
entitlement. Branding does not change the audience.

The worker receives an identifier and rechecks permission up to the original
scope. A later expansion cannot enlarge the request. Reconcile an uncertain
submission by ID before retrying. Each read requires an intact document,
verified contents and the same installation. A current human global Admin
can read verified restricted PDFs for recovery. Other readers, including
the author, must be in the audience, have `reports.read` and still cover
every included asset and field. A global Viewer, Analyst or service token
gets no automatic access. Keep restricted files out of shared digests.

Active and signed grace periods allow entitled operations subject to current
permissions. After grace, managed users retain their profile, necessary
account security actions and sign-out. Their assignments remain stored.
Administrators can still reduce access and recover licensing. The Admin
reading exception does not authorize new commercial generation. An unavailable
policy source cannot grant access. After renewal, check effective permissions
again. Revoked assignments stay revoked.

## Recovery

Follow [local access recovery](backup-restore.md#local-access-recovery).
Keep ingress and delivery closed while comparing the restored policy revision,
assignments, sessions, license, queued work and report recipients with
independent records of changes since the snapshot. Keep any uncertain access
restricted pending an administrator's decision. Test local recovery and
download permissions before reopening. Check the [upgrade and rollback
limits](upgrading.md) before changing software versions.

## Temporary access in a closed installation

The isolated application supports two kinds of temporary access. An Admin
can put an explicit UTC start and end on a new direct or group assignment.
Existing assignments keep their original IDs and remain open-ended. Revoke
a temporary assignment and review a new one to change its period. A missing
date in an older edit request cannot remove a deadline.

Only a recovery-ready, active **local Admin** signed in with a password and
current MFA and onboarding checks can approve delegation limits. An OIDC
Admin retains the usual control of independent assignments. In **Delegation
limits**, choose a managed delegate, one role, one eligible employee group
and one asset group. Confirm their exact membership, the UTC period, the
maximum grant duration in seconds and the purpose. Use a separate limit for
each combination. A change of scope requires a new decision. Withdraw the
previous limit first if the two periods for the same combination overlap.
Withdrawing a limit also ends future grants made under it.

A delegate can use **Delegate access** for one other eligible managed
employee. Select a complete limit and an employee, then provide a reason
and an exclusive UTC end. Set a future start or select **Start when
confirmed**. The latter starts at the server decision and keeps the
previewed end. Times shown with a local offset are conversion aids. UTC
determines the decision. Review before confirming. A stale preview or a
changed policy requires a new review. The delegate can revoke an individual
grant while authorized. A local recovery Admin can withdraw it even after
the commercial entitlement ends.

Only roles containing a complete subset of `assets.read`, `findings.read`,
`findings.triage` and `dashboard.read` are eligible. Every permission and its
prerequisites must be independently held by the delegate on every approved
asset. A role with any other action is ineligible. Sensitive fields, exports
and reports require independent Admin assignments covering the entire
operation. A grant never changes PDF audiences, service identities or the
recipient's ability to delegate. There is no group issue or self-assignment.

For example, two leads can grant the same analyst read access to North
and South. A shared asset appears once. Removing the North grant leaves
South and the shared asset visible. Adding a member or an asset cannot
expand a previous approval. Losing the last approved path for any required
permission and asset ends the entire dependent grant. Adding that path
back never restores the grant. Inspect **Explain access** for the remaining
sources and deadlines. Confirm a new decision if access is still needed.

Scope is checked at use, including during grace. Access starts at the
inclusive start and stops at the exclusive end without a scheduler.
Expiry of the subscription after grace suspends managed data access.
Renewal requires a fresh check of times, assignments and terminal decisions.
Delivered files cannot be recalled. Follow the [recovery checklist](backup-restore.md#local-access-recovery)
before opening a restored installation.

Only the isolated application exposes delegation operations. See its
generated OpenAPI document for the exact routes. The interface provides
paginated limits, issued grants and eligible candidates. Admin history uses
`limits?history=true`. The `limits` and `grants` command families use
`preview` and `apply` with a session-bound preview digest and a unique
request ID. Retry the exact request if its outcome is uncertain. The server
checks current authority again before returning a receipt. Never reuse an
ID for a different command. No scheduled access review is included.

## Access reviews in the closed application

The separate test application can assign a review of one direct or group
assignment, delegated grant or delegation limit. This workflow does not
activate access management in a standard installation. Reviewers receive
no new data or administrative permissions.

1. Sign in with a local recovery administrator's password. Under **Access
   management**, open **Access reviews** and **Request independent review**.
   Choose the source, check its ID and version, select an independent local
   administrator and enter the review deadline in UTC. Preview and confirm.
2. The named administrator signs in locally and checks **Assigned to me**.
   Compare the snapshot, current changes, time interval, role, area, group,
   remaining sources and individual asset IDs. The creator of the underlying
   grant, its beneficiary, the delegate and the approver of the delegation
   boundary cannot serve as independent reviewers of their own decisions.
   An assignment without verifiable authorship is ineligible. If no eligible
   reviewer exists, leave the review unconfirmed. Use the normal revocation
   procedure when access needs to stop.
3. **Keep access** records a decision on this version only. It does not
   extend an interval or reactivate an ended grant. A review deadline marks
   an outstanding decision overdue. It never changes the grant deadline.
   **Revoke access** removes the selected source. Check the before and after
   permissions. Other independent sources can still authorize the same work.
4. To revoke several sources, select up to 20 distinct reviews. Inspect the
   combined preview, including any grants that lose their last supporting
   path. Confirmation applies the entire selection with one policy revision
   and one mandatory audit event. A stale, unavailable or unauthorized item
   prevents the whole change. A failed audit also rolls back all decisions.

Only the named, currently eligible reviewer can read the recorded snapshot
and outcome in this workflow. The reviewer must still be independent.
A policy revision, changed license version or state, or a change to the
reviewed subject, sources or interval can invalidate an outstanding review.
This includes policy changes elsewhere in the installation. Request a fresh
snapshot. A preview expires after at most three minutes and can end sooner
at a time boundary. Refresh the queue after conflicts or if a response
was interrupted. Check the recorded decision before submitting another one.

Opening and keeping require the access features in active or grace status.
After expiry, administrators can still reduce access through the normal
assignment and delegation controls. A review from a different license state
cannot be used as authority to apply a previous decision. A license or
policy read failure can require restoring the local source first.


## External identity in the closed application

OIDC sign-in uses the verified issuer and subject as its identity. Existing
email-only accounts must be linked by a local recovery administrator after
independent verification of the external identity. An email match alone
cannot sign in to an existing account. Community role mapping remains
available. The configured issuer must match the issuer published in discovery.

The closed access administration interface supports explicit identity
admission, mappings from external group identifiers to local groups, previews,
and targeted revocation. A managed account created through protected
enrollment starts without external group permissions. Admin-approved
mappings grant only the permissions and asset areas assigned to the local
group. The source record is independent of manual membership.

External evidence expires at the earlier of fifteen minutes after verification
and the end of the verified assertion. Local refresh does not renew it.
A missing or invalid group list cannot create external permissions. A verified
empty list removes the affected external membership. Local manual assignments
and unrelated sources retain their own terms. Delegation and recipient
eligibility use independent manual membership. Expired subscriptions deny
managed data access; reductions remain available to local global administrators.
A local global administrator signed in with a password manages external mappings
and admissions. Binding an existing email-only account and restore quarantine
require the local recovery administrator.

Identity, mapping, membership and session references must survive database
backup. Keep sign-in closed when restoring a backup until an administrator
reconciles changes made after the snapshot, revokes old sessions, and verifies
the identity and mapping inventory. A claim from a restored snapshot must
not be used to reopen access. The ordinary application does not mount
the external access administration routes or the closed access worker.


For a legacy OIDC account, an offline operator may use the matching backend
image and a verified local recovery administrator to bind the existing
account without enabling the closed HTTP administration interface:

```sh
python -m scripts.manage_identity --admin-email admin@example.com bind --user-id <local-account-uuid> --issuer <verified-issuer> --independently-verified
```

The external subject, local password and authenticator code are collected
interactively. Confirm the exact issuer and opaque subject independently
before running the command. The command does not merge accounts or grant
new roles based on email. Stop user ingress during the migration and
terminate unclassified historical OIDC sessions before reopening sign-in.
