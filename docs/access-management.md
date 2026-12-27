# Access management in the isolated application

**Development scope.** This guide describes the closed integration of Enterprise
Access Management (EAM) for one installation. The ordinary web app, API and
worker do not expose this workflow. A license or schema upgrade alone cannot
turn it on. Use separate test databases, brokers, workers and synthetic data.
MSSP inherits Enterprise capabilities within one installation. Departments
share an administrator and infrastructure. They provide no customer isolation,
delegated administration or customer portal.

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
