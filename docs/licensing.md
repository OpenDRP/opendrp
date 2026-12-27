# Installation licensing

OpenDRP starts in Community on a new installation or an upgrade from
v0.12.2. All existing functions and role permissions remain available.
No registration, internet connection for licensing or expiration applies to
Community. The installation identifier is generated in the database migration.

In Settings → License, an administrator can view the installation ID and,
when a trusted production signing key is provisioned, paste a signed license
or select a .license file. Verify the document, review the edition and validity
and explicitly confirm activation. A rejected replacement leaves the previous
license intact. If a response is interrupted, refresh the status before retrying.

Enterprise and MSSP are supported license editions. MSSP inherits Enterprise
entitlements. The policy checks Executive Risk Brief generation separately
from [access management](access-management.md). Only the closed integration
connects managed access to a UI, API and restricted report worker. Active
and grace states can satisfy the edition check. At the signed end of grace,
commercial grants stop authorizing new work. Stored restrictions still apply.
Neither edition provides customer isolation. A license does not grant
additional user permissions or provider data rights. Commercial activation remains unavailable
until a production public verification key is provisioned.

The offline document uses an Ed25519 signature, an installation ID, a sequence
number, a format and plan version, validity dates in UTC and a signed grace
period. It must match the current installation. Expired licenses stop authorizing
new commercial actions. Grace periods are included in the signed document.
An invalid or unavailable stored license grants no commercial entitlement.

Back up the database and encryption keys together. Restoring the database
preserves the deployment ID and the previously stored license. An older
snapshot can restore an older license and sequence, so reconcile the restored
state with the issuer before accepting a replacement. A fresh installation
receives a different ID. The offline mechanism cannot guarantee a trusted
clock, prevent all copying of database backups or receive immediate remote
revocation. Rotate encryption keys using the existing rotation procedure.
Replace a license under the overlapping trusted signing keys before removing
an old verification key. If verification or decryption of stored state is
lost, recover the validated backup or restore the required trust before
replacement. Do not reset the installation identity to resolve an error.

See [API reference](api.md), [backup and restore](backup-restore.md) and the
[license scope](../LICENSING.md) for the separate legal conditions.
