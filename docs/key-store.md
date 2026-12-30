# Application signing keys

## Requests

The Varlink interfaces for [applications](../src/key/io.platformd.Key.varlink)
and [account maintenance](../src/key/io.platformd.Key.Maintenance.varlink)
use separate sockets. Each accepts up to 64 connections, four per UID.
At most eight requests may be pending across both interfaces, one per UID.
Labels are limited to 96 UTF-8 bytes and messages to 64 KiB before Base64
encoding. The transport uses the frame limit of libsystemd.

The caller's session must be a local, active, unlocked user session of
the caller's UID. If the caller has no session, exactly one such session
must exist. Other session lookup errors cause the request to fail.

Each operation requires separate approval, including queries. Approval
is bound to the caller, connection, session, account generation, operation
and deadline. For signing it also covers the key and message digest.
The service checks the request again before dispatch and on completion
of a TPM operation. The deadline is at most 60 seconds from receipt
of the request. For `ChangePIN()` this deadline applies to approval.
On approval the service allows 10 minutes for processing. Both
deadlines are measured on CLOCK_BOOTTIME.

The service runs one TPM worker at a time. While it is busy, new requests
and approvals requiring another TPM operation fail with `Busy`. No request
is queued for the TPM. A timeout, cancellation or loss of the peer
invalidates the request and sends SIGKILL to the worker via its pidfd.
If the worker is blocked in the kernel, the slot remains
occupied until exit and cleanup. The event loop continues to dispatch
other connections. The service discards late results and does not retry
a command. A command already submitted to the TPM may have taken effect.

Each worker opens its own TPM connection. Only the worker derives
object authorizations from the PIN. It returns only the result.
The fixture uses a separate process to receive software TPM replies and
flush outstanding objects and sessions of that connection.

On shutdown, `manager_stop()` closes both servers and cancels all requests.
It returns `-EINPROGRESS` until the worker has exited and cleanup is
complete. The caller must retain the manager and TPM device and dispatch
the event loop until `manager_stop()` returns zero. If the stop deadline
expires, the caller must exit without releasing these objects.

## Accounts

Access to a key requires the UID of the peer and a nonzero 64-bit account
generation to match the stored account. Applications of the same UID
share a key namespace.
The fixture supplies the generation independently of the key store.
Reset requires a different generation for the next enrollment. The
fixture does not track account deletion or UID reassignment. Reuse of
both the UID and the generation is not detected.

The service holds an exclusive lock on the private state directory.
Each account has a directory named `uid-<UID>`. Directories have mode
0700 and files have mode 0600. The limit is 256 signing keys and 8 MiB
per account, and 256 MiB in total. The byte limits include temporary
files and unreferenced records. The fixture supplies a 32-byte storage
credential on a separate file descriptor. The credential is not mapped
in the worker. There is no unencrypted store or fallback credential.

## Account maintenance

`platformd-key --socket PATH COMMAND` connects to the maintenance socket
at the specified absolute path. The peer must have the same UID as the
client. The client neither accepts nor displays PINs.

| Command | Operation |
|---------|-----------|
| `status` | Show the account state and, if enrolled, the key count. |
| `enroll` | Set the initial PIN. An existing account is never replaced. |
| `change-pin` | Change the PIN of the check object and all signing keys. |
| `list` | List key identifiers, public key fingerprints and labels. |
| `remove ID` | Remove the key with the specified Base64 identifier. |
| `reset` | Remove the account and all its keys. |

A PIN consists of 8 to 32 ASCII digits. The test presenter compares two
entries of the new PIN and sends it over a private channel only if they
match. A PIN change requires the old and new PINs in the same approval.
Neither Varlink interface carries PINs.

Enrollment and PIN changes require a TPM with a lockout authorization
set. The maximum number of failed attempts must be between 1 and 8.
Both the dictionary attack recovery interval and the lockout authorization
recovery interval must be between 300 and 86400 seconds, inclusive. These
limits restrict repeated guesses and bound the time to recover from a
failed attempt. A worker reads the properties before the PIN prompt.
The worker performing the operation checks them again after approval.
Unsuitable settings return `UnsuitableTPM`. The service does not change
the settings, request the lockout authorization or reset the counter.

An incorrect PIN or a refused request returns `Denied`. A TPM or worker
failure returns `NotReady`. A TPM lockout returns `LockedOut` on
the maintenance interface and `NotReady` on the application interface.
Neither interface reports the number of attempts. The service does not
retry the operation.

Removal and reset require neither the PIN nor a working TPM. Both are
available during lockout. Approval for removal identifies the key by
ID and includes the state of the record and its label, if known.
Approval for a PIN change or reset includes the number of affected
keys if known.

`list` shows all signing keys in the manifest. A damaged record is
identified by its ID and marked `damaged`. Its label and fingerprint
are omitted. A PIN change fails with `DamagedKey` until the damaged
record is removed with `remove ID`. A temporary read error returns
`NotReady` and does not mark the record as damaged.

If the manifest cannot be verified, e.g. after loss of the storage
credential, `status` reports `damaged`. The number of keys is then unknown.
A reset is still possible with a replacement storage credential. In this
case approval is bound to the directory and manifest metadata instead of
the verified manifest.

## File format

Each file contains a 60-byte header, a 16-byte authentication tag and
the ciphertext. AES-256-GCM authenticates the entire header as associated
data. Integers are unsigned and stored in big-endian byte order.

| Bytes | Field |
|-------|-------|
| 4 | ASCII `KDR` (record) or `KDM` (manifest), followed by version byte 2 |
| 4 | UID |
| 8 | Account generation |
| 32 | Record ID, zero for the manifest and PIN check object |
| 12 | Random initialization vector |

Record names consist of the 32-byte ID in lower case hexadecimal and
the suffix `.key`. The encrypted record starts with five single-byte
fields: class (1 for signing, 2 for the PIN check object), algorithm
(1 for ES256, 0 for the check object), protection (1 for TPM PIN), label
length in bytes and key derivation function (1 for PBKDF2-HMAC-SHA256).
The 32-bit iteration count, a 16-byte salt and the label follow. The
remaining fields use the TPM wire format: parent public area and Name,
child public area and Name, and wrapped private area. The private scalar
is not returned.

The worker derives a 32-byte authorization value per object. New records
use a random salt and 100000 iterations. Only iteration counts from 100000
to 200000 inclusive are accepted. Other derivation functions and version 1
files are not supported.

The parent at handle `0x81000001` must match the enrolled public area
and Name. Only the restricted ECC P-256 storage template with SHA-256
and AES-128-CFB is accepted. The service neither creates nor replaces
the parent.

The encrypted contents of `manifest` are pairs of 32-byte record IDs
and SHA-256 digests of the corresponding complete files. The first entry
identifies the PIN check object. Only listed signing keys are available.
An unknown, foreign, damaged or wrong-class key returns `KeyUnavailable`.
Only this error indicates that the key identifier is no longer usable.

For signing, the service looks up the ID in the caller's manifest and reads
only the corresponding record. If the identifier is not listed, no
record is read. A temporary failure to read a record returns `NotReady`
and does not prevent use of other keys.

## Updates

The writer creates a temporary file, writes and synchronizes it, checks
its contents, renames it and synchronizes the directory. To add a key,
it installs the new record first, then replaces the manifest. To remove
a key, it replaces the manifest first, then unlinks the record. Only
manifest replacement changes the set of available keys. On opening an
account, the writer verifies the manifest and the PIN check object before
removing unreferenced records and the temporary file `.new`.

Initial account creation uses a private staging directory named
`.uid-<UID>`. The account becomes visible when this directory is renamed
to `uid-<UID>`. The writer then synchronizes the parent directory.
On failure and before retrying setup, the writer removes the staging
directory under the store lock. It refuses cleanup if the directory
contains anything other than private, singly linked regular files named
`.new`, `manifest` or the record name of the PIN check object. Setup
never replaces an existing account.

Before requesting approval for a PIN change, the service reads all
signing keys. The worker issues `TPM2_ObjectChangeAuth` for the check
object first. If the old PIN is incorrect, this is the only failed
authorization. The worker changes the authorization of each signing key
in turn, using a fresh salt for each object. It derives the new
authorization once per object and keeps it in locked memory until
the replacement has been reloaded and verified. Key identifiers,
public keys and labels do not change.
If any record cannot be read or converted, the entire change fails.
No key is omitted.

The writer builds a complete account in `.change-<UID>` and verifies
the new manifest and records. It exchanges this directory with
`uid-<UID>` using `renameat2(RENAME_EXCHANGE)` and synchronizes the
parent directory. Before the exchange the old PIN applies to all keys.
After the exchange the new PIN applies to all keys. On reopening the
account only `uid-<UID>` is used. The service never tries both PINs.

Reset renames `uid-<UID>` to `.retired-<UID>` and synchronizes the
parent directory before removing the files. A successful reply to an
update follows the final directory sync. Loss of the reply does not
imply that the update failed.

If a retired or staging directory from a reset or PIN change contains
unexpected entries, the service retains the directory as
`.orphan-<random>` and logs its new name. This frees the staging name
without deleting unknown files. The store charges 4 KiB per retained
directory in addition to the sizes of its regular files. Cleanup does
not follow symbolic links or descend into subdirectories.

If the result of publication is uncertain, the service returns
`StorageUncertain` and refuses creation and signing for all accounts.
The store must be reopened and verified before use. Restoring an older
consistent copy of the store is not detected.

Changing the PIN does not invalidate an earlier copy of the wrapped
keys. With the original TPM, the storage credential and the old PIN,
such a copy remains usable. If disclosure is suspected, register and
test replacement keys with each affected application, then revoke the
old registrations there. Local removal or reset does not revoke them.
