# Application signing keys

## Requests

The Varlink interfaces for [applications](../src/key/io.platformd.Key.varlink)
and [account maintenance](../src/key/io.platformd.Key.Maintenance.varlink)
use separate sockets. Each accepts up to 64 connections, four per UID.
At most eight requests may be pending across both interfaces, one per UID.
Labels are limited to 96 UTF-8 bytes and messages to 64 KiB before Base64
encoding. The transport uses the frame limit of libsystemd.

The caller's session must be a local, active, unlocked user session of
the caller's UID on a seat. If the caller has no session, exactly one
such session must exist. Other session lookup errors cause the request
to fail.

The service monitors logind before accepting requests. Session
removal, a change of state or loss of logind cancels pending work.
Preparation for sleep cancels all requests. Resume does not restore
approval. The session checks establish the state of the selected
session, not the location of the caller.

The screen locker must call `SetLockedHint(true)` on the logind session
when locking the screen and `SetLockedHint(false)` when unlocking it.
The service refuses requests for approval while `LockedHint` is true.
If the property cannot be read, the session check fails.

A change of `LockedHint` or a `Lock` signal from logind cancels pending
requests for the session. The signal alone does not prevent new requests.
If the hint remains false and logind emits no such signal, the service
considers the session unlocked. Locking the screen then neither prevents
new requests nor cancels pending ones.

Check the graphical session from another session, replacing `ID` with
the graphical session ID from `loginctl list-sessions`:

```sh
loginctl show-session ID -p LockedHint
```

The expected output is `LockedHint=yes` while the screen is locked and
`LockedHint=no` after unlocking.

`GetAvailability()` takes an operation (`create` or `sign`), algorithm
(`ES256`) and protection (`tpm-pin`). It does not prompt, try a PIN or
select a key. It returns `ready` if the prerequisites are met,
`setupRequired` for missing enrollment or machine admission,
`unavailable` for an unsupported operation, ineligible session, missing
presenter, busy worker or known lockout, and `unknown` if the check
cannot be completed. Results obtained after 250 ms are discarded.
A synchronous user database lookup may delay the reply. Repeated probes
within 100 ms may return `unknown`. Results are not cached.

Without a registered Wayland agent the service reports `unavailable`
and refuses operations requiring approval with `NotReady` for eligible
callers. Availability does not start a prompt or test the display
connection. See the [prompt protocol](prompt.md).

All other operations require separate approval, including maintenance
queries. Approval is bound to the caller, connection, session,
account generation, operation and deadline. For signing it also covers
the key and message digest.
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
expires, the caller must exit without releasing these objects. The
daemon allows 10 seconds for cleanup. The unit stop timeout is 15 seconds.

The service runs as `platformd-keyd` without capabilities. The socket
directories belong to root. The device namespace exposes only
`/dev/tpmrm0` in addition to the standard private devices. The service
uses the `tss` group for device access. It requires the system bus,
the caller's cgroup and logind state. It uses UNIX sockets only.
The system call filter permits process creation, pidfds and locked
memory for the worker. The locked memory limit is 8 MiB.

## Accounts

Access to a key requires the UID of the peer and a nonzero 64-bit account
generation to match the stored account. Applications of the same UID
share a key namespace.
Enrollment assigns a random generation. Ordinary accounts are bound to
the UID and user name. For accounts managed by systemd-homed, enrollment
uses the UID and the UUID of the user record if present. A missing or
different UUID then prevents access.

If the home record has no UUID at enrollment, the service binds the
account to the UID and the user name in the record. Both must match the
user database. The local machine binding takes precedence over the UID
in the regular section. Adding a UUID does not change a name binding.
A malformed UUID, loss of access to the home record or a change between
the two account types prevents access. No files are deleted.

Retire the UID before reassigning it. With the sockets and service
stopped, run `/usr/libexec/platformd-keyd --retire=UID` as the service account.
This moves the account to `.archive-<UID>-<random>` under the store lock.
For accounts bound by name, reuse of both UID and name without retirement
is not detected. The TPM still checks the PIN.

The service holds an exclusive lock on the private state directory.
Each account has a directory named `uid-<UID>`. Directories have mode
0700 and files have mode 0600. The limit is 256 signing keys and 8 MiB
per account, and 256 MiB in total. The byte limits include temporary
files and unreferenced records. The service reads the 32-byte
storage key from an encrypted systemd credential. The credential is not mapped
in the worker. There is no unencrypted store or fallback credential.

On an empty installation, `platformd-keyd-setup` publishes the
admission record and the encrypted storage credential together in
`/etc/platformd-keyd/`. The activating sockets require the credential.
Without it, the service cannot report availability. Setup does not
replace a credential or generate one for an existing state directory.
See [platformd-keyd-setup(8)](../man/platformd-keyd-setup.xml).

## Account maintenance

`platformd-key COMMAND` connects to the maintenance socket and verifies
the service UID, including the sender of the initial reply on sockets
opened by the service manager. The client neither accepts nor displays PINs.

| Command | Operation |
|---------|-----------|
| `status` | Show the account state and, if enrolled, the key count. |
| `enroll` | Set the initial PIN. An existing account is never replaced. |
| `change-pin` | Change the PIN of the check object and all signing keys. |
| `list` | List key identifiers, public key fingerprints and labels. |
| `remove ID` | Remove the key with the specified Base64 identifier. |
| `reset` | Remove the PIN and all keys and assign a new generation. |

A PIN consists of 8 to 32 ASCII digits. The prompt compares two
entries of the new PIN and sends it over a private channel only if they
match. A PIN change requires the old and new PINs in the same approval.
Neither Varlink interface carries PINs.

Enrollment and PIN changes require a TPM with a lockout authorization
set. The maximum number of failed attempts must be between 1 and 32.
Both the dictionary attack recovery interval and the lockout authorization
recovery interval must be between 300 and 86400 seconds, inclusive. These
limits restrict repeated guesses and bound the time to recover from a
failed attempt. A worker reads the properties before the PIN prompt.
The worker performing the operation checks them again after approval.
Unsuitable settings return `UnsuitableTPM`. A missing or different
storage parent returns `ParentUnavailable` during enrollment and PIN
changes. The service does not change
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

The service stores the registration in `account` inside the account
directory. The record contains `KDU`, version byte 1, the 32-bit UID,
the 64-bit generation, the SHA-256 digest of the identity, a one-byte
empty flag and a SHA-256 checksum of the preceding fields. The identity
is the byte `H` followed by the binary user UUID, or the user name
prefixed with `N` for systemd-homed and `U` for other accounts.
The checksum detects corruption, not forgery.
The registration is readable without the storage credential so that
a damaged account can be reset. Missing or corrupt registration
requires administrative retirement.

Each manifest and key file contains a 60-byte header, a 16-byte
authentication tag and the ciphertext. AES-256-GCM authenticates the
header and the registered identity digest as associated data. Integers are unsigned and stored in big-endian byte order.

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

The storage parent at `0x81000001` must match the public area and Name
recorded at enrollment. The service accepts restricted ECC P-256 and
RSA-2048 decryption keys with SHA-256, AES-128-CFB, an empty policy and
no asymmetric scheme. The RSA modulus must be 256 bytes long. The
exponent field must be zero, selecting the default exponent of 65537.
The service neither creates nor replaces the parent. Signing keys use
ES256 with either parent.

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
`.new`, `account`, `manifest` or the record name of the PIN check object. Setup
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

Reset writes an empty registration with a fresh generation to
`.retired-<UID>`. It exchanges the two directories and synchronizes
the parent before cleanup. Reenrollment replaces only a directory
containing the matching empty registration. A PIN change preserves
the registration. A successful reply to an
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
