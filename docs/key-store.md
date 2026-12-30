# Application signing keys

## Requests

The [Varlink interface](../src/key/io.platformd.Key.varlink) accepts up to
64 connections, four per UID. At most eight requests may await approval,
one per UID. Labels are limited to 96 UTF-8 bytes and messages to 64 KiB
before Base64 encoding. The transport uses the frame limit of libsystemd.

The deadline is measured on CLOCK_BOOTTIME and includes the approval
and the TPM operation. It may not exceed 60 seconds. The service checks
the peer, connection, session, account generation and key again before
dispatch and before returning the result. Each approval is consumed once.

The service runs one TPM worker at a time. A new request, or an approval
for another request received while the worker is busy, fails with
`Busy`. No request is queued for the TPM. A timeout, cancellation or
loss of the peer invalidates the request and sends SIGKILL to the worker
via its pidfd. If the worker is blocked in the kernel, the slot remains
occupied until exit and cleanup. The event loop continues to dispatch
other connections. The service discards late results and does not retry
a command. A command already submitted to the TPM may have taken effect.

Each worker opens its own TPM connection and derives the object
authorization from the PIN. Only the result is shared with the service.
The fixture uses a separate process to receive software TPM replies and
flush outstanding objects and sessions of that connection.

On shutdown, `manager_stop()` closes the server and cancels all requests.
It returns `-EINPROGRESS` until the worker has exited and cleanup is
complete. The caller must retain the manager and TPM device and dispatch
the event loop until `manager_stop()` returns zero. If the stop deadline
expires, the caller must exit without releasing these objects.

## Accounts

The fixture supplies the UID and a nonzero, independently assigned
64-bit account generation. Both must match the stored account. The
generation is not obtained from the key store. The account manager must
retire it before reassigning the UID. The binding does not detect reuse
of both values. Applications of the same UID share a key namespace.

The service holds an exclusive lock on the private state directory.
Each account has a directory named `uid-<UID>`. Directories have mode
0700 and files have mode 0600. The limit is 256 signing keys and 8 MiB
per account, and 256 MiB in total. The byte limits include temporary
files and unreferenced records. The fixture supplies a 32-byte storage
credential on a separate file descriptor. The credential is not mapped
in the worker. There is no unencrypted store or fallback credential.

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

The service looks up the identifier in the caller's manifest and reads
only the corresponding record. If the identifier is not listed, no
record is read. A temporary failure to read a record returns `NotReady`
and does not prevent use of other keys.

## Updates

The writer creates a temporary file, writes and synchronizes it, checks
its contents, renames it and synchronizes the directory. It installs the
new record first, then replaces the manifest in the same manner. Until
manifest replacement the previous set remains authoritative. A record
left without a manifest entry is not used. After replacement the new
set is visible. A successful reply follows the final directory sync.
On opening an account, the writer verifies the manifest and the PIN
check object before removing unreferenced record files and the temporary
file `.new`. If verification fails, no files are removed.

Initial account creation uses a private staging directory named
`.uid-<UID>`. The account becomes visible when this directory is renamed
to `uid-<UID>`. The writer then synchronizes the parent directory.
On failure and before retrying setup, the writer removes the staging
directory under the store lock. It refuses cleanup if the directory
contains anything other than private, singly linked regular files named
`.new`, `manifest` or the record name of the PIN check object. Setup
never replaces an existing account.

If the result of publication is uncertain, the service returns
`StorageUncertain` and refuses creation and signing for all accounts.
The store must be reopened and verified before use. Restoring an older
consistent copy of the store is not detected.
