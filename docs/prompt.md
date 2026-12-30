# Wayland PIN prompt

## Session agent

The user service `platformd-key-agent.service` runs with
`graphical-session.target`. It connects to `/run/platformd-keyd/agent`.
The service takes the PID, UID and pidfd from the connection. The
[session restrictions](key-store.md) apply. An agent started by the
user manager without a login session requires exactly one eligible
session. Only one agent may register per session.

For each request the agent receives a 32-bit version number and one
end of a private socket pair. It connects to `WAYLAND_DISPLAY` and
returns the version and the connected socket over the socket pair.
It closes both descriptors. The agent receives neither the operation
nor its result. It reconnects after loss of the service or session.

The display must be a UNIX stream socket directly below
`/run/user/UID/`. The peer must belong to the same user and resolve
to the same eligible session. These checks exclude an unrelated user,
not a different compositor running as the same user. A program that
controls the compositor or substitutes a display connection can read
input and generate events. Another window can imitate the prompt.
There is no trusted input path. X11 is not supported.

## Prompt activation

`platformd-key-prompt.socket` accepts connections from
`platformd-keyd` on `/run/platformd-keyd/prompt`. Each connection
starts a separate instance of `platformd-key-prompt@.service` as
`platformd-key-prompt`. The connected socket is standard input,
open for reading and writing. The prompt checks the peer UID against
`platformd-keyd`. The service checks the sender UID of each reply
with `SCM_CREDENTIALS`. The listening socket belongs to the service
manager, not to the process that sends the replies.

To substitute a different prompt, override the command in
`/etc/systemd/system/platformd-key-prompt@.service.d/override.conf`:

```ini
[Service]
ExecStart=
ExecStart=/usr/local/libexec/key-prompt
```

The replacement runs under the same account and restrictions. It must
use the supplied display connection. There is no registration method
for prompt programs.

## Protocol

This is a private, local protocol. Version 1 uses UNIX
`SOCK_SEQPACKET` sockets, native byte order and one packet per
message. File descriptors are passed with `SCM_RIGHTS`. Unexpected
descriptors, truncated packets and unknown versions are rejected.
The [structures](../src/key/prompt.h) have fixed sizes. All integers
are unsigned. Strings are NUL-terminated and padded with zeroes.
Reserved bytes are zero.

1. The service sends a 560-byte request and one Wayland connection.
   The first four 32-bit fields are version, action, UID and a flag
   indicating a damaged key. Three 64-bit fields follow: the absolute
   approval deadline in microseconds on `CLOCK_BOOTTIME`, the number
   of keys (UINT64_MAX if unknown) and the data length in bytes.
   Five 32-byte fields contain the nonce, commitment, key ID, SHA-256
   digest of the application data and SHA-256 fingerprint of the DER
   public key. The remaining fields are the account name (257 bytes),
   key label (97 bytes) and six reserved bytes.
2. The prompt opens the supplied display with `WAYLAND_SOCKET` and
   sends the 32-bit version. Failure before this reply is reported as
   `NotReady`.
3. The prompt sends one 136-byte decision: the 32-bit version, the
   nonce and commitment copied from the request, one byte for the
   decision (0 to cancel, 1 to approve), the current and new PIN
   (33 bytes each) and one reserved byte. Unused fields are zero.
   A new PIN must be entered twice and compared before submission.
   Only the first entry is sent. Each PIN consists of 8 to 32 ASCII
   digits.
4. After approval the prompt keeps the socket open. The service sends
   a 72-byte result: the 32-bit version, a 32-bit status, the nonce
   and the commitment. Status 0 indicates success, 1 an incorrect
   PIN, 2 a TPM lockout and 3 another failure. For a PIN change,
   status 4 precedes the final result and starts a processing timeout
   of 10 minutes. It does not extend the approval deadline.

| Action | Operation | PIN fields |
| --- | --- | --- |
| 0 | Sign data | Current |
| 1 | Create key | Current |
| 2 | Show account status | None |
| 3 | Set PIN | New |
| 4 | Change PIN | Current and new |
| 5 | List keys | None |
| 6 | Remove key | None |
| 7 | Reset account | None |

The action selects fixed, translatable text. Application identity is
unverified. Labels are plain text. Signing shows the data length and
digest, not an interpretation of the data. The fingerprint is
abbreviated to 12 bytes. A damaged key is identified by its ID.
Removal and reset require explicit confirmation.

The commitment binds the decision to one request. A late, repeated
or mismatched decision cannot authorize another operation. Closing
the window cancels the request. Loss of the requester, agent, prompt
or session, a [lock reported by logind](key-store.md#requests) or
preparation for sleep cancels pending work.
The agent remains registered while the session is locked. The service
checks eligibility for each operation. If the service is unavailable,
the agent retries after one second, doubling the interval up to one
minute.
The prompt exits on channel loss or timeout. After a final result it
displays the result briefly and exits. A retry requires a new request.

## Input

The prompt processes individual key events. It keeps PINs in locked
memory and erases them after submission or cancellation. GTK receives
a mask rather than an editable PIN string. There is no clipboard or
reveal operation. Individual key events may remain in toolkit or
display buffers. These buffers are not erased by the prompt. The
process handles one operation and exits.

Tab moves through the PIN fields in order, then to Cancel and the
action button. Shift+Tab reverses the order. Both wrap around.
The window supplies accessible names.
The service has no connection to the session accessibility bus.
Screen readers and touch-only input are not supported.
