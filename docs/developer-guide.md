# Application signing keys

## Calling the service

Link C applications with `libplatformd-key` and include
`<platformd/key.h>`. Other clients may use the
[application interface](../src/key/io.platformd.Key.varlink) on
`/run/platformd-keyd/io.platformd.Key`. The maintenance socket is not
part of the application interface. See the [wire format and
compatibility rules](varlink.md).

Each call uses a separate connection. Check the peer before sending
application data. For a socket activated by the system manager,
`SO_PEERCRED` identifies PID 1. The library and the
[Python example](../examples/key-example.py) check the listener and the
sender of the first reply. The latter must run as `platformd-keyd`.

1. Query `pd_key_get_availability()` for `create` or `sign`. This does
   not prompt, test a PIN or check a key ID. The result is advisory.
   Only start an operation on an explicit request.
2. Call `pd_key_create()` with a short label. Keep the 32-byte key ID
   and the DER SubjectPublicKeyInfo returned with it. The label is
   displayed to the user. It does not identify an application.
3. Call `pd_key_sign()` with the key ID and up to 65536 bytes of data.
   A new approval is required for each signature, including a signature
   over unchanged data. No application supplies a PIN.
4. Free the public key and signature buffers with `free()`.

The synchronous calls return zero on success and a negative errno on
failure. For an event loop use the corresponding `_async` functions
with an `sd_event` object. The initial service account lookup is
synchronous. Copy any result needed after the request is released.
Use `pd_key_request_cancel()` to cancel a pending operation
and `pd_key_request_unref()` to release the request.

| Result | Handling |
| --- | --- |
| `PD_KEY_SETUP_REQUIRED` | Check machine setup and PIN enrollment. |
| `PD_KEY_UNAVAILABLE`, `-EAGAIN` | Check the session, agent and TPM. This includes TPM lockout. |
| `PD_KEY_UNKNOWN` | No determination was possible. This is not approval. |
| `-EACCES`, `-ECANCELED` | The request was refused or cancelled. Stop. |
| `-ENOKEY` | The key is unavailable. Use another registration or recover the account. |
| `-EBUSY` | Another operation is in progress or a limit was reached. |
| Timeout, disconnect or uncertain storage | Discard the challenge. Check the inventory before creating another key. |

Do not retry automatically. A missing reply does not establish that
a command had no effect. In particular, a key may already have been
created. The application cannot distinguish a TPM lockout from all
other causes of unavailability.

## Registration and verification

Authorize registration separately from sign-in. Bind the public key
and its key ID to the authenticated account. Use a different key for
each service and account. A key ID selects a key. It is not a secret
or an authorization. Other processes of the same UID may request use
of the same key. Do not put account secrets in a label.

Issue a random challenge for one operation. Bind it to the server,
account and purpose. Store the exact bytes and an expiration time on
the server. Consume the challenge once, including on failure. Check
the registered key, purpose, expiry and signature on the server. Do
not accept a message supplied by the client in place of the challenge.

The signature covers these bytes, in order:

1. The ASCII string `io.platformd.Key.Sign.v1` with one terminating NUL.
2. The 32 bytes of the registered key ID.
3. The length of the data as an unsigned 32-bit big-endian integer.
4. The data, without padding or termination.

Verify the DER ECDSA signature with the registered P-256 public key
and SHA-256 over this sequence. Do not hash the Base64 representation.
`pd_key_signed_data()` constructs the sequence without contacting
the service. The [example server](../examples/key-server.py) constructs
it independently and verifies it with OpenSSL.

A valid signature proves use of the corresponding private key. It
does not prove to the server that the key resides in a TPM, that a
particular application requested it or that the signer entered a PIN.
Attestation is separate. The [prompt](prompt.md) does not establish
a trusted path through the compositor.

## Loopback example

The examples require OpenSSL 3 and Python 3. The C example also
uses libcrypto to display the public key fingerprint. To build it
against the installed library:

```sh
cc -o key-example examples/key-example.c $(pkg-config --cflags --libs libplatformd-key libcrypto)
```

Run the server with a disposable account name. It listens only on
127.0.0.1 and prints its port. It holds one registration in memory
until it exits.

```sh
python3 -I examples/key-server.py local
```

In another terminal set `port` to the number printed by the server.
Register a key. Compare the public key fingerprints in both terminals
before entering `yes` at the server. Sign in with the same account.

```sh
./key-example "$port" local register
./key-example "$port" local login
```

The Python client uses the standard library and Varlink. To exercise
registration again, start a fresh server and use its new port.

```sh
python3 -I examples/key-example.py "$port" local register
python3 -I examples/key-example.py "$port" local login
```

The example uses one connection per operation. The login challenge
consists of newline-terminated lines containing `platformd-key-example`,
`127.0.0.1:PORT`, the account and `login`, followed by an unsigned
64-bit big-endian expiration time in seconds since the Epoch and
32 random bytes. The server accepts one response within 90 seconds.
The loopback transport does not authenticate its peer. Use an
authenticated, encrypted transport for a remote service.

## Removal and recovery

Allow several independent registrations per account. Enroll a second
device or establish a recovery method before relying on one key.
Register and test a replacement before revoking the old registration.
Removing a key with `platformd-key remove` does not revoke the public
key on the server. A PIN change does not invalidate an old copy of
the wrapped key used with the old PIN on the same TPM.

The private key cannot be recovered from the public key. Loss of the
TPM, the wrapped key or its storage credential can make a registration
unusable. Neither a new machine nor a new PIN restores it.

## Testing

With the service, library, examples and tests enabled, run:

```sh
meson test -C build example-server examples --print-errorlogs
```

These tests use loopback, a private software TPM and simulated
approval. They do not use a running service. To exercise the installed
service and prompt without hardware, use a disposable
[virtual machine](../test/README.md#machine-setup-and-application-sign-in)
with a software TPM connected through the guest kernel resource manager.
Run `provision` and `samples` in the same boot.
