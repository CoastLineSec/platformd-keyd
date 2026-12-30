# Application interface

## Discovery

Connect a UNIX stream socket to `/run/platformd-keyd/io.platformd.Key`.
Use one connection per operation. Each Varlink message is a UTF-8 JSON
object followed by a single NUL byte. Do not send file descriptors or
request streaming replies.

Check the peer UID against the system account `platformd-keyd`. For
socket activation the listener may instead be PID 1 with UID 0. Enable
`SO_PASSCRED` before sending `org.varlink.service.GetInfo`. Check the
sender of the first reply with `SCM_CREDENTIALS`. Require the UID of
`platformd-keyd` and a positive PID. Do not send application data until
this check succeeds. See the [Python client](../examples/key-example.py).

The interface name `io.platformd.Key` denotes version 1. The `version`
field of `GetInfo` identifies the package release, not the protocol.
Use `org.varlink.service.GetInterfaceDescription` with the parameter
`{"interface":"io.platformd.Key"}` to retrieve the
[interface description](../src/key/io.platformd.Key.varlink).

## Methods

The service derives the user and session from the connection. None of
the methods accepts a user name, UID, session, PIN or application
identity. Binary fields use canonical padded Base64 without whitespace.

| Method | Input | Output |
| --- | --- | --- |
| `GetAvailability` | `operation`, `algorithm`, `protection` | `state` |
| `CreateKey` | `algorithm`, `protection`, `label` | `keyId`, `publicKey`, `algorithm`, `protection` |
| `Sign` | `keyId`, `data` | `signature` |

The supported profile is `ES256` with `tpm-pin`. For example:

```json
{"method":"io.platformd.Key.GetAvailability","parameters":{"operation":"sign","algorithm":"ES256","protection":"tpm-pin"}}
```

The operation is `create` or `sign`. The result is `ready`,
`setupRequired`, `unavailable` or `unknown`. This query does not
prompt, identify a key or reserve the service.

Creation and signing require a new approval for every call. Retain
the returned 32-byte key ID and DER SubjectPublicKeyInfo together.
There is no application key inventory or public key lookup. The ID is
scoped to the account, not to the application. The signing input is
limited to 65536 bytes. The server verifies a DER ECDSA signature over
the [versioned message](developer-guide.md#registration-and-verification),
not over the input alone.

Close the connection to cancel a pending request. Discard late replies.
A missing reply does not establish that key creation had no effect.
Do not retry automatically.

## Compatibility

Methods and optional fields may be added. Existing method and field
names, types, required parameters, defaults, meanings and binary
encodings do not change within this interface. Do not send parameters
that are not advertised. Ignore additional reply fields. A new
mandatory field or an incompatible operation requires a different
method or interface. The signature domain and message encoding are
fixed for `Sign`. A different encoding requires a separate domain.

Errors may be added. Treat unknown errors, malformed replies and
unrecognized states as failures, not as approval. Invalid fields may
be rejected with `org.varlink.service.InvalidParameter` before method
dispatch. Unsupported profiles and invalid values may return
`io.platformd.Key.Unsupported`. Only `io.platformd.Key.KeyUnavailable`
is final for a key identifier. `NotReady` includes TPM lockout.
`StorageUncertain` requires checking the store before further writes.
See the [developer guide](developer-guide.md) for recovery.

The maintenance socket and the [prompt protocol](prompt.md) are
private and are not covered by these rules.
