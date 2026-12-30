# platformd-keyd

platformd-keyd creates an ES256 key in a software TPM and signs application
messages. Each operation requires a separate approval. The client receives
a key identifier and a public key, or a signature.

The [Varlink interface](src/key/io.platformd.Key.varlink) is private to
the test fixture. The fixture provides the PIN, presenter and login
sessions. It retains one key in memory. No service is installed.

## Requirements

- libsystemd 263 or newer and varlinkctl
- OpenSSL 3.0 or newer
- utf8proc
- TPM2-TSS with ESAPI, SAPI, MU and the swtpm TCTI
- swtpm with TPM 2.0 support
- Meson 1.1 or newer and a C11 compiler

## Building

```sh
meson setup build --werror
meson compile -C build
meson test -C build --print-errorlogs
```

## License

LGPL-2.1-or-later. See [LICENSE](LICENSE).
