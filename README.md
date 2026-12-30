# platformd-keyd

platformd-keyd creates ES256 keys and signs application messages.
Key creation and each signing operation require separate approval.

platformd-keyd is a test fixture and is not suitable for production use.
Only software TPMs are supported, so keys are not protected by hardware.
The Varlink interfaces for [applications](src/key/io.platformd.Key.varlink)
and [account maintenance](src/key/io.platformd.Key.Maintenance.varlink)
are private, unstable and subject to change without notice.

## Requirements

- libsystemd 263 or newer and varlinkctl
- OpenSSL 3.0 or newer
- utf8proc
- TPM2-TSS with ESAPI, SAPI, MU and the swtpm TCTI
- swtpm with TPM 2.0 support
- Meson 1.1 or newer, a C11 compiler and Python 3

## Building

The tests supply PINs and the storage credential, simulate login
sessions and approval, and use a private [key store](docs/key-store.md).
No service is installed.

```sh
meson setup build --werror
meson compile -C build
meson test -C build --print-errorlogs
```

## License

LGPL-2.1-or-later. See [LICENSE](LICENSE).
