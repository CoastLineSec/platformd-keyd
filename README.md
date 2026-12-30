# platformd-keyd

platformd-keyd creates an ES256 key and signs application messages.
Key creation and each signing operation require separate approval.

platformd-keyd is a test fixture and is not suitable for production use.
Only software TPMs are supported, so keys are not protected by hardware.
The [Varlink interface](src/key/io.platformd.Key.varlink) is private,
unstable and subject to change without notice.

## Requirements

- libsystemd 263 or newer and varlinkctl
- OpenSSL 3.0 or newer
- utf8proc
- TPM2-TSS with ESAPI, SAPI, MU and the swtpm TCTI
- swtpm with TPM 2.0 support
- Meson 1.1 or newer and a C11 compiler

## Building

The tests supply the PIN and simulate the approval prompt and login
sessions. One key is kept in memory. No service is installed.

```sh
meson setup build --werror
meson compile -C build
meson test -C build --print-errorlogs
```

## License

LGPL-2.1-or-later. See [LICENSE](LICENSE).
