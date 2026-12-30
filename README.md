# platformd-keyd

platformd-keyd is a socket-activated system service for TPM2 signing keys.
It checks the caller's login session, maintains a per-user key store
and reports the availability of ES256 signing.

The optional Wayland agent supplies a display connection for each
operation. A separate system service displays the request and prompts
for the PIN. The compositor can read input and generate events. The
window does not provide a trusted input path. X11, touch-only input
and screen readers are not supported.
The service is not suitable for production use.

Applications use [libplatformd-key](man/pd_key_create.xml) or the
[Varlink interface](docs/varlink.md). The separate
[maintenance interface](src/key/io.platformd.Key.Maintenance.varlink)
is private.

## Requirements

- libsystemd 263 or newer
- The system bus, systemd-logind and systemd-creds with TPM2 support
- OpenSSL 3.0 or newer (libcrypto)
- utf8proc
- TPM2-TSS with ESAPI, SAPI, MU and the device TCTI
- Meson 1.1 or newer, Ninja, pkg-config and a C11 compiler
- GTK 4 with the Wayland backend for the optional prompt

## Building

The service tests require swtpm, the swtpm TCTI, tpm2-tools, Python 3.11
or newer, dbus-run-session and varlinkctl. They use private software
TPMs and simulated sessions. The setup test requires a user namespace
and unshare when run by an unprivileged user. The library tests use
nm and readelf. The example tests require the openssl command.

The rendering tests also require libwayland-server, wayland-scanner,
wayland-protocols, libxkbcommon, Cairo, xkeyboard-config and a font.
Use `-Dprompt=disabled` to omit the prompt and agent, or
`-Dtests=false` to omit the tests.

```sh
meson setup build --werror
meson compile -C build
meson test -C build --print-errorlogs
```

Use `-Ddaemon=false` to build the client library alone. Its only
library dependency is libsystemd. Use `-Dlibrary=false` to omit it.
The [examples](docs/developer-guide.md) are built by default when
both components are enabled. Use `-Dexamples=disabled` to omit them.
See [Packaging](docs/packaging.md) for the installed files.

No units are enabled at build time. See
[platformd-keyd-setup(8)](man/platformd-keyd-setup.xml),
[platformd-keyd.service(8)](man/platformd-keyd.service.xml),
[platformd-key(1)](man/platformd-key.xml), the
[key store format](docs/key-store.md) and the
[prompt protocol](docs/prompt.md). The
[guest tests](test/README.md) require a disposable virtual machine.

## License

LGPL-2.1-or-later. See [LICENSE](LICENSE).
