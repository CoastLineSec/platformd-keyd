# platformd-keyd

platformd-keyd is a socket-activated system service for TPM2 signing keys.
It checks the caller's login session, maintains a per-user key store
and reports the availability of ES256 signing.

The installed service has no approval agent. Key creation, signing and
account maintenance return `NotReady` for eligible callers. The service
is not suitable for production use.

The Varlink interfaces for [applications](src/key/io.platformd.Key.varlink)
and [account maintenance](src/key/io.platformd.Key.Maintenance.varlink)
are private, unstable and subject to change without notice.

## Requirements

- systemd 263 or newer with logind
- OpenSSL 3.0 or newer
- utf8proc
- TPM2-TSS with ESAPI, SAPI, MU and the device TCTI
- Meson 1.1 or newer and a C11 compiler

## Building

The tests require swtpm, the swtpm TCTI, Python 3, dbus-run-session
and varlinkctl. They use private software TPMs and simulated sessions.
Use `-Dtests=false` to omit the tests.

```sh
meson setup build --werror
meson compile -C build
meson test -C build --print-errorlogs
```

See [platformd-keyd.service(8)](man/platformd-keyd.service.xml),
[platformd-key(1)](man/platformd-key.xml) and the
[key store format](docs/key-store.md). The
[guest tests](test/README.md) require a disposable virtual machine.

## License

LGPL-2.1-or-later. See [LICENSE](LICENSE).
