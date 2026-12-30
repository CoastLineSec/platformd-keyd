# Packaging

The service and libplatformd-key may be built separately. Both require
libsystemd 263 or newer. Use `--prefix=/usr` for a system installation.
Manual pages require xsltproc and the DocBook XSL stylesheets. Use
`-Dman=enabled` to require them.

## Client library

With `-Ddaemon=false`, the build installs `libplatformd-key.so.0.1.0`,
the symbolic links `libplatformd-key.so.0` and `libplatformd-key.so`,
`include/platformd/key.h`, `libplatformd-key.pc` and the section 3
manual pages. The SONAME is `libplatformd-key.so.0`. The public symbols
are versioned `LIBPLATFORMD_KEY_0.1.0`. The library does not require GTK,
OpenSSL or TPM2-TSS. The tests use Python 3, pkg-config, nm and readelf.

`-Dexamples=enabled` builds the example client with libcrypto and
installs `key-example.c`, `key-example.py` and `key-server.py` under
`share/doc/platformd-keyd/examples`. The compiled client is not installed.
The server requires Python 3 and the openssl command.

## Service

With `-Dlibrary=false`, the build omits the library and examples.
The service requires the system bus, logind, libcrypto, utf8proc and
TPM2-TSS. The build requires ESAPI, SAPI, MU and the device TCTI.
The unit specifies `SupplementaryGroups=tss` for device access. The
`tss` group must exist. The package does not create it.

Install `libexec/platformd-keyd`, `bin/platformd-key` and
`bin/platformd-keyd-setup` with the system units, sysusers configuration,
Varlink interface descriptions and section 1 and 8 manual pages. Setup
requires systemd-creds with TPM2 support. Install the credential transport
`libtss2-tcti-platformd-keyd.so.0` in the dynamic linker's search path.

`-Dprompt=enabled` requires GTK 4 with Wayland support. It adds
`libexec/platformd-key-agent`, `libexec/platformd-key-prompt`, their
system and user units and the sysusers file for the prompt account. Set
`-Dprompt=disabled` to omit them. Without a presenter the service
refuses operations that require approval.

The build neither provisions the TPM nor enables units. Create the
system accounts with systemd-sysusers. Run
[platformd-keyd-setup(8)](../man/platformd-keyd-setup.xml) before
enabling the sockets. See
[platformd-keyd.service(8)](../man/platformd-keyd.service.xml) for
socket and user service activation.
