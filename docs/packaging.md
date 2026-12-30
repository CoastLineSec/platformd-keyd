# Packaging

The service and libplatformd-key may be built separately. Both require
libsystemd 263 or newer. Use `--prefix=/usr` for a system installation.
Manual pages require xsltproc and the DocBook XSL stylesheets. Use
`-Dman=enabled` to require them.

## Client library

With `-Ddaemon=false`, the build installs libplatformd-key.so.0,
the unversioned linker name, `platformd/key.h`, `libplatformd-key.pc`
and the section 3 manual pages. The library does not require GTK,
OpenSSL or TPM2-TSS. The tests use Python 3, pkg-config, nm and readelf.

`-Dexamples=enabled` builds the example client with libcrypto and
installs the C and Python sources under `share/doc/platformd-keyd/examples`.
The server requires Python 3 and the OpenSSL command line tools.
No example server is started or installed as a service.

## Service

With `-Dlibrary=false`, the build omits the library and examples.
The service uses logind, TPM2-TSS, OpenSSL and utf8proc. Install the
system units, sysusers configuration, Varlink interface descriptions,
`platformd-keyd`, `platformd-key`, `platformd-keyd-setup` and the
section 1 and 8 manual pages together. The setup command invokes
systemd-creds. Install `libtss2-tcti-platformd-keyd.so.0` in the
dynamic linker's search path with the setup command.

`-Dprompt=enabled` requires GTK 4 with Wayland support. It adds the
session agent, prompt, their units and the prompt account. Set
`-Dprompt=disabled` to omit them. Without a presenter the service
refuses operations that require approval.

The build neither provisions the TPM nor enables units. Create the
system accounts with systemd-sysusers. Run
[platformd-keyd-setup(8)](../man/platformd-keyd-setup.xml) before
enabling the sockets. See
[platformd-keyd.service(8)](../man/platformd-keyd.service.xml) for
socket and user service activation.
