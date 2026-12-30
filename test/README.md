# Guest tests

Use a disposable QEMU guest with a fresh swtpm 2.0 device, no device
passthrough and no shared host directories. The guest must use systemd
and expose the emulated resource manager at `/dev/tpmrm0`. The tests
install the build in the guest. Discard the guest and the TPM state
afterwards.

Use a local login on a seat with an active screen locker and
administrative access through sudo. Use an `/etc/passwd` account
except for the `homed` phase. In addition to the build dependencies,
install tpm2-tools, the TPM udev rules, util-linux and OpenSSL.
The `tss` group must have access to the resource
manager. Use the distribution Meson and Ninja packages so that the
privileged installation command can locate them.

Except for the setup tests below, provision a nonempty lockout
authorization in the guest fixture. Set
the maximum failure count to 3 and both recovery intervals to 1000 s.
Except for `missing-parent`, the storage parent at `0x81000001` must be
a restricted ECC P-256 or RSA-2048 decryption key with SHA-256 and
AES-128-CFB. RSA requires the default exponent, encoded as zero.
Only the setup tests set the lockout authorization. No test changes
the retry limits.

Run the tests in separate guests for each storage parent. Both
`guest.py` and `guest-prompt.py` accept `--parent ecc` and `--parent rsa`
to check the existing parent type before installation. Omit this
option for `missing-parent`.

Build with tests enabled. Run the following commands as the login user.
The root-owned marker authorizes testing for one boot.

```sh
meson setup build --prefix=/usr --werror
meson compile -C build
meson compile -C build test-keyd-vm
sudo install -m0444 /etc/machine-id /run/platformd-keyd-test
python3 -I test/guest.py --disposable setup
```

This checks socket activation, the service sandbox and refusal without
a presenter. A temporary unit override runs a separate test executable
with automatic approval and a fixed PIN. It enrolls the account, creates
a key and verifies a signature with OpenSSL. Unlock the session after
the lock test. The stop test holds a worker until the service stops.

Reboot the guest without replacing its TPM state. Log in to the same
account. The resume test verifies a second signature with the original
public key. It substitutes a different user name in the service mount
namespace and checks refusal. It also checks service startup without
the storage credential.

```sh
sudo install -m0444 /etc/machine-id /run/platformd-keyd-test
python3 -I test/guest.py --disposable resume
sudo -v
python3 -I test/guest.py --disposable sleep
```

The sleep test suspends the guest during approval. Wake it from the VM
console after at least one second. Unlock the session if it is locked.

Run the following phases in three additional fresh guests, each with
its own build and authorization marker, in place of `setup`:

* `homed`: Log in with an account created by `homectl create` without
  a UUID. List `files` before `systemd` on the `passwd:` line of
  `/etc/nsswitch.conf`. The test reads the user record on the system
  bus as the service user, enrolls the account and verifies a signature.
  It substitutes a different user name for the same UID in the service
  mount namespace. Account lookup and signing must fail. Signing must
  succeed again after the original name is restored.
* `locked`: Supply an emulated TPM already in dictionary attack
  lockout. Enrollment must fail before presentation.
* `missing-parent`: Supply an emulated TPM without the storage parent.
  Disable automatic parent provisioning in the guest image before boot.
  The service must not create the parent.

The `locked` and `missing-parent` phases use a host-encrypted test
credential so that service startup does not depend on the missing or
locked TPM object.

## PIN prompt

Use a fresh guest with the same TPM and administrative access as for
`setup`. Log in on a local virtual console as the only user on the seat.
Do not start a graphical session or a screen locker. The guest must
support suspend and wakeup by an RTC alarm on `rtc0`.

Build with GTK 4, the Wayland client and server libraries, wayland-scanner,
wayland-protocols, libxkbcommon and Cairo. The tests use the installed
service, session agent and prompt. A private Wayland compositor runs as
the login user. It receives synthetic key events on a pipe. No desktop
environment or input device is required.

```sh
meson setup build --prefix=/usr --werror -Dprompt=enabled
meson compile -C build
sudo install -m0444 /etc/machine-id /run/platformd-keyd-test
python3 -I test/guest-prompt.py --disposable prompt
python3 -I test/guest-prompt.py --disposable prompt-sleep
```

The first phase enrolls a PIN, creates a key, verifies signatures with
OpenSSL and checks rejection of an incorrect PIN. It changes the PIN
and checks cancellation, concurrent requests, the session lock hint,
requester exit and loss of the agent and prompt. The test PIN is not
saved.

Run the second phase in the same boot. It sets an RTC alarm, suspends
the guest during PIN entry and checks cancellation and availability
after resume. Neither phase requires interaction.

## Machine setup and application sign-in

Use a fresh guest as for the PIN prompt, but leave the lockout
authorization unset. The tests require a local console login, an
unlocked TPM with the storage parent and retry limits above, a C
compiler, pkg-config, the OpenSSL headers and Python 3. Suspend and
RTC wakeup are not required. Use a guest with noninteractive sudo.
Do not reuse the guest or the emulated TPM. The test sets a random
lockout authorization and does not retain it.

Run both phases in the same boot:

```sh
meson setup build --prefix=/usr --libdir=lib --werror -Dprompt=enabled -Dexamples=enabled
meson compile -C build
sudo install -m0444 /etc/machine-id /run/platformd-keyd-test
python3 -I test/guest-prompt.py --disposable provision
python3 -I test/guest-prompt.py --disposable samples
```

`provision` starts the agent without a credential and checks that
no unit fails. It checks refusal without a lockout authorization,
interrupts setup before publication and repeats setup. Neither file
may be replaced on a subsequent invocation.

`samples` enrolls a PIN and builds the C example against the installed
library. The C and Python clients each register a key and sign in
to a separate loopback server. Both use the installed service and
prompt. The compositor supplies the input.

In another fresh guest, run `orphan` instead of `provision` and
`samples`. It checks that setup refuses to generate a credential
when a state directory already exists.
