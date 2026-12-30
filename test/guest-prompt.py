# SPDX-License-Identifier: LGPL-2.1-or-later

import argparse
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import select
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest import (ADMIN, ADMISSION, CREATE, CREDENTIAL, DROP_IN, FIXTURE, KEY, SOCKETS, STATE,
                   TPM, UNIT, call, check_empty, guard, install_build, receive, run, send, setup,
                   start, systemctl, verify, write)

AGENT = 'platformd-key-agent.service'
GRAPHICAL = 'platformd-keyd-test-session.service'
PROMPT = 'platformd-key-prompt'
RECEIPT = Path('/run/platformd-keyd-test-prompt')
SETUP = '/usr/bin/platformd-keyd-setup'
EXAMPLES = Path('/usr/share/doc/platformd-keyd/examples')


def userctl(*args):
    return run('systemctl', '--user', *args)


def wait_available(state):
    for _ in range(30):
        time.sleep(0.2)
        reply = call(KEY, 'GetAvailability', operation='create', algorithm='ES256', protection='tpm-pin')
        if reply == {'parameters': {'state': state}}:
            return
    raise AssertionError(reply)


def wait_event(display, event):
    assert select.select([display.stdout], [], [], 12)[0], event
    assert display.stdout.readline(32) == event + b'\n', event


@contextmanager
def compositor(build):
    name = 'wayland-keyd-' + secrets.token_hex(8)
    with subprocess.Popen([build / 'test/wayland/test-compositor', name],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as display:
        try:
            wait_event(display, b'ready')
            userctl('daemon-reload')
            userctl('set-environment', 'WAYLAND_DISPLAY=' + name)
            try:
                run('systemd-run', '--user', '--quiet', '--collect', '--unit=' + GRAPHICAL,
                    '--property=BindsTo=graphical-session.target', 'sleep', '300')
                try:
                    userctl('start', AGENT)
                    yield display
                finally:
                    userctl('stop', AGENT, GRAPHICAL)
            finally:
                userctl('unset-environment', 'WAYLAND_DISPLAY')
        finally:
            display.stdin.close()
            try:
                display.wait(timeout=5)
            except subprocess.TimeoutExpired:
                display.kill()
                raise


def window(display, pin=True):
    wait_event(display, b'open')
    for _ in range(30):
        units = systemctl('list-units', '--state=running', '--no-legend', '--plain', PROMPT + '@*.service')
        if len(units.splitlines()) == 1:
            break
        time.sleep(0.1)
    else:
        raise AssertionError('Expected one prompt instance')
    unit = units.split()[0]
    assert unit.startswith(PROMPT + '@') and unit.endswith('.service')
    pid = int(run('systemctl', 'show', unit, '--property=MainPID', '--value'))
    assert pid > 1
    uid = pwd.getpwnam(PROMPT).pw_uid
    assert uid not in (0, os.getuid(), pwd.getpwnam('platformd-keyd').pw_uid)
    status = run('cat', f'/proc/{pid}/status', root=True)
    fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
    assert set(fields['Uid'].split()) == {str(uid)}
    assert fields['NoNewPrivs'].strip() == '1'
    if pin:
        assert int(fields['VmLck'].split()[0]) > 0
    return unit


def interact(display, interface, method, args, input_keys, *, error=None, parallel=False):
    with send(interface, method, args) as sock:
        window(display, pin=method != 'GetState')
        if parallel:
            assert call(KEY, 'CreateKey', **CREATE).get('error') == KEY + '.Busy'
        display.stdin.write(input_keys + b'\n')
        reply = receive(sock)
        wait_event(display, b'closed')
        if error:
            assert reply.get('error') == interface + '.' + error and 'parameters' not in reply, method
            return None
        assert 'error' not in reply, (method, reply.get('error'))
        return reply.get('parameters', {})


def sign(display, key, pin, **kwargs):
    data = os.urandom(32)
    args = dict(keyId=key['keyId'], data=base64.b64encode(data).decode())
    result = interact(display, KEY, 'Sign', args, pin + b'\r', **kwargs)
    if result is not None:
        verify(key, data, {'parameters': result})


def set_locked(locked):
    run('busctl', '--system', 'call', 'org.freedesktop.login1', '/org/freedesktop/login1/session/self',
        'org.freedesktop.login1.Session', 'SetLockedHint', 'b', 'true' if locked else 'false')
    assert run('loginctl', 'show-session', 'auto', '-p', 'LockedHint', '--value') == ('yes' if locked else 'no')


def suspend():
    alarm = '/sys/class/rtc/rtc0/wakealarm'
    assert not run('cat', alarm, root=True)
    run('rtcwake', '--mode', 'no', '--seconds', '8', root=True)
    try:
        assert int(run('cat', alarm, root=True)) > time.time()
        before = time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()
        systemctl('suspend')
        for _ in range(100):
            if time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic() > before + 0.5:
                return
            time.sleep(0.1)
        raise AssertionError('The guest did not suspend')
    finally:
        run('rtcwake', '--mode', 'disable', root=True)


def interrupt(display, action):
    with send(ADMIN, 'ChangePIN', {}) as sock:
        unit = window(display)
        display.stdin.write(b'?12\n')
        wait_event(display, b'changed')
        try:
            if action == 'lock':
                set_locked(True)
            elif action == 'sleep':
                suspend()
            elif action == 'agent':
                userctl('kill', '--signal=SIGKILL', '--kill-whom=main', AGENT)
            elif action == 'prompt':
                systemctl('kill', '--signal=SIGKILL', '--kill-whom=main', unit)
            else:
                raise AssertionError(action)
            reply = receive(sock)
            assert reply.get('error') == ADMIN + '.Cancelled' and 'parameters' not in reply, action
            wait_event(display, b'closed')
            if action == 'lock':
                wait_available('unavailable')
        finally:
            if action == 'lock':
                set_locked(False)
            elif action == 'agent':
                userctl('restart', AGENT)
    wait_available('ready')


def exercise(display):
    pin, replacement, wrong = (f'{n:012}'.encode() for n in secrets.SystemRandom().sample(range(10**12), 3))
    wait_available('setupRequired')
    interact(display, ADMIN, 'Enroll', {}, pin + b'\t' + pin + b'\r')
    wait_available('ready')
    key = interact(display, KEY, 'CreateKey', CREATE, pin + b'\r')
    sign(display, key, pin)
    sign(display, key, wrong, error='Denied')
    interact(display, ADMIN, 'ChangePIN', {}, pin + b'\t' + replacement + b'\t' + replacement + b'\r')
    sign(display, key, replacement, parallel=True)
    interact(display, KEY, 'CreateKey', CREATE, b'12!', error='Cancelled')
    interrupt(display, 'lock')
    with subprocess.Popen(['platformd-key', 'change-pin']) as client:
        try:
            window(display)
            display.stdin.write(b'?12\n')
            wait_event(display, b'changed')
        finally:
            client.kill()
            client.wait(timeout=5)
        wait_event(display, b'closed')
    interrupt(display, 'agent')
    interrupt(display, 'prompt')
    sign(display, key, replacement)


def check_setup(option, expected):
    result = subprocess.run(['sudo', '-n', '--', SETUP, option], capture_output=True, text=True, timeout=45)
    assert result.returncode == expected, (option, result.returncode, result.stdout, result.stderr)
    return result.stdout


def installed_state():
    return (run('stat', '-c', '%i %a %u', ADMISSION, CREDENTIAL, root=True),
            run('sha256sum', ADMISSION, CREDENTIAL, root=True))


def provision(build, orphan):
    check_empty()
    for path in ('/etc/platformd-keyd', '/etc/.platformd-keyd-setup', SETUP):
        run('test', '!', '-e', path, root=True)
        run('test', '!', '-L', path, root=True)
    props = run('tpm2_getcap', '-T', TPM, 'properties-variable', root=True)
    assert re.search(r'lockoutAuthSet:\s+0\b', props)
    assert re.search(r'inLockout:\s+0\b', props)
    for name, expected in [('MAX_AUTH_FAIL', 3), ('LOCKOUT_INTERVAL', 1000), ('LOCKOUT_RECOVERY', 1000)]:
        assert int(re.search(rf'^TPM2_PT_{name}:\s+(\S+)', props, re.M)[1], 0) == expected
    assert '0x81000001' in run('tpm2_getcap', '-T', TPM, 'handles-persistent', root=True)
    install_build(build)
    systemctl('daemon-reload')
    sockets = (*SOCKETS, 'platformd-keyd-agent.socket')
    systemctl('start', *sockets)
    with compositor(build):
        time.sleep(4)
        assert userctl('is-active', AGENT) == 'active'
        for unit in (*sockets, UNIT):
            assert run('systemctl', 'show', unit, '-p', 'ActiveState', '--value') == 'inactive'
        assert not systemctl('list-units', '--failed', '--no-legend', 'platformd-key*')
    for option in ('--check', '--confirm-lockout'):
        assert 'Lockout authorization: failed' in check_setup(option, 2)
        run('test', '!', '-e', '/etc/platformd-keyd', root=True)
        run('test', '!', '-e', STATE, root=True)

    secret = secrets.token_urlsafe(24).encode()
    run('tpm2_changeauth', '-T', TPM, '-c', 'lockout', 'file:-', root=True, data=secret)
    assert 'Lockout authorization: OK' in check_setup('--check', 2)
    if orphan:
        run('mkdir', '-m0700', STATE, root=True)
        write(STATE + '/marker', 'existing\n')
        check_setup('--confirm-lockout', 2)
        run('test', '!', '-e', '/etc/platformd-keyd', root=True)
        assert run('cat', STATE + '/marker', root=True) == 'existing'
        return

    # Stop setup between writing the admission record and publishing the directory.
    run('python3', '-I', '-B', '-c', '''
import os, signal, subprocess, sys, time
child = subprocess.Popen([sys.argv[1], '--confirm-lockout'], start_new_session=True)
try:
    until = time.monotonic() + 30
    while not os.path.exists('/etc/.platformd-keyd-setup/admission'):
        assert child.poll() is None and time.monotonic() < until
finally:
    if child.poll() is None:
        os.killpg(child.pid, signal.SIGKILL)
    assert child.wait(timeout=10) == -signal.SIGKILL
''', SETUP, root=True)
    run('test', '!', '-e', '/etc/platformd-keyd', root=True)
    check_setup('--confirm-lockout', 0)
    before = installed_state()
    check_setup('--check', 0)
    check_setup('--confirm-lockout', 0)
    assert installed_state() == before
    run('test', '!', '-e', '/etc/.platformd-keyd-setup', root=True)
    run('test', '!', '-e', STATE, root=True)


def sample(display, command, pin):
    account = 'local-' + secrets.token_hex(4)
    with subprocess.Popen([sys.executable, '-I', '-B', EXAMPLES / 'key-server.py', account],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
        try:
            assert select.select([server.stdout], [], [], 5)[0]
            port = str(int(server.stdout.readline()))
            for verb, output in [('register', b'Registered.\n'), ('login', b'Signed in.\n')]:
                with subprocess.Popen([*command, port, account, verb], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as client:
                    try:
                        window(display)
                        display.stdin.write(pin + b'\r\n')
                        if verb == 'register':
                            for stream in (client.stderr, server.stderr):
                                assert select.select([stream], [], [], 15)[0]
                            digest = client.stderr.readline()
                            assert re.fullmatch(rb'Public key SHA-256: [0-9a-f]{64}\n', digest)
                            assert digest == server.stderr.readline()
                            server.stdin.write(b'yes\n')
                            server.stdin.flush()
                        assert client.wait(timeout=15) == 0 and client.stdout.read() == output
                        wait_event(display, b'closed')
                    finally:
                        if client.poll() is None:
                            client.kill()
        finally:
            server.terminate()


def samples(build):
    pin = f'{secrets.randbelow(10**12):012}'.encode()
    before = installed_state()
    start()
    systemctl('start', 'platformd-keyd-agent.socket', PROMPT + '.socket')
    with tempfile.TemporaryDirectory() as tmp, compositor(build) as display:
        binary = Path(tmp) / 'example'
        flags = shlex.split(run('pkg-config', '--cflags', '--libs', 'libplatformd-key', 'libcrypto'))
        run('cc', '-Wall', '-Werror', EXAMPLES / 'key-example.c', '-o', binary, *flags)
        wait_available('setupRequired')
        interact(display, ADMIN, 'Enroll', {}, pin + b'\r' + pin + b'\r')
        wait_available('ready')
        sample(display, [binary], pin)
        sample(display, [sys.executable, '-I', '-B', EXAMPLES / 'key-example.py'], pin)
        assert interact(display, ADMIN, 'GetState', {}, b'\t ') == {'state': 'enrolled', 'nKeys': 2}
    check_setup('--check', 0)
    check_setup('--confirm-lockout', 0)
    assert before == installed_state()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--disposable', action='store_true', required=True)
    parser.add_argument('--parent', choices=['ecc', 'rsa'])
    parser.add_argument('phase', choices=['prompt', 'prompt-sleep', 'provision', 'orphan', 'samples'])
    parser.add_argument('--build', type=Path, default=Path('build'))
    args = parser.parse_args()
    guard(args.parent)
    build = args.build.resolve()
    assert os.getenv('XDG_RUNTIME_DIR') == f'/run/user/{os.getuid()}'
    assert not any(os.getenv(name) for name in ('WAYLAND_DISPLAY', 'WAYLAND_SOCKET', 'DISPLAY'))
    assert userctl('show', 'graphical-session.target', '--property=ActiveState', '--value') == 'inactive'
    assert os.access(build / 'test/wayland/test-compositor', os.X_OK)
    receipt = str(os.getuid()) + ':' + Path('/proc/sys/kernel/random/boot_id').read_text()
    marker = str(RECEIPT) + '-setup'
    if args.phase in ('provision', 'orphan'):
        run('test', '!', '-e', marker, root=True)
        run('test', '!', '-L', marker, root=True)
        provision(build, args.phase == 'orphan')
        if args.phase == 'provision':
            write(marker, receipt)
        print(f'{args.phase}: PASS')
        return
    if args.phase == 'samples':
        path = Path(marker)
        assert path.lstat().st_uid == 0 and path.is_file() and not path.is_symlink()
        assert path.read_text() == receipt
        for item in (DROP_IN, FIXTURE):
            run('test', '!', '-e', item, root=True)
            run('test', '!', '-L', item, root=True)
        samples(build)
        print('samples: PASS')
        return
    if args.phase == 'prompt':
        assert not RECEIPT.exists() and not RECEIPT.is_symlink()
        setup(build, args.phase)
    else:
        assert RECEIPT.lstat().st_uid == 0 and RECEIPT.is_file() and not RECEIPT.is_symlink()
        assert RECEIPT.read_text() == receipt
    for path in (DROP_IN, FIXTURE):
        run('test', '!', '-e', path, root=True)
        run('test', '!', '-L', path, root=True)
    start()
    systemctl('start', 'platformd-keyd-agent.socket', PROMPT + '.socket')
    assert call(ADMIN, 'GetState').get('error') == ADMIN + '.NotReady'
    with compositor(build) as display:
        if args.phase == 'prompt':
            exercise(display)
        else:
            wait_available('ready')
            interrupt(display, 'sleep')
        state = interact(display, ADMIN, 'GetState', {}, b'\t ')
        assert state == {'state': 'enrolled', 'nKeys': 1}
    wait_available('unavailable')
    if args.phase == 'prompt':
        write(RECEIPT, receipt)
    print(f'{args.phase}: PASS')


if __name__ == '__main__':
    main()
