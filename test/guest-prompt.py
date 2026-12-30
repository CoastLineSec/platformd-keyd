# SPDX-License-Identifier: LGPL-2.1-or-later

import argparse
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import pwd
import secrets
import select
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest import (ADMIN, CREATE, DROP_IN, FIXTURE, KEY, call, guard, receive, run, send, setup,
                   start, systemctl, verify, write)

AGENT = 'platformd-key-agent.service'
GRAPHICAL = 'platformd-keyd-test-session.service'
PROMPT = 'platformd-key-prompt'
RECEIPT = Path('/run/platformd-keyd-test-prompt')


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--disposable', action='store_true', required=True)
    parser.add_argument('phase', choices=['prompt', 'prompt-sleep'])
    parser.add_argument('--build', type=Path, default=Path('build'))
    args = parser.parse_args()
    guard()
    build = args.build.resolve()
    assert os.getenv('XDG_RUNTIME_DIR') == f'/run/user/{os.getuid()}'
    assert not any(os.getenv(name) for name in ('WAYLAND_DISPLAY', 'WAYLAND_SOCKET', 'DISPLAY'))
    assert userctl('show', 'graphical-session.target', '--property=ActiveState', '--value') == 'inactive'
    assert os.access(build / 'test/wayland/test-compositor', os.X_OK)
    receipt = str(os.getuid()) + ':' + Path('/proc/sys/kernel/random/boot_id').read_text()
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
