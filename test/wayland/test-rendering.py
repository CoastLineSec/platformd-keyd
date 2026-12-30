# SPDX-License-Identifier: LGPL-2.1-or-later

import array
import contextlib
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

SIGN, CREATE, STATE, ENROLL, CHANGE, LIST, REMOVE, RESET = range(8)
SUCCESS, INCORRECT, LOCKED, FAILED, PROCESSING = range(5)
REQUEST = struct.Struct('=4I3Q32s32s32s32s32s257s97s6x')
DECISION = struct.Struct('=I32s32sB33s33sx')
RESULT = struct.Struct('=II32s32s')
PIN = b'17394628'
NEW = b'20854716'


def expect(server, event):
    assert select.select([server.stdout], [], [], 10)[0], event
    response = server.stdout.readline()
    assert response == event + b'\n', (response, event)


def type_keys(server, keys):
    assert server.stdin.write(keys) == len(keys)


def capture(server, name):
    time.sleep(0.2)
    type_keys(server, b'@')
    expect(server, b'saved')
    image = Path('frame.png')
    assert image.stat().st_size > 2048
    shutil.copyfile(image, screenshots / (name + '.png'))


@contextlib.contextmanager
def window(server, action, damaged=False, timeout=10, contrast=False, stopped=False):
    nonce = os.urandom(32)
    commitment = os.urandom(32)
    until = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000 + timeout * 1000000
    named = action in (CREATE, SIGN, REMOVE) and not damaged
    request = REQUEST.pack(1, action, 1000, damaged, until, 3 if action in (CHANGE, RESET) else 0,
                           8192 if action == SIGN else 0, nonce, commitment, bytes(range(32)),
                           bytes(range(32)), bytes(reversed(range(32))), b'local',
                           b'X' * 96 if contrast else b'<b>Archive</b>' if named else b'')
    env = os.environ | {'GTK_A11Y': 'none', 'GSK_RENDERER': 'cairo', 'GSETTINGS_BACKEND': 'memory'}
    if contrast:
        env.update(GTK_THEME='HighContrast', GDK_DPI_SCALE='1.5')
        type_keys(server, b'+')
        expect(server, b'scaled')
    channel, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with channel, child, subprocess.Popen([prompt], stdin=child, env=env) as proc:
        child.close()
        channel.settimeout(5)
        try:
            with socket.socket(socket.AF_UNIX) as display:
                display.connect('test-display')
                fds = array.array('i', [display.fileno()])
                assert channel.sendmsg([request], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, fds)]) == REQUEST.size
            expect(server, b'open')
            assert channel.recv(5) == struct.pack('=I', 1)
            if stopped:
                proc.send_signal(signal.SIGSTOP)
                assert os.WIFSTOPPED(os.waitpid(proc.pid, os.WUNTRACED)[1])
                type_keys(server, PIN + b'\r')
                time.sleep(max(0, until / 1000000 - time.clock_gettime(time.CLOCK_BOOTTIME)) + 0.1)
                proc.send_signal(signal.SIGCONT)
            yield channel, nonce, commitment
            expect(server, b'closed')
            assert proc.wait(timeout=5) == 0, proc.returncode
            if channel.fileno() >= 0:
                assert not channel.recv(1)
            if contrast:
                type_keys(server, b'-')
                expect(server, b'scaled')
        finally:
            if proc.poll() is None:
                proc.kill()


def decision(operation, approve, pin=b'', new=b''):
    channel, nonce, commitment = operation
    assert channel.recv(DECISION.size + 1) == DECISION.pack(1, nonce, commitment, approve, pin, new)


def result(operation, status):
    channel, nonce, commitment = operation
    channel.sendall(RESULT.pack(1, status, nonce, commitment))


def test_windows(server):
    for action, name, keys, pin, new in [
        (ENROLL, 'enroll', NEW + b'\r' + NEW + b'\r', b'', NEW),
        (CHANGE, 'change', PIN + b'\r' + NEW + b'\r' + NEW + b'\r', PIN, NEW),
        (CREATE, 'create', PIN + b'\r', PIN, b''),
        (SIGN, 'sign', PIN + b'\r', PIN, b''),
        (LIST, 'list', b'\t ', b'', b''),
        (STATE, 'status', b'\t ', b'', b''),
        (REMOVE, 'remove', b'\t ', b'', b''),
        (REMOVE, 'remove-damaged', b'\t ', b'', b''),
        (RESET, 'reset', b'\t ', b'', b''),
    ]:
        with window(server, action, damaged=name == 'remove-damaged') as op:
            capture(server, name)
            assert not select.select([op[0]], [], [], 0)[0]
            type_keys(server, keys)
            decision(op, True, pin, new)
            if action == CHANGE:
                result(op, PROCESSING)
                capture(server, 'processing')
            result(op, SUCCESS)
            if action == SIGN:
                capture(server, 'success')

    for status, name in [(INCORRECT, 'incorrect'), (LOCKED, 'locked'), (FAILED, 'failed')]:
        with window(server, SIGN) as op:
            type_keys(server, PIN + b'\r')
            decision(op, True, PIN)
            result(op, status)
            capture(server, name)


def test_tab(server):
    for action, fields in [(ENROLL, [NEW, NEW]), (CHANGE, [PIN, NEW, NEW])]:
        pin = PIN if action == CHANGE else b''
        with window(server, action) as op:
            type_keys(server, b'\t'.join(fields) + b'\r')
            decision(op, True, pin, NEW)
            result(op, SUCCESS)

        # Traverse both buttons and wrap to the first field.
        with window(server, action) as op:
            type_keys(server, b'\t' * (len(fields) + 2) + b'\t'.join(fields) + b'\t\t ')
            decision(op, True, pin, NEW)
            result(op, SUCCESS)

        # Shift+Tab visits the action, Cancel and the fields in reverse order.
        with window(server, action) as op:
            type_keys(server, b'<<<' + b'<'.join(reversed(fields)) + b'< ')
            decision(op, True, pin, NEW)
            result(op, SUCCESS)

        for keys in (b'\t' * len(fields), b'<<'):
            with window(server, action) as op:
                type_keys(server, keys + b' ')
                decision(op, False)


def test_input(server):
    for action, keys, name in [
        (CREATE, PIN[:-1] + b'\r', 'length'),
        (CREATE, PIN * 4 + b'1\r', 'overflow'),
        (ENROLL, PIN + b'\r' + NEW + b'\r', 'mismatch'),
    ]:
        with window(server, action) as op:
            type_keys(server, keys)
            capture(server, name)
            assert not select.select([op[0]], [], [], 0)[0]
            type_keys(server, b'!')
            decision(op, False)

    for action, keys in [(RESET, b'\r'), (REMOVE, b'\r'), (RESET, b'\t\r!'), (REMOVE, b'\t\r!'), (SIGN, PIN + b'cx')]:
        with window(server, action) as op:
            type_keys(server, keys)
            decision(op, False)

    with window(server, SIGN, contrast=True, timeout=30) as op:
        capture(server, 'sign-high-contrast')
        normal, scaled = [(screenshots / filename).read_bytes() for filename in ('sign.png', 'sign-high-contrast.png')]
        assert int.from_bytes(scaled[16:20], 'big') >= 2 * int.from_bytes(normal[16:20], 'big')
        type_keys(server, b'?' + PIN)
        expect(server, b'changed')
        op[0].close()
        assert select.select([server.stdout], [], [], 2)[0]

    with window(server, CREATE, timeout=2) as op:
        type_keys(server, PIN)
        assert op[0].recv(DECISION.size + 1) in (b'', DECISION.pack(1, op[1], op[2], 0, b'', b''))

    with window(server, SIGN, timeout=2, stopped=True) as op:
        assert op[0].recv(DECISION.size + 1) == b''


if __name__ == '__main__':
    compositor, prompt, screenshots = (Path(arg).resolve() for arg in sys.argv[1:])
    screenshots.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as runtime:
        os.environ.update(XDG_RUNTIME_DIR=runtime, XDG_CACHE_HOME=runtime, XDG_CONFIG_HOME=runtime,
                          DBUS_SESSION_BUS_ADDRESS='unix:path=/dev/null', GDK_BACKEND='wayland')
        os.environ.pop('WAYLAND_DISPLAY', None)
        os.environ.pop('DISPLAY', None)
        with contextlib.chdir(runtime), subprocess.Popen([compositor, 'test-display'], bufsize=0,
                                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
            try:
                expect(server, b'ready')
                test_tab(server)
                test_windows(server)
                test_input(server)
                server.stdin.close()
                assert server.wait(timeout=5) == 0
            finally:
                if server.poll() is None:
                    server.kill()
