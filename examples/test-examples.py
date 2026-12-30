# SPDX-License-Identifier: LGPL-2.1-or-later

import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import types

here = Path(__file__).resolve().parent


def run_python():
    spec = importlib.util.spec_from_file_location('client', here / 'key-example.py')
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    client.SOCKET = os.environ['PD_KEY_TEST_SOCKET']
    uid = os.getuid() + int('TEST_SAMPLE_PEER' in os.environ)
    client.pwd = types.SimpleNamespace(getpwnam=lambda name: types.SimpleNamespace(pw_uid=uid))
    if os.getenv('TEST_SAMPLE_PEER') == 'manager':
        class Activated(socket.socket):
            def getsockopt(self, level, optname, *args):
                if (level, optname) == (socket.SOL_SOCKET, socket.SO_PEERCRED):
                    return client.UCRED.pack(1, 0, 0)
                return super().getsockopt(level, optname, *args)
        client.socket.socket = Activated
    try:
        client.main()
    except (OSError, ValueError, KeyError):
        sys.exit('Connection lost or invalid reply.')


def test_round_trip(command):
    with subprocess.Popen([sys.executable, '-I', '-B', here / 'key-server.py', 'example'],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
        try:
            port = str(int(server.stdout.readline()))
            server.stdin.write(b'yes\n')
            server.stdin.flush()
            for verb, output in [('register', b'Registered.\n'), ('login', b'Signed in.\n')]:
                result = subprocess.run(command + [port, 'example', verb], capture_output=True, timeout=15)
                assert result.returncode == 0, result.stderr
                assert result.stdout == output
                if verb == 'register':
                    assert result.stderr.startswith(b'Public key SHA-256: ')
                    assert result.stderr == server.stderr.readline()
                else:
                    assert not result.stderr
        finally:
            server.terminate()


def receive(sock):
    frame = bytearray()
    while not frame.endswith(b'\0'):
        chunk = sock.recv(1024)
        assert chunk and len(frame) < 4096
        frame.extend(chunk)
    return json.loads(frame[:-1])['method']


def test_errors(command, listener):
    missing = subprocess.run(command + ['1', 'example', 'register'], timeout=5, capture_output=True,
                             env=os.environ | {'PD_KEY_TEST_SOCKET': listener.getsockname() + '.missing'})
    assert missing.returncode == 1 and not missing.stdout and b'Check machine setup' in missing.stderr
    env = os.environ | {'PD_KEY_TEST_SOCKET': listener.getsockname()}
    for state, error, expected in [
        ('setupRequired', None, b'setup'),
        ('unavailable', None, b'locked out'),
        ('ready', 'Denied', b'refused'),
        ('ready', 'Cancelled', b'cancelled'),
        ('ready', 'NotReady', b'locked out'),
        ('ready', None, b'lost'),
    ]:
        with subprocess.Popen(command + ['1', 'example', 'register'], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
            try:
                for method in ['GetAvailability', 'CreateKey']:
                    link, _ = listener.accept()
                    with link:
                        link.settimeout(5)
                        assert receive(link) == 'org.varlink.service.GetInfo'
                        link.sendall(b'{"parameters":{}}\0')
                        assert receive(link) == 'io.platformd.Key.' + method
                        if method == 'GetAvailability':
                            link.sendall(json.dumps({'parameters': {'state': state}}).encode() + b'\0')
                            if state != 'ready':
                                break
                        elif error:
                            link.sendall(json.dumps({'error': 'io.platformd.Key.' + error}).encode() + b'\0')
                out, err = client.communicate(timeout=5)
                assert client.returncode == 1 and not out and expected in err, (state, error, err)
            finally:
                if client.poll() is None:
                    client.kill()


def test_credentials(command, listener):
    for peer in ['listener', 'manager']:
        env = os.environ | {'PD_KEY_TEST_SOCKET': listener.getsockname(), 'TEST_SAMPLE_PEER': peer}
        with subprocess.Popen(command + ['1', 'example', 'register'], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
            try:
                link, _ = listener.accept()
                with link:
                    link.settimeout(5)
                    if peer == 'manager':
                        assert receive(link) == 'org.varlink.service.GetInfo'
                        link.sendall(b'{"parameters":{}}\0')
                    try:
                        assert not link.recv(1)
                    except ConnectionResetError:
                        pass
                out, err = client.communicate(timeout=5)
                assert client.returncode == 1 and not out and b'Unexpected key service' in err
            finally:
                if client.poll() is None:
                    client.kill()


if len(sys.argv) == 4:
    run_python()
else:
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(os.environ['PD_KEY_TEST_SOCKET'] + '.errors')
        listener.listen()
        listener.settimeout(5)
        python = [sys.executable, '-I', '-B', __file__]
        for program in [[sys.argv[1]], python]:
            test_round_trip(program)
            test_errors(program, listener)
        test_credentials(python, listener)
