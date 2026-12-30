# SPDX-License-Identifier: LGPL-2.1-or-later

from base64 import b64encode
import json
import os
import socket
import subprocess
import sys
import tempfile

PREFIX = 'io.platformd.Key.'
KEY_ID = b64encode(bytes((1, 2, 3, 4)) + bytes(28)).decode()
BASE = {'algorithm': 'ES256', 'protection': 'tpm-pin'}
CREATED = BASE | {'keyId': KEY_ID, 'publicKey': b64encode(bytes(range(91))).decode()}
SIGNATURE = {'signature': b64encode(bytes(range(72))).decode()}


def receive(conn):
    data = bytearray()
    while not data.endswith(b'\0'):
        chunk = conn.recv(65536)
        assert chunk and len(data) < 100000
        data.extend(chunk)
    return json.loads(data[:-1])


def send(conn, reply):
    conn.sendall(json.dumps(reply).encode() + b'\0')


def call(method, args, response, cancel=False):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(5)
        if method == 'listener':
            assert not conn.recv(1)
            return
        assert receive(conn) == {'method': 'org.varlink.service.GetInfo'}
        if method == 'cancel':
            assert not conn.recv(1)
            return
        send(conn, {'parameters': {}})
        if method == 'foreign':
            try:
                assert not conn.recv(1)
            except ConnectionResetError:
                pass
            return
        assert receive(conn) == {'method': PREFIX + method, 'parameters': args}
        if cancel:
            client.stdin.write(b'x')
            client.stdin.flush()
        elif response is None:
            return
        elif isinstance(response, str):
            send(conn, {'error': PREFIX + response})
        else:
            send(conn, {'parameters': response})
        assert not conn.recv(1)


def sign(data, response, **kwargs):
    call('Sign', {'keyId': KEY_ID, 'data': b64encode(data).decode()}, response, **kwargs)


def create(response):
    call('CreateKey', BASE | {'label': 'Signing key'}, response)


def exercise():
    for op, state in [('create', 'ready'), ('sign', 'unknown'), ('create', 'unavailable'),
                      ('create', 'setupRequired'), ('sign', 'invalid'), ('sign', 42)]:
        call('GetAvailability', BASE | {'operation': op}, {'state': state, 'extension': True})

    create(CREATED)
    for field in [{'keyId': b64encode(bytes(31)).decode()}, {'keyId': KEY_ID[:-2] + 'B='},
                  {'publicKey': ''}, {'publicKey': b64encode(bytes(92)).decode()},
                  {'algorithm': 'RSA'}, {'protection': 'software'}]:
        create(CREATED | field)

    sign(bytes(65536), SIGNATURE)
    for error in ['Denied', 'Cancelled', 'NotReady', 'StorageUncertain', 'KeyUnavailable',
                  'Busy', 'TimedOut', 'Unsupported', 'Unexpected']:
        sign(b'', error)
    for malformed in [{}, {'signature': 1}, {'signature': '!'}, {'signature': 'AQID'},
                      {'signature': b64encode(bytes(73)).decode()},
                      {'signature': b64encode(bytes(68)).decode() + ' '}]:
        sign(b'', malformed)
    sign(b'', None)
    create(CREATED)
    sign(b'test', SIGNATURE)
    call('cancel', {}, {})
    sign(b'', None, cancel=True)
    call('cancel', {}, {})
    call('cancel', {}, {})
    call('GetAvailability', BASE | {'operation': 'sign'}, {'state': 'ready'})
    call('foreign', {}, {})
    call('listener', {}, {})


with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
    path = directory + '/key'
    listener.bind(path)
    listener.listen()
    listener.settimeout(5)
    with subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE,
                          env=os.environ | {'PD_KEY_TEST_SOCKET': path}) as client:
        try:
            exercise()
            assert client.wait(timeout=5) == 0
        finally:
            if client.poll() is None:
                client.kill()
