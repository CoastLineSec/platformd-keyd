# SPDX-License-Identifier: LGPL-2.1-or-later

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile

INTERFACE = 'io.platformd.Key.Maintenance.'
KEY_ID = base64.b64encode(bytes(range(32))).decode()
KEY = {'keyId': KEY_ID, 'damaged': False, 'label': 'Clé 試験', 'fingerprint': 'abcdef01' * 8}
OTHER = KEY | {'keyId': base64.b64encode(bytes(range(1, 33))).decode()}
DAMAGED = {'keyId': OTHER['keyId'], 'damaged': True}


def receive(connection):
    frame = bytearray()
    while not frame.endswith(b'\0'):
        chunk = connection.recv(512)
        assert chunk and len(frame) < 512
        frame.extend(chunk)
    return json.loads(frame[:-1])


def handshake(connection):
    connection.settimeout(5)
    assert receive(connection) == {'method': 'org.varlink.service.GetInfo'}
    connection.sendall(b'{"parameters":{}}\0')


def call(listener, args, method, reply, output='', error=None, env=None):
    with subprocess.Popen([sys.argv[1], '--socket', listener.getsockname(), *args],
                          env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
        try:
            connection, _ = listener.accept()
            with connection:
                handshake(connection)
                request = receive(connection)
                assert request.pop('method') == INTERFACE + method
                assert request.pop('parameters', {}) == ({'keyId': KEY_ID} if method == 'RemoveKey' else {})
                assert not request
                connection.sendall(json.dumps(reply).encode() + b'\0')
                assert not connection.recv(1)
            stdout, stderr = client.communicate(timeout=5)
            assert client.returncode == (1 if error else 0)
            assert stdout == output.encode()
            assert stderr == (error.encode() if error else b'')
        finally:
            if client.poll() is None:
                client.kill()


def test_peer(listener):
    call(listener, ['status'], 'GetState', {'parameters': {'state': 'absent'}}, 'State: absent\n',
         env=os.environ | {'TEST_KEY_LISTENER': 'manager'})
    failure = b'Failed to connect to the key service.\n'
    for setup in ({}, {'TEST_KEY_LISTENER': 'other'}, {'TEST_KEY_LISTENER': 'manager'}):
        with subprocess.Popen([sys.argv[1], '--socket', listener.getsockname(), 'reset'],
                              env=os.environ | setup | {'TEST_KEY_OTHER_UID': '1'},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                if setup.get('TEST_KEY_LISTENER') == 'manager':
                    handshake(connection)
                try:
                    assert not connection.recv(1)
                except ConnectionResetError:
                    pass
            assert client.communicate(timeout=5) == (b'', failure) and client.returncode == 1

    for options in ([], ['--socket', listener.getsockname()]):
        result = subprocess.run([sys.argv[1], *options, 'status'], env=os.environ | {'TEST_KEY_NO_ACCOUNT': '1'},
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        assert result.returncode == 1 and not result.stdout and result.stderr == failure


def test_client(listener):
    for args, method in [(['enroll'], 'Enroll'), (['change-pin'], 'ChangePIN'),
                         (['remove', KEY_ID], 'RemoveKey'), (['reset'], 'Reset')]:
        call(listener, args, method, {})

    for state in ('absent', 'damaged'):
        call(listener, ['status'], 'GetState', {'parameters': {'state': state}}, f'State: {state}\n')
    call(listener, ['status'], 'GetState', {'parameters': {'state': 'enrolled', 'nKeys': 256}},
         'State: enrolled\nKeys: 256\n')
    call(listener, ['list'], 'ListKeys', {'parameters': {'keys': [KEY, DAMAGED]}},
         f"KEY ID\tSTATE\tSHA256\tLABEL\n{KEY_ID}\tok\t{KEY['fingerprint']}\t{KEY['label']}\n"
         f"{DAMAGED['keyId']}\tdamaged\t-\t-\n")

    for error, reason in [
        ('DamagedKey', 'Remove the damaged key before changing the PIN.'),
        ('UnsuitableTPM', 'The administrator must configure TPM lockout authorization and dictionary attack protection.'),
        ('NotReady', 'Key service not ready.'),
        ('ParentUnavailable', 'TPM storage parent missing or changed.'),
        ('LockedOut', 'TPM locked out.'),
        ('Denied', 'Operation denied.'),
        ('Cancelled', 'Operation cancelled.'),
        ('Unknown', 'Key service request failed.'),
    ]:
        call(listener, ['change-pin'], 'ChangePIN', {'error': INTERFACE + error}, error=reason + '\n')

    invalid = 'Invalid key service reply.\n'
    for fields in ({'state': 'absent', 'nKeys': 0}, {'state': 'enrolled'}, {'state': 'enrolled', 'nKeys': -1},
                   {'state': 'enrolled', 'nKeys': 257}, {'state': 'other'}, {'state': 'damaged', 'extra': 1}):
        call(listener, ['status'], 'GetState', {'parameters': fields}, error=invalid)
    call(listener, ['reset'], 'Reset', {'parameters': {'unexpected': 1}}, error=invalid)
    for fields in ({'keyId': KEY_ID.rstrip('=')}, {'label': '\x1b[2J'}, {'label': 'a\u202eb'},
                   {'label': 'a' * 97}, {'fingerprint': 'x' * 64}, {'extra': 'data'}, {'keyId': KEY_ID}):
        call(listener, ['list'], 'ListKeys', {'parameters': {'keys': [KEY, OTHER | fields]}}, error=invalid)
    for key in (OTHER | {'damaged': 0}, OTHER | {'damaged': True}, DAMAGED | {'damaged': 'yes'},
                DAMAGED | {'damaged': False}, DAMAGED | {'keyId': KEY_ID}, DAMAGED | {'keyId': 'bad'},
                DAMAGED | {'label': None}, DAMAGED | {'fingerprint': KEY['fingerprint']},
                {k: v for k, v in OTHER.items() if k != 'damaged'}):
        call(listener, ['list'], 'ListKeys', {'parameters': {'keys': [KEY, key]}}, error=invalid)

    for args in (['enroll', 'unexpected'], ['change-pin', 'unexpected'], ['status', '--pin', 'unexpected'],
                 ['remove'], ['remove', KEY_ID.rstrip('=')], ['remove', 'unexpected']):
        result = subprocess.run([sys.argv[1], '--socket', listener.getsockname(), *args],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        assert result.returncode == 1 and not result.stdout and b'unexpected' not in result.stderr


os.umask(0o077)
with tempfile.TemporaryDirectory(dir='/tmp') as root, socket.socket(socket.AF_UNIX) as listener:
    listener.bind(root + '/maintenance')
    listener.listen()
    listener.settimeout(5)
    test_peer(listener)
    test_client(listener)
