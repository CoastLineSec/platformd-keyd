# SPDX-License-Identifier: LGPL-2.1-or-later

from contextlib import contextmanager
import importlib.util
import io
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('server', Path(__file__).with_name('key-server.py'))
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


@contextmanager
def exchange(service):
    thread = threading.Thread(target=service.handle_request)
    thread.start()
    try:
        with socket.create_connection(service.server_address, timeout=5) as conn:
            yield conn
    finally:
        thread.join(timeout=5)
        assert not thread.is_alive()


def exercise(private):
    path = f'/proc/self/fd/{private}'
    public = subprocess.check_output(['openssl', 'pkey', '-in', path, '-pubout', '-outform', 'DER'],
                                     pass_fds=(private,))
    key = os.urandom(32)
    with server.socketserver.TCPServer(('127.0.0.1', 0), server.Request) as service:
        service.account = 'local'
        service.registration = None
        service.timeout = 5
        port = service.server_address[1]
        other = bytes.fromhex('302a300506032b6570032100') + os.urandom(32)
        with exchange(service) as link:
            link.sendall(b'login local\n')
            assert link.recv(1) == b'0'
        for name, spki, consent, expected in [
            (b'other', public, 'yes', b'0'),
            (b'local', other.ljust(91, b'\0'), 'yes', b'0'),
            (b'local', public[:27] + bytes(64), 'yes', b'0'),
            (b'local', public, 'no', b'0'),
            (b'local', public, 'yes', b'1'),
            (b'local', public, 'yes', b'0'),
        ]:
            with (patch.object(sys, 'stdin', io.StringIO(consent + '\n')),
                  patch.object(sys, 'stderr', io.StringIO()), exchange(service) as link):
                link.sendall(b'register ' + name + b'\n' + key + spki)
                assert link.recv(1) == expected

        with exchange(service) as link:
            link.sendall(b'login other\n')
            assert link.recv(1) == b'0'

        nonces = set()
        with patch.object(server, 'verify', wraps=server.verify) as verify, exchange(service) as link:
            link.sendall(b'login local\n')
            assert len(link.recv(72, socket.MSG_WAITALL)) == 72
            link.sendall(bytes([72]) + bytes(71))
            link.shutdown(socket.SHUT_WR)
            assert link.recv(1) == b'0'
            verify.assert_not_called()

        for case in ('valid', 'replay', 'purpose', 'account', 'port', 'key', 'wall', 'monotonic'):
            with exchange(service) as link:
                link.sendall(b'login local\n')
                assert link.recv(32, socket.MSG_WAITALL) == key
                token = link.recv(40, socket.MSG_WAITALL)
                assert len(token) == 40 and int.from_bytes(token[:8], 'big') > time.time()
                assert token[8:] not in nonces
                nonces.add(token[8:])
                data = f'platformd-key-example\n127.0.0.1:{port}\nlocal\nlogin\n'.encode() + token
                if case == 'purpose':
                    data = data.replace(b'login\n', b'other\n')
                if case == 'account':
                    data = data.replace(b'local\n', b'other\n')
                if case == 'port':
                    data = data.replace(f':{port}\n'.encode(), b':0\n')
                if case != 'replay':
                    signed = b'io.platformd.Key.Sign.v1\0' + (bytes(32) if case == 'key' else key)
                    signed += struct.pack('!I', len(data)) + data
                    signature = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', path],
                                                        input=signed, pass_fds=(private,))
                clock = 'monotonic' if case == 'monotonic' else 'time'
                now = getattr(time, clock)() + (120 if case in ('wall', 'monotonic') else 0)
                with patch.object(server.time, clock, return_value=now):
                    link.sendall(bytes([len(signature)]) + signature)
                    link.shutdown(socket.SHUT_WR)
                    assert link.recv(1) == (b'1' if case == 'valid' else b'0'), case
                    assert link.recv(1) == b''


with os.fdopen(os.memfd_create('example'), 'wb') as private:
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256'],
                   stdout=private, check=True)
    exercise(private.fileno())
