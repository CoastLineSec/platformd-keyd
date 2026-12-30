# SPDX-License-Identifier: LGPL-2.1-or-later

import hashlib
import os
import re
import secrets
import socketserver
import struct
import subprocess
import sys
import tempfile
import time

P256 = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d03010703420004')


def verify(key, public, challenge, signature):
    message = b'io.platformd.Key.Sign.v1\0' + key + struct.pack('!I', len(challenge)) + challenge
    with tempfile.TemporaryDirectory() as path:
        with open(os.path.join(path, 'public.der'), 'wb') as f:
            f.write(public)
        with open(os.path.join(path, 'signature.der'), 'wb') as f:
            f.write(signature)
        result = subprocess.run(['openssl', 'dgst', '-sha256', '-keyform', 'DER', '-verify', 'public.der',
                                 '-signature', 'signature.der'], cwd=path, input=message,
                                capture_output=True, timeout=5)
        return result.returncode == 0


class Request(socketserver.StreamRequestHandler):
    timeout = 90

    def register(self):
        if self.server.registration is not None:
            return False
        key, public = self.rfile.read(32), self.rfile.read(91)
        if len(key) != 32 or len(public) != 91 or not public.startswith(P256):
            return False
        if subprocess.run(['openssl', 'pkey', '-pubin', '-inform', 'DER', '-pubcheck', '-noout'],
                          input=public, capture_output=True, timeout=5).returncode != 0:
            return False
        print('Public key SHA-256:', hashlib.sha256(public).hexdigest(), file=sys.stderr)
        print('Register this key? (yes/no)', file=sys.stderr, flush=True)
        if sys.stdin.readline(8) != 'yes\n':
            return False
        self.server.registration = key, public
        return True

    def login(self):
        if self.server.registration is None:
            return False
        key, public = self.server.registration
        port = self.server.server_address[1]
        expiry = int(time.time()) + 90
        deadline = time.monotonic() + 90
        token = struct.pack('!Q', expiry) + secrets.token_bytes(32)
        prefix = f'platformd-key-example\n127.0.0.1:{port}\n{self.server.account}\nlogin\n'
        challenge = prefix.encode('ascii') + token
        self.wfile.write(key + token)

        # One challenge and one verification attempt per connection.
        length = int.from_bytes(self.rfile.read(1), 'big')
        if not 8 <= length <= 72:
            return False
        signature = self.rfile.read(length)
        return (len(signature) == length and verify(key, public, challenge, signature)
                and time.monotonic() < deadline and time.time() < expiry)

    def handle(self):
        try:
            line = self.rfile.readline(64)
            account = self.server.account.encode('ascii') + b'\n'
            if line == b'register ' + account:
                accepted = self.register()
            elif line == b'login ' + account:
                accepted = self.login()
            else:
                accepted = False
            self.wfile.write(b'1' if accepted else b'0')
        except (OSError, subprocess.TimeoutExpired):
            return


if __name__ == '__main__':
    if len(sys.argv) != 2 or not re.fullmatch('[a-z0-9-]{1,32}', sys.argv[1]):
        sys.exit('Usage: key-server.py ACCOUNT')
    with socketserver.TCPServer(('127.0.0.1', 0), Request) as service:
        service.account = sys.argv[1]
        service.registration = None
        print(service.server_address[1], flush=True)
        try:
            service.serve_forever()
        except KeyboardInterrupt:
            pass
