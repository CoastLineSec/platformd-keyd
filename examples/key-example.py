# SPDX-License-Identifier: LGPL-2.1-or-later

import base64
import hashlib
import json
import pwd
import re
import socket
import struct
import sys
import time

SOCKET = '/run/platformd-keyd/io.platformd.Key'
PROFILE = {'algorithm': 'ES256', 'protection': 'tpm-pin'}
UCRED = struct.Struct('iII')
ERRORS = {
    'io.platformd.Key.Denied': 'Operation refused.',
    'io.platformd.Key.Cancelled': 'Operation cancelled.',
    'io.platformd.Key.KeyUnavailable': 'Key unavailable. Use account recovery.',
    'io.platformd.Key.Busy': 'Key service busy.',
    'io.platformd.Key.TimedOut': 'Operation timed out.',
    'io.platformd.Key.StorageUncertain': 'Key store update not confirmed.',
    'io.platformd.Key.NotReady': 'Key service not ready. The TPM may be locked out.',
}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def receive(link):
    frame = bytearray()
    while not frame.endswith(b'\0'):
        chunk = link.recv(4096)
        if not chunk or len(frame) + len(chunk) > 65536:
            raise ValueError
        frame.extend(chunk)
    reply = json.loads(frame[:-1].decode(), object_pairs_hook=unique)
    if not isinstance(reply, dict) or reply.get('continues', False) is not False:
        raise ValueError
    return reply


def call(method, **parameters):
    with socket.socket(socket.AF_UNIX) as link:
        try:
            uid = pwd.getpwnam('platformd-keyd').pw_uid
            link.settimeout(90)
            link.connect(SOCKET)
        except (KeyError, FileNotFoundError):
            sys.exit('Key service unavailable. Check machine setup.')
        pid, listener, _ = UCRED.unpack(link.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, UCRED.size))
        if pid <= 0 or (listener != uid and (pid, listener) != (1, 0)):
            sys.exit('Unexpected key service listener.')

        # Socket activation identifies the listener, not the service.
        link.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        link.sendall(b'{"method":"org.varlink.service.GetInfo"}\0')
        _, cmsg, flags, _ = link.recvmsg(1, socket.CMSG_SPACE(UCRED.size), socket.MSG_PEEK | socket.MSG_CMSG_CLOEXEC)
        if flags & socket.MSG_CTRUNC or len(cmsg) != 1 or cmsg[0][:2] != (socket.SOL_SOCKET, socket.SCM_CREDENTIALS):
            sys.exit('Missing key service credentials.')
        sender, user, _ = UCRED.unpack(cmsg[0][2])
        if sender <= 0 or user != uid:
            sys.exit('Unexpected key service sender.')
        link.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 0)
        receive(link)

        request = {'method': 'io.platformd.Key.' + method, 'parameters': parameters}
        link.sendall(json.dumps(request).encode() + b'\0')
        reply = receive(link)
        if 'error' in reply:
            sys.exit(ERRORS.get(reply['error'], 'Key service request failed.'))
        return reply['parameters']


def encode(data):
    return base64.b64encode(data).decode('ascii')


def decode(field):
    data = base64.b64decode(field, validate=True)
    if encode(data) != field:
        raise ValueError
    return data


def main():
    if (len(sys.argv) != 4 or not re.fullmatch('[1-9][0-9]{0,4}', sys.argv[1]) or int(sys.argv[1]) > 65535
            or not re.fullmatch('[a-z0-9-]{1,32}', sys.argv[2]) or sys.argv[3] not in ('register', 'login')):
        sys.exit('Usage: key-example.py PORT ACCOUNT register|login')
    _, port, account, action = sys.argv
    register = action == 'register'
    state = call('GetAvailability', operation='create' if register else 'sign', **PROFILE)['state']
    if state == 'setupRequired':
        sys.exit('Machine setup or PIN enrollment required.')
    if state == 'unavailable':
        sys.exit('Signing unavailable. The TPM may be locked out.')
    if state not in ('ready', 'unknown'):
        sys.exit('Unknown key service state.')

    if register:
        reply = call('CreateKey', label='Local example: ' + account, **PROFILE)
        key, public = decode(reply['keyId']), decode(reply['publicKey'])
        if len(key) != 32 or len(public) != 91 or any(reply[k] != v for k, v in PROFILE.items()):
            raise ValueError
        print('Public key SHA-256:', hashlib.sha256(public).hexdigest(), file=sys.stderr)
    with socket.create_connection(('127.0.0.1', int(port)), timeout=90) as server, server.makefile('rb') as stream:
        server.sendall(f'{action} {account}\n'.encode())
        if register:
            server.sendall(key + public)
        else:
            key, token = stream.read(32), stream.read(40)
            if len(key) != 32 or len(token) != 40 or int.from_bytes(token[:8], 'big') <= time.time():
                sys.exit('Invalid or expired challenge.')
            prefix = f'platformd-key-example\n127.0.0.1:{port}\n{account}\nlogin\n'
            reply = call('Sign', keyId=encode(key), data=encode(prefix.encode('ascii') + token))
            signature = decode(reply['signature'])
            if not 8 <= len(signature) <= 72:
                raise ValueError
            server.sendall(bytes([len(signature)]) + signature)
        if stream.read(1) != b'1':
            sys.exit('Server refused the request.')
    print('Registered.' if register else 'Signed in.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError, struct.error):
        sys.exit('Connection lost or invalid reply.')
