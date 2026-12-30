# SPDX-License-Identifier: LGPL-2.1-or-later

import argparse
import base64
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time

UNIT = 'platformd-keyd.service'
SOCKETS = ('platformd-keyd.socket', 'platformd-keyd-maintenance.socket')
KEY = 'io.platformd.Key'
ADMIN = KEY + '.Maintenance'
TPM = 'device:/dev/tpmrm0'
STATE = '/var/lib/platformd-keyd'
ADMISSION = '/etc/platformd-keyd/admission'
CREDENTIAL = '/etc/platformd-keyd/storage-key'
FIXTURE = '/usr/local/libexec/test-keyd-vm'
RECEIPT = '/var/lib/platformd-keyd-test.json'
DROP_IN = '/run/systemd/system/platformd-keyd.service.d/90-guest.conf'
PASSWD = '/run/keyd-test-passwd'
CREATE = dict(algorithm='ES256', protection='tpm-pin', label='Guest key')


def run(*args, root=False, data=None):
    command = (['sudo', '-n', '--'] if root else []) + list(args)
    return subprocess.check_output(command, input=data, timeout=90).decode().strip()


def write(path, text):
    run('install', '-D', '-m0644', '/dev/stdin', path, root=True, data=text.encode())


def systemctl(*args):
    return run('systemctl', *args, root=True)


def show(name):
    return run('systemctl', 'show', UNIT, '--value', f'--property={name}')


def guard(parent):
    if not __debug__ or not os.getuid() or run('systemd-detect-virt', '--vm') not in ('qemu', 'kvm'):
        sys.exit('A disposable QEMU guest and an unprivileged login are required.')
    marker = Path('/run/platformd-keyd-test')
    st = marker.lstat()
    if (st.st_uid != 0 or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o444 or
            marker.read_bytes() != Path('/etc/machine-id').read_bytes()):
        sys.exit('Missing guest authorization.')
    info = dict(line.split('=', 1) for line in run('loginctl', 'show-session', 'auto').splitlines())
    assert info['User'] == str(os.getuid()) and info['Class'] == 'user' and info['Seat']
    assert info['Remote'] == 'no' and info['Active'] == 'yes' and info['LockedHint'] == 'no'
    fixed = run('tpm2_getcap', '-T', TPM, 'properties-fixed', root=True)
    for prop, expected in [('MANUFACTURER', 0x49424d00), ('VENDOR_STRING_1', 0x53572020),
                           ('VENDOR_STRING_2', 0x2054504d)]:
        match = re.search(rf'^TPM2_PT_{prop}:\s+raw:\s+(\S+)', fixed, re.M)
        if not match or int(match[1], 0) != expected:
            sys.exit('Expected a software TPM.')
    if parent:
        public = run('tpm2_readpublic', '-T', TPM, '-c', '0x81000001', root=True)
        if not re.search(rf'^type:\s+value:\s+{parent}$', public, re.M):
            sys.exit('Unexpected storage parent type.')
    return info['Id']


def check_empty():
    for path in (STATE, '/etc/credstore.encrypted/platformd-keyd.storage-key', ADMISSION, CREDENTIAL, FIXTURE, RECEIPT, DROP_IN,
                 '/usr/lib/systemd/system/' + UNIT, '/usr/bin/platformd-key'):
        run('test', '!', '-e', path, root=True)
        run('test', '!', '-L', path, root=True)


def install_build(build):
    run('meson', 'install', '-C', build, '--no-rebuild', root=True)
    run('systemd-sysusers', '/usr/lib/sysusers.d/platformd-keyd.conf', root=True)
    prompt_user = Path('/usr/lib/sysusers.d/platformd-key-prompt.conf')
    if prompt_user.is_file():
        run('systemd-sysusers', prompt_user, root=True)


def setup(build, phase):
    check_empty()
    properties = run('tpm2_getcap', '-T', TPM, 'properties-variable', root=True)
    assert re.search(r'lockoutAuthSet:\s+1\b', properties)
    assert re.search(r'inLockout:\s+' + ('1' if phase == 'locked' else '0') + r'\b', properties)
    limits = [int(re.search(rf'^TPM2_PT_{key}:\s+(\S+)', properties, re.M)[1], 0)
              for key in ('MAX_AUTH_FAIL', 'LOCKOUT_INTERVAL', 'LOCKOUT_RECOVERY')]
    assert 1 <= limits[0] <= 32 and all(300 <= value <= 86400 for value in limits[1:])
    handles = run('tpm2_getcap', '-T', TPM, 'handles-persistent', root=True)
    assert ('0x81000001' in handles) == (phase != 'missing-parent')
    if phase != 'missing-parent':
        with tempfile.TemporaryDirectory() as directory:
            name = Path(directory) / 'name'
            run('tpm2_readpublic', '-T', TPM, '-c', '0x81000001', '-n', name, root=True)
            parent = run('od', '-An', '-tx1', '-v', name, root=True).split()
            assert len(parent) == 34
        write(ADMISSION, ' '.join([''.join(parent), *map(str, limits)]) + '\n')
    install_build(build)
    if phase != 'prompt':
        run('install', '-Dm0755', build / 'src/key/test-keyd-vm', FIXTURE, root=True)
    run('mkdir', '-p', '/etc/platformd-keyd', root=True)
    policy = ['--with-key=tpm2', '--tpm2-device=/dev/tpmrm0', '--tpm2-pcrs=', '--tpm2-public-key-pcrs=']
    if phase in ('locked', 'missing-parent'):
        policy = ['--with-key=host']
    run('systemd-creds', 'encrypt', '--name=storage-key', *policy, '-', CREDENTIAL,
        root=True, data=os.urandom(32))
    systemctl('daemon-reload')


def start(options=None, extra=''):
    if show('ActiveState') in ('active', 'failed'):
        systemctl('reset-failed', *SOCKETS, UNIT)
    systemctl('stop', *SOCKETS, UNIT)
    if options is None:
        run('rm', '-f', '--', DROP_IN, root=True)
    else:
        write(DROP_IN, f'[Service]\nExecStart=\nExecStart={FIXTURE} {options}\n{extra}')
    systemctl('daemon-reload')
    systemctl('start', *SOCKETS)
    assert show('ActiveState') == 'inactive'


def send(interface, method, args):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(15)
    sock.connect('/run/platformd-keyd/' + interface)
    sock.sendall(json.dumps(dict(method=interface + '.' + method, parameters=args)).encode() + b'\0')
    return sock


def receive(sock):
    packet = bytearray()
    while not packet.endswith(b'\0'):
        data = sock.recv(65536)
        if not data:
            return None
        packet.extend(data)
    return json.loads(packet[:-1])


def call(interface, method, **args):
    with send(interface, method, args) as sock:
        result = receive(sock)
        assert result is not None
        return result


def available(expected):
    time.sleep(0.2)
    reply = call(KEY, 'GetAvailability', operation='create', algorithm='ES256', protection='tpm-pin')
    assert reply == {'parameters': {'state': expected}}, reply


def sandbox():
    pid = int(show('MainPID'))
    uid = pwd.getpwnam('platformd-keyd').pw_uid
    assert pid > 1 and uid != 0
    assert run('stat', '-c', '%u:%a', STATE, root=True) == f'{uid}:700'
    status = run('cat', f'/proc/{pid}/status', root=True)
    for field, value in [('Uid', uid), ('NoNewPrivs', 1), ('Seccomp', 2), ('CapEff', 0)]:
        assert int(re.search(rf'^{field}:\s+(\S+)', status, re.M)[1], 16 if field == 'CapEff' else 10) == value
    assert run('readlink', f'/proc/{pid}/ns/net', root=True) != os.readlink('/proc/self/ns/net')
    run('test', '-c', f'/proc/{pid}/root/dev/tpmrm0', root=True)
    run('test', '!', '-e', f'/proc/{pid}/root/dev/tpm0', root=True)


def sign(key):
    data = os.urandom(32)
    reply = call(KEY, 'Sign', keyId=key['keyId'], data=base64.b64encode(data).decode())
    verify(key, data, reply)


def verify(key, data, reply):
    message = b'io.platformd.Key.Sign.v1\0' + base64.b64decode(key['keyId']) + len(data).to_bytes(4) + data
    with tempfile.TemporaryDirectory() as directory:
        public = Path(directory) / 'public'
        signature = Path(directory) / 'signature'
        public.write_bytes(base64.b64decode(key['publicKey']))
        signature.write_bytes(base64.b64decode(reply['parameters']['signature']))
        run('openssl', 'dgst', '-sha256', '-keyform', 'DER', '-verify', public, '-signature', signature, data=message)


def check_home():
    uid = os.getuid()
    result = json.loads(run('setpriv', '--reuid=platformd-keyd', '--regid=platformd-keyd', '--init-groups',
                            'busctl', '--system', '--auto-start=no', '--json=short', 'call',
                            'org.freedesktop.home1', '/org/freedesktop/home1', 'org.freedesktop.home1.Manager',
                            'GetUserRecordByUID', 'u', str(uid), root=True))
    assert result['type'] == 'sbo'
    record = json.loads(result['data'][0])
    machine = Path('/etc/machine-id').read_text().strip()
    binding = record.get('binding', {}).get(machine, {})
    assert binding.get('uid', record.get('uid')) == uid
    assert record['userName'] == pwd.getpwuid(uid).pw_name and 'uuid' not in record


def check_identity(key, homed=False):
    user = pwd.getpwuid(os.getuid())
    passwd = Path('/etc/passwd').read_text()
    assert 'keyd-replacement:' not in passwd
    if homed:
        assert not any(line.split(':')[2] == str(user.pw_uid) for line in passwd.splitlines() if line.count(':') >= 2)
        altered = f'keyd-replacement:x:{user.pw_uid}:{user.pw_gid}::/:/usr/bin/false\n' + passwd
    else:
        altered = re.sub(r'^' + re.escape(user.pw_name) + ':', 'keyd-replacement:', passwd, flags=re.M)
        assert passwd != altered

    run('test', '!', '-e', PASSWD, root=True)
    run('test', '!', '-L', PASSWD, root=True)
    try:
        write(PASSWD, altered)
        start('', f'BindReadOnlyPaths={PASSWD}:/etc/passwd\n')
        assert call(ADMIN, 'GetState').get('error') == ADMIN + '.Denied'
        pid = int(show('MainPID'))
        name = run('nsenter', '--target', str(pid), '--mount', '--', 'getent', 'passwd', str(user.pw_uid), root=True)
        assert name.split(':')[0] == 'keyd-replacement'
        if key is not None:
            assert call(KEY, 'Sign', keyId=key['keyId'], data='YQ==').get('error') == KEY + '.Denied'
    finally:
        run('rm', '-f', '--', PASSWD, root=True)
    start('')
    if key is not None:
        sign(key)
    else:
        assert run('platformd-key', 'status') == 'State: absent'


def wait_message(message):
    for _ in range(50):
        invocation = show('InvocationID')
        if invocation and message in run('journalctl', '-q', '-o', 'cat', '--no-pager',
                                         '_SYSTEMD_INVOCATION_ID=' + invocation, root=True):
            return
        time.sleep(0.1)
    raise AssertionError(message)


def interrupt(action, session):
    stop = action == 'stop'
    start('--hang-worker' if stop else '--hold')
    with send(KEY, 'CreateKey', CREATE) as sock:
        wait_message('Waiting in test worker.' if stop else 'Waiting for test approval.')
        if stop:
            pid = int(show('MainPID'))
            children = run('cat', f'/proc/{pid}/task/{pid}/children', root=True).split()
            assert len(children) == 1
            systemctl('stop', UNIT)
            assert show('Result') == 'success' and show('ActiveState') == 'inactive'
            assert not Path('/proc', children[0]).exists()
        elif action == 'lock':
            run('loginctl', 'lock-session', session, root=True)
        else:
            print('Suspending the guest. Wake it within 30 seconds.', flush=True)
            before = time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()
            systemctl('suspend')
        reply = receive(sock)
        if not stop:
            assert reply and reply.get('error') in (KEY + '.Cancelled', KEY + '.Denied'), reply
        else:
            assert not reply or 'error' in reply
        if action == 'lock':
            for _ in range(50):
                if run('loginctl', 'show-session', session, '-p', 'LockedHint', '--value') == 'yes':
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('The locker did not report the locked session')
            available('unavailable')
        if action == 'sleep':
            for _ in range(300):
                if time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic() > before + 0.5:
                    break
                time.sleep(0.1)
            else:
                raise AssertionError('The guest did not suspend')
    if not stop and run('loginctl', 'show-session', session, '-p', 'LockedHint', '--value') == 'yes':
        input('Unlock the guest session, then press Enter. ')
    start('')
    assert run('platformd-key', 'status') == 'State: enrolled\nKeys: 1'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--disposable', action='store_true', required=True)
    parser.add_argument('--parent', choices=['ecc', 'rsa'])
    parser.add_argument('phase', choices=['setup', 'resume', 'sleep', 'homed', 'locked', 'missing-parent'])
    parser.add_argument('--build', type=Path, default=Path('build'))
    args = parser.parse_args()
    if args.parent and args.phase == 'missing-parent':
        parser.error('--parent is incompatible with missing-parent')
    session = guard(args.parent)
    if args.phase in ('setup', 'homed', 'locked', 'missing-parent'):
        setup(args.build.resolve(), args.phase)
    else:
        run('test', '-f', RECEIPT, root=True)
        run('test', '!', '-e', DROP_IN, root=True)
        run('test', '!', '-e', PASSWD, root=True)
    try:
        start()
        assert call(ADMIN, 'GetState').get('error') == ADMIN + '.NotReady'
        client = subprocess.run(['platformd-key', 'status'], capture_output=True, timeout=15)
        assert client.returncode == 1 and client.stderr == b'Key service not ready.\n'
        available('unavailable')
        sandbox()
        start('')
        if args.phase == 'missing-parent':
            available('setupRequired')
            wait_message('Storage parent missing')
            assert '0x81000001' not in run('tpm2_getcap', '-T', TPM, 'handles-persistent', root=True)
        elif args.phase == 'locked':
            available('unavailable')
            assert call(ADMIN, 'Enroll').get('error') == ADMIN + '.LockedOut'
        elif args.phase in ('setup', 'homed'):
            if args.phase == 'homed':
                check_home()
                check_identity(None, homed=True)
            available('setupRequired')
            run('platformd-key', 'enroll')
            available('ready')
            key = call(KEY, 'CreateKey', **CREATE)['parameters']
            sign(key)
            if args.phase == 'homed':
                check_identity(key, homed=True)
            else:
                write(RECEIPT, json.dumps(dict(key=key, boot=Path('/proc/sys/kernel/random/boot_id').read_text())))
                interrupt('lock', session)
                interrupt('stop', session)
        else:
            receipt = json.loads(Path(RECEIPT).read_text())
            assert receipt['boot'] != Path('/proc/sys/kernel/random/boot_id').read_text()
            sign(receipt['key'])
            if args.phase == 'sleep':
                interrupt('sleep', session)
            else:
                run('test', '!', '-e', '/run/keyd-absent', root=True)
                check_identity(receipt['key'])
                start('', 'LoadCredentialEncrypted=\nLoadCredentialEncrypted=storage-key:/run/keyd-absent\n')
                try:
                    systemctl('start', UNIT)
                except subprocess.CalledProcessError:
                    assert show('ExecMainStatus') == '243' and show('NRestarts') == '0'
                else:
                    raise AssertionError('Missing credential accepted')
                start('')
                sign(receipt['key'])
    finally:
        start()
    print(f'{args.phase}: PASS')


if __name__ == '__main__':
    main()
