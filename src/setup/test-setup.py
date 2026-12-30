# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import fcntl
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


def tpm(command, *args, data=None):
    device = 'swtpm:' + os.environ['TEST_SWTPM']
    p = subprocess.run(['tpm2_' + command, '-T', device, *args], input=data,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    assert p.returncode == 0, (command, p.returncode)
    return p.stdout


def setup(*args, status=0, step=0, fault=None):
    env = os.environ.copy()
    if step:
        env['TEST_INTERRUPT'] = str(step)
    if fault:
        env[fault] = '1'
    p = subprocess.run([binary, *args], env=env, input=b'', capture_output=True, timeout=15)
    assert p.returncode == status, (p.returncode, status, step, fault)
    assert b'?' not in p.stdout + p.stderr
    assert b'AddressSanitizer' not in p.stderr and b'runtime error:' not in p.stderr
    if status == 2:
        assert b'platformd-keyd-setup(8)' in p.stdout + p.stderr
    return p.stdout


def idle():
    for handles in ('handles-transient', 'handles-loaded-session', 'handles-saved-session'):
        assert not tpm('getcap', handles).strip(), handles


def snapshot():
    return {f: (f.stat().st_ino, f.stat().st_mtime_ns, f.read_bytes())
            for f in Path('.').rglob('*') if f.is_file()}


def provision(parent, valid=True):
    attributes = 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|decrypt|restricted'
    template = {'ecc': 'ecc256:aes128cfb', 'rsa': 'rsa2048:aes128cfb'}[parent]
    tpm('createprimary', '-Q', '-C', 'o', '-g', 'sha256', '-G', template,
        '-a', attributes + ('|noda' if valid else ''), '-c', 'p.ctx')
    tpm('evictcontrol', '-Q', '-C', 'o', '-c', 'p.ctx', '0x81000001')
    tpm('flushcontext', '-t')


def check_denied():
    before = snapshot()
    for args in [('--check',), ()]:
        setup(*args, status=2)
        assert before == snapshot()


def probe(record, status):
    with record.open('rb') as f:
        p = subprocess.run([service, '--probe'], stdin=f, timeout=10)
    assert p.returncode == status, (p.returncode, status)
    idle()


def reset(auth, answer, entry, status, message, attempts, retry=False):
    master, slave = os.openpty()
    original = termios.tcgetattr(slave)
    output = bytearray()
    env = dict(os.environ, TEST_RESET='1', TSS2_LOG='all+TRACE')
    if retry:
        env['TEST_RESET_RETRY'] = '1'

    def read_until(text):
        while text not in output:
            assert select.select([master], [], [], 10)[0], text
            output.extend(os.read(master, 4096))

    def reply(value):
        if isinstance(value, signal.Signals):
            p.send_signal(value)
        else:
            os.write(master, value)

    try:
        with subprocess.Popen([binary, '--reset-lockout'], env=env, stdin=slave, stdout=slave, stderr=slave) as p:
            try:
                question = b'Continue and enter the lockout authorization? [y/n] '
                read_until(question)
                assert b'does not need or store' in output and b'Do not guess.' in output
                assert b'Do not clear the TPM' in output and b'disk encryption' in output
                assert b'for 24 hours' in output and b'every 2 hours' in output
                if answer in (b'y\n', b'n\n'):
                    reply(answer[:1])
                    read_until(question + answer[:1])
                    reply(b'\n')
                else:
                    reply(answer)
                if entry is not None:
                    read_until(b'Lockout authorization: ')
                    assert not termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ECHONL)
                    reply(entry)
                p.wait(timeout=10)
            finally:
                if p.poll() is None:
                    p.kill()
        while select.select([master], [], [], 0)[0]:
            output.extend(os.read(master, 4096))
        assert termios.tcgetattr(slave) == original
        assert auth not in output and auth.hex().encode() not in output.lower()
        assert auth not in os.fsencode(' '.join(p.args))
        if isinstance(entry, bytes) and len(entry) > 5:
            assert entry[:-1] not in output
        assert p.returncode == status, (p.returncode, status)
        assert message in output and b'runtime error:' not in output and b'AddressSanitizer' not in output
        assert output.count(b'Starting salted session.') == attempts
        assert output.count(b'Submitting reset.') == attempts
        idle()
    finally:
        os.close(master)
        os.close(slave)


def test_reset(auth):
    before = snapshot()
    tpm('dictionarylockout', '--setup-parameters', '--max-tries=1', '--recovery-time=7200',
        '--lockout-recovery-time=86400', '-p', 'file:-', data=b'hex:' + auth.hex().encode())
    device = 'swtpm:' + os.environ['TEST_SWTPM']
    with tempfile.TemporaryDirectory(dir='.') as d, contextlib.chdir(d):
        tpm('createprimary', '-Q', '-C', 'o', '-G', 'ecc', '-p', 'file:-', '-c', 'key.ctx',
            '-a', 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|decrypt|restricted', data=os.urandom(16))
        p = subprocess.run(['tpm2_create', '-T', device, '-Q', '-C', 'key.ctx', '-P', 'file:-'],
                           input=b'invalid', capture_output=True, timeout=10)
        assert p.returncode != 0
        tpm('flushcontext', '-t')
    locked = tpm('getcap', 'properties-variable')
    assert b'TPM2_PT_LOCKOUT_COUNTER: 0x1' in locked
    p = subprocess.run([binary, '--reset-lockout'], input=b'y\n', capture_output=True, timeout=10)
    assert p.returncode == 1 and b'terminal is required' in p.stderr
    p = subprocess.run([binary, '--reset-lockout'], env=dict(os.environ, TEST_LOCK_FAILURE='1'),
                       input=b'', capture_output=True, timeout=10)
    assert p.returncode == 1 and b'Cannot lock memory' in p.stderr and b'?' not in p.stderr
    for answer in (b'n\n', b'\n', b'\x04', b'yes\n', b'Y\n', b'x\n', signal.SIGINT):
        reset(auth, answer, None, 3, b'Nothing was changed.', 0)
        assert tpm('getcap', 'properties-variable') == locked
    reset(auth, b'y\n' + auth + b'\n', b'\n', 3, b'Nothing was changed.', 0)
    assert tpm('getcap', 'properties-variable') == locked
    for entry in (b'\n', b'\x04', b'partial\x04', b'x' * (len(auth) + 1) + b'\n', b'x' * 256 + b'\n',
                  signal.SIGHUP, signal.SIGTERM, signal.SIGINT, signal.SIGTSTP):
        reset(auth, b'y\n', entry, 3, b'Nothing was changed.', 0)
        assert tpm('getcap', 'properties-variable') == locked
    reset(auth, b'y\n', auth + b'\n', 1, b'Failed to reset', 1, retry=True)
    assert tpm('getcap', 'properties-variable') == locked
    reset(auth, b'y\n', auth + b'\n', 0, b'counter reset.', 1)
    cleared = tpm('getcap', 'properties-variable')
    assert b'TPM2_PT_LOCKOUT_COUNTER: 0x0' in cleared
    for line in locked.splitlines():
        if line.startswith((b'TPM2_PT_MAX_AUTH_FAIL:', b'TPM2_PT_LOCKOUT_INTERVAL:', b'TPM2_PT_LOCKOUT_RECOVERY:')):
            assert line in cleared
    reset(auth, b'y\n', secrets.token_urlsafe(18).encode() + b'\n', 4, b'Blocked for 24 hours.', 1)
    reset(auth, b'y\n', auth + b'\n', 5, b'already blocked', 1)
    assert before == snapshot()


def exercise(algorithm):
    config = Path('platformd-keyd')
    record = config / 'admission'
    credential = config / 'storage-key'
    stage = Path('.platformd-keyd-setup')
    assert setup('--help')
    assert setup('--version')
    setup('--check', '--check', status=1)
    setup('--check', '--reset-lockout', status=1)
    setup('--reset-lockout', 'extra', status=1)
    parent = b'Storage parent at 0x81000001: failed.'
    env = os.environ.copy()
    del env['TEST_SWTPM']
    p = subprocess.run([binary, '--check'], env=env, capture_output=True, timeout=15)
    assert p.returncode == 2 and b'TPM resource manager: failed.' in p.stdout
    assert parent in setup('--check', status=2)
    check_denied()
    idle()
    # The credential transport must not let systemd-creds provision the parent.
    p = subprocess.run(['systemd-creds', 'encrypt', '--tpm2-device=test-platformd-keyd:',
                        '--with-key=tpm2', '--name=storage-key', '--tpm2-pcrs=',
                        '--tpm2-public-key-pcrs=', '-', '-'],
                       input=os.urandom(32), capture_output=True, timeout=15)
    assert p.returncode != 0 and not p.stdout
    assert not tpm('getcap', 'handles-persistent').strip()
    idle()
    provision(algorithm, valid=False)
    assert parent in setup('--check', status=2)
    context_hash = tpm('getcap', 'properties-fixed').split(b'TPM2_PT_CONTEXT_HASH:')[1].split()[1]
    size = {0x000b: 32, 0x000c: 48, 0x000d: 64}[int(context_hash, 16)]
    auth = secrets.token_hex(size // 2).encode()
    assert b'Lockout authorization: failed.' in setup('--check', status=2)
    check_denied()
    tpm('evictcontrol', '-Q', '-C', 'o', '-c', '0x81000001')
    provision(algorithm)
    assert b'Lockout authorization: failed.' in setup('--check', status=2)
    check_denied()
    p = subprocess.run([binary, '--reset-lockout'], input=b'', capture_output=True, timeout=10)
    assert p.returncode == 2 and b'No lockout authorization set.' in p.stderr
    assert b'platformd-keyd-setup(8)' in p.stderr and b'?' not in p.stderr
    tpm('changeauth', '-c', 'lockout', 'file:-', data=b'hex:' + auth.hex().encode())
    for maximum, recovery, lockout, accepted in [
        (33, 1000, 1000, False),
        (3, 299, 1000, False),
        (3, 1000, 86401, False),
        (1, 300, 300, True),
        (32, 86400, 86400, True),
        (3, 1000, 1000, True),
    ]:
        tpm('dictionarylockout', '--setup-parameters', '--max-tries=' + str(maximum),
            '--recovery-time=' + str(recovery), '--lockout-recovery-time=' + str(lockout),
            '-p', 'file:-', data=b'hex:' + auth.hex().encode())
        if accepted:
            assert b'Dictionary attack parameters: OK' in setup('--check', status=2)
        else:
            assert b'Dictionary attack parameters: failed.' in setup('--check', status=2)
            check_denied()
    idle()
    assert not config.exists()
    dir_fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        setup(status=1)
    finally:
        os.close(dir_fd)
    assert b'Storage parent Name:' in setup('--check', status=2)
    assert not config.exists() and not stage.exists()
    legacy = Path('credstore.encrypted/platformd-keyd.storage-key')
    legacy.parent.mkdir()
    legacy.touch()
    check_denied()
    legacy.unlink()
    Path('state').mkdir()
    check_denied()
    Path('state').rmdir()
    config.mkdir()
    check_denied()
    config.rmdir()
    stage.mkdir(mode=0o700)
    (stage / 'other').touch()
    (stage / 'admission').touch()
    before = snapshot()
    setup(status=1)
    assert before == snapshot()
    (stage / 'other').unlink()
    (stage / 'storage-key').symlink_to('../p.ctx')
    before = snapshot()
    setup(status=1)
    assert before == snapshot()
    (stage / 'storage-key').unlink()

    for fault in ('TEST_PARENT_CHANGED', 'TEST_CREDENTIAL_CHANGED'):
        with tempfile.TemporaryDirectory(dir='.') as d, contextlib.chdir(d):
            setup(status=1, fault=fault)
            assert not config.exists() and not stage.exists()
            idle()
            setup()
            setup('--check')

    for step in range(1, 7):
        with tempfile.TemporaryDirectory(dir='.') as d, contextlib.chdir(d):
            setup(step=step, status=-signal.SIGKILL)
            idle()
            if step <= 4:
                assert not config.exists()
            else:
                assert record.exists() and credential.exists() and not stage.exists()
            setup()
            setup('--check')
            assert not stage.exists()
            idle()

    assert b'Storage credential and admission record installed.' in setup()
    assert config.stat().st_mode & 0o777 == 0o755 and not stage.exists()
    assert record.stat().st_mode & 0o777 == 0o644
    assert credential.stat().st_mode & 0o777 == 0o600
    assert record.read_text().endswith(' 3 1000 1000\n')
    probe(record, 0)
    Path('state').mkdir()
    before = snapshot()
    setup()
    setup('--check')
    assert before == snapshot()
    legacy.touch()
    check_denied()
    legacy.unlink()
    assert not any(auth in content for _, _, content in before.values())
    credential.chmod(0o644)
    check_denied()
    credential.chmod(0o600)
    saved = record.read_bytes()
    record.chmod(0o664)
    check_denied()
    record.chmod(0o644)
    record.write_bytes(saved.replace(b' 3 ', b' 2 '))
    check_denied()
    record.write_bytes(saved)
    idle()
    valid = credential.read_bytes()
    credential.write_bytes(valid[:20])
    check_denied()
    credential.unlink()
    check_denied()
    credential.write_bytes(valid)
    credential.chmod(0o600)
    setup('--check')

    tpm('evictcontrol', '-Q', '-C', 'o', '-c', '0x81000001')
    provision('rsa' if algorithm == 'ecc' else 'ecc')
    probe(record, 2)
    check_denied()
    assert b'0x81000001' in tpm('getcap', 'handles-persistent')
    idle()

    with tempfile.TemporaryDirectory(dir='.') as d, contextlib.chdir(d):
        tpm('evictcontrol', '-Q', '-C', 'o', '-c', '0x81000001')
        p = subprocess.run([binary, '--reset-lockout'], input=b'', capture_output=True, timeout=10)
        assert p.returncode == 1 and b'storage parent' in p.stderr and b'?' not in p.stderr
        provision(algorithm)
        test_reset(auth)


if __name__ == '__main__':
    if os.geteuid() != 0:
        os.execvp('unshare', ['unshare', '--user', '--map-root-user', sys.executable, '-I', '-B', *sys.argv])
    swtpm, binary, module, service = [str(Path(arg).resolve()) for arg in sys.argv[1:]]
    with tempfile.TemporaryDirectory(dir='/tmp') as root, contextlib.chdir(root):
        os.environ['LD_LIBRARY_PATH'] = str(Path(module).parent)
        os.environ['TEST_SWTPM'] = 'path=' + root + '/tpm'
        os.environ['TSS2_LOG'] = 'all+none'
        with subprocess.Popen([swtpm, 'socket', '--tpm2', '--tpmstate', 'dir=' + root,
                               '--log', 'file=/dev/null,level=0',
                               '--server', 'type=unixio,path=' + root + '/tpm',
                               '--ctrl', 'type=unixio,path=' + root + '/tpm.ctrl',
                               '--flags', 'not-need-init,startup-clear']) as process:
            try:
                for _ in range(100):
                    if Path('tpm').is_socket() and Path('tpm.ctrl').is_socket():
                        break
                    time.sleep(0.01)
                else:
                    raise AssertionError('Cannot start software TPM')
                Path('test').mkdir()
                with contextlib.chdir('test'):
                    exercise(os.environ['TEST_KEY_PARENT'])
            finally:
                process.kill()
                process.wait(timeout=5)
