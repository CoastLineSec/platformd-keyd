# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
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
    for args in [('--check',), ('--confirm-lockout',)]:
        setup(*args, status=2)
        assert before == snapshot()


def interact(answer, status):
    master, slave = os.openpty()
    try:
        with subprocess.Popen([binary], stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            os.write(master, answer + b'\n')
            output, _ = p.communicate(timeout=15)
            assert p.returncode == status and b'[yes/no]' in output
    finally:
        os.close(master)
        os.close(slave)


def probe(record, status):
    with record.open('rb') as f:
        p = subprocess.run([service, '--probe'], stdin=f, timeout=10)
    assert p.returncode == status, (p.returncode, status)
    idle()


def exercise(algorithm):
    config = Path('platformd-keyd')
    record = config / 'admission'
    credential = config / 'storage-key'
    stage = Path('.platformd-keyd-setup')
    confirm = '--confirm-lockout'
    assert setup('--help')
    assert setup('--version')
    setup('--check', confirm, status=1)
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
    auth = os.urandom(24)
    assert b'Lockout authorization: failed.' in setup('--check', status=2)
    check_denied()
    tpm('evictcontrol', '-Q', '-C', 'o', '-c', '0x81000001')
    provision(algorithm)
    assert b'Lockout authorization: failed.' in setup('--check', status=2)
    check_denied()
    tpm('changeauth', '-c', 'lockout', 'file:-', data=auth)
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
            '-p', 'file:-', data=auth)
        if accepted:
            assert b'Dictionary attack parameters: OK' in setup('--check', status=2)
        else:
            assert b'Dictionary attack parameters: failed.' in setup('--check', status=2)
            check_denied()
    idle()
    setup(status=2)
    interact(b'no', 2)
    assert not config.exists()
    dir_fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(dir_fd, fcntl.LOCK_EX)
        setup(confirm, status=1)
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
    setup(confirm, status=1)
    assert before == snapshot()
    (stage / 'other').unlink()
    (stage / 'storage-key').symlink_to('../p.ctx')
    before = snapshot()
    setup(confirm, status=1)
    assert before == snapshot()
    (stage / 'storage-key').unlink()

    for fault in ('TEST_PARENT_CHANGED', 'TEST_CREDENTIAL_CHANGED'):
        with tempfile.TemporaryDirectory(dir='.') as d, contextlib.chdir(d):
            setup(confirm, status=1, fault=fault)
            assert not config.exists() and not stage.exists()
            idle()
            setup(confirm)
            setup('--check')

    for step in range(1, 7):
        with tempfile.TemporaryDirectory(dir='.') as d, contextlib.chdir(d):
            setup(confirm, step=step, status=-signal.SIGKILL)
            idle()
            if step <= 4:
                assert not config.exists()
            else:
                assert record.exists() and credential.exists() and not stage.exists()
            setup(confirm)
            setup('--check')
            assert not stage.exists()
            idle()

    interact(b'yes', 0)
    assert config.stat().st_mode & 0o777 == 0o755 and not stage.exists()
    assert record.stat().st_mode & 0o777 == 0o644
    assert credential.stat().st_mode & 0o777 == 0o600
    assert record.read_text().endswith(' 3 1000 1000\n')
    probe(record, 0)
    Path('state').mkdir()
    before = snapshot()
    setup(confirm)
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
