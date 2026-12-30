# SPDX-License-Identifier: LGPL-2.1-or-later

import os
from pathlib import Path
import resource
import secrets
import subprocess
import sys
import tempfile
import time


def run(root, create, tpm_key, credential, request):
    socket = root / 'tpm'
    control = root / 'tpm.ctrl'
    args = [
        sys.argv[1], 'socket', '--tpm2', '--log', 'file=/dev/null,level=0',
        '--key', 'fd=0,mode=aes-256-cbc,format=binary',
        '--tpmstate', f'dir={root}/tpm-state,mode=0600',
        '--ctrl', f'type=unixio,path={control},mode=0600',
        '--server', f'type=unixio,path={socket},mode=0600',
        '--flags', 'not-need-init,startup-clear',
    ]
    with subprocess.Popen(args, stdin=subprocess.PIPE) as tpm:
        try:
            tpm.stdin.write(tpm_key)
            tpm.stdin.close()
            deadline = time.monotonic() + 5
            while not (socket.is_socket() and control.is_socket()):
                assert tpm.poll() is None and time.monotonic() < deadline
                time.sleep(0.01)

            result = subprocess.run(
                [sys.argv[2], socket, 'create' if create else 'resume', root, str(credential)],
                pass_fds=(credential,), input=request, capture_output=True, timeout=20,
            )
            if result.returncode != 0:
                raise RuntimeError(f'Fixture exited with status {result.returncode}')
            assert not result.stderr
            assert len(result.stdout) == (2 * (32 + 91) if create else 0)
            return result.stdout
        finally:
            tpm.terminate()
            tpm.wait(timeout=5)
            socket.unlink(missing_ok=True)
            control.unlink(missing_ok=True)


os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.environ['TSS2_LOG'] = 'all+none'
with tempfile.TemporaryDirectory(dir='/tmp') as directory:
    root = Path(directory)
    (root / 'tpm-state').mkdir()
    tpm_key = os.urandom(32)
    pin = bytes(secrets.choice(b'0123456789') for _ in range(16))
    storage_key = os.urandom(32)
    account = os.urandom(8)
    fd = os.memfd_create('credential')
    try:
        assert os.write(fd, storage_key) == 32
        public = run(root, True, tpm_key, fd, account + pin)
        assert public[:32] != public[123:155] and public[32:123] != public[155:]
        assert pin not in public and storage_key not in public
        run(root, False, tpm_key, fd, account + pin + public)
    finally:
        os.close(fd)
