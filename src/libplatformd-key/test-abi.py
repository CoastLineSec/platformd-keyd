# SPDX-License-Identifier: LGPL-2.1-or-later

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

SYMBOLS = {'pd_key_create', 'pd_key_create_async', 'pd_key_sign', 'pd_key_sign_async', 'pd_key_signed_data',
           'pd_key_get_availability', 'pd_key_get_availability_async', 'pd_key_request_cancel', 'pd_key_request_unref'}
VERSION = 'LIBPLATFORMD_KEY_0.1.0'

library, consumer, manifest = (Path(name).resolve() for name in sys.argv[1:4])
symbols = subprocess.check_output(['nm', '-D', '--defined-only', str(library)], text=True)
assert {line.split()[-1] for line in symbols.splitlines()} == {s + '@@' + VERSION for s in SYMBOLS} | {VERSION}
assert b'PD_KEY_TEST_SOCKET' not in library.read_bytes()
assert b'[libplatformd-key.so.0]' in subprocess.check_output(['readelf', '-d', library])

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    pc = obj = header = None
    installed = json.loads(manifest.read_text())
    for src, dst in installed.items():
        path = root / Path(dst).relative_to('/')
        if path.name == 'libplatformd-key.pc':
            pc = path
        elif path.name == library.name:
            obj = path
        elif path.name == 'key.h' and path.parent.name == 'platformd':
            header = path
        else:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, path)

    assert pc and obj and header
    for name in ['libplatformd-key.so.0', 'libplatformd-key.so']:
        assert root / Path(installed[name]).relative_to('/') == obj.parent / name
        (obj.parent / name).symlink_to(obj.name)
    env = os.environ | {'PKG_CONFIG_PATH': str(pc.parent), 'PKG_CONFIG_SYSROOT_DIR': directory}
    command = ['pkg-config', '--cflags', '--libs', 'libplatformd-key']
    flags = shlex.split(subprocess.check_output(command, cwd=root, env=env, text=True))
    assert '-I' + str(header.parent.parent) in flags and '-L' + str(obj.parent) in flags
    assert '-lplatformd-key' in flags
    args = [os.environ.get('CC', 'cc'), '-Wall', '-Werror', '-o', 'consumer', str(consumer), *flags]
    if len(sys.argv) > 4 and sys.argv[4] != 'none':
        args.append('-fsanitize=' + ','.join(sys.argv[4:]))
    subprocess.run(args, cwd=root, check=True)
    subprocess.run(['./consumer'], cwd=root, check=True, env=os.environ | {'LD_LIBRARY_PATH': str(obj.parent)})
