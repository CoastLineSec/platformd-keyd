# SPDX-License-Identifier: LGPL-2.1-or-later

import configparser
import pathlib
import sys


def load(path):
    unit = configparser.ConfigParser(interpolation=None)
    unit.optionxform = str
    unit.read_string(path.read_text())
    return unit


root = pathlib.Path(__file__).resolve().parent
service = load(pathlib.Path(sys.argv[1]))
options = service['Service']
assert service['Unit']['StartLimitIntervalSec'] == '30s'
assert service['Unit']['StartLimitBurst'] == '3'
assert options['Type'] == 'notify'
assert options['ExecStart'] == str(pathlib.Path(sys.argv[2]) / 'platformd-keyd')
assert options['User'] == 'platformd-keyd'
users = (root.parent / 'sysusers.d/platformd-keyd.conf').read_text().splitlines()
assert any(line.split()[:3] == ['u!', options['User'], '-'] for line in users)
assert options['StateDirectory'] == 'platformd-keyd'
assert int(options['StateDirectoryMode'], 8) == 0o700
assert int(options['UMask'], 8) == 0o077
assert options['LoadCredentialEncrypted'] == 'storage-key:/etc/credstore.encrypted/platformd-keyd.storage-key'
assert not {'LoadCredential', 'SetCredential', 'ImportCredential'} & options.keys()
assert options.get('Restart', 'no') == 'no'
assert options['KillMode'] == 'mixed'
assert options['TimeoutStopSec'] == '15s'
assert options['LimitCORE'] == '0'
assert options['LimitMEMLOCK'] == '8M'
assert options['TasksMax'] == '16'
assert options['CapabilityBoundingSet'] == ''
for field in ('NoNewPrivileges', 'PrivateDevices', 'PrivateIPC', 'PrivateNetwork', 'ProtectHome',
              'ProtectKernelTunables', 'ProtectKernelModules', 'ProtectKernelLogs', 'ProtectControlGroups',
              'ProtectClock', 'ProtectHostname', 'RestrictNamespaces', 'RestrictRealtime',
              'RestrictSUIDSGID', 'LockPersonality', 'MemoryDenyWriteExecute'):
    assert options.getboolean(field)
assert options['RestrictAddressFamilies'].split() == ['AF_UNIX']
assert options['PrivateTmp'] == 'disconnected'
assert options['BindPaths'] == '-/dev/tpmrm0'
assert options['DeviceAllow'].split() == ['/dev/tpmrm0', 'rw']
assert options['DevicePolicy'] == 'closed'
assert options['SupplementaryGroups'].split() == ['tss']
assert options['ProtectSystem'] == 'strict'
assert options['SystemCallFilter'].split() == ['@system-service']
assert options['SystemCallErrorNumber'] == 'EPERM'
assert options['SystemCallArchitectures'] == 'native'

for name, descriptor, suffix in [
        ('platformd-keyd.socket', 'application', ''),
        ('platformd-keyd-maintenance.socket', 'maintenance', '.Maintenance'),
]:
    assert name in service['Unit']['Requires'].split()
    unit = load(root / name)
    assert unit['Unit']['ConditionPathExists'] == options['LoadCredentialEncrypted'].split(':')[1]
    socket = unit['Socket']
    assert socket.get('Service', name.removesuffix('.socket') + '.service') == 'platformd-keyd.service'
    assert socket['FileDescriptorName'] == descriptor
    assert socket['ListenStream'] == '/run/platformd-keyd/io.platformd.Key' + suffix
    assert socket['SocketUser'] == options['User']
    assert int(socket['DirectoryMode'], 8) == 0o755
    assert int(socket['SocketMode'], 8) == 0o666
    assert socket['Backlog'] == '64'
    assert socket.getboolean('RemoveOnStop')
    assert not socket.getboolean('Accept', fallback=False)
