# SPDX-License-Identifier: LGPL-2.1-or-later

import configparser
from pathlib import Path
import sys


def load(path):
    unit = configparser.ConfigParser(interpolation=None, strict=False)
    unit.optionxform = str
    unit.read_string(path.read_text())
    return unit


root = Path(__file__).resolve().parent
service, prompt, agent, libexec = map(Path, sys.argv[1:])
main = load(service)
registration = 'platformd-keyd-agent.socket'
presentation = 'platformd-key-prompt.socket'
assert set(main['Unit']['Wants'].split()) == {registration, presentation}
assert not {registration, presentation}.intersection(main['Unit']['Requires'].split())

for name, endpoint, mode in [(registration, 'agent', 0o666), (presentation, 'prompt', 0o600)]:
    unit = load(root / name)
    socket = unit['Socket']
    assert socket['ListenSequentialPacket'] == '/run/platformd-keyd/' + endpoint
    assert socket['SocketUser'] == main['Service']['User']
    assert int(socket['SocketMode'], 8) == mode
    assert int(socket['DirectoryMode'], 8) == 0o755
    assert socket.getboolean('RemoveOnStop')
    assert not socket.getboolean('PassCredentials', fallback=False)
    assert unit['Install']['WantedBy'] == 'sockets.target'
    if name == registration:
        assert unit['Unit']['ConditionPathExists'] == main['Service']['LoadCredentialEncrypted'].split(':')[1]
        assert not socket.getboolean('Accept', fallback=False)
        assert socket['FileDescriptorName'] == 'agent'
        assert socket['Service'] == 'platformd-keyd.service'
        assert socket['Backlog'] == '64'
    else:
        assert socket.getboolean('Accept')
        assert 'Service' not in socket
        assert socket['MaxConnections'] == '16'

for path, executable in [(agent, 'platformd-key-agent'), (prompt, 'platformd-key-prompt')]:
    unit = load(path)
    options = unit['Service']
    assert options['Type'] == 'exec'
    assert options['ExecStart'] == str(libexec / executable)
    assert options['LimitCORE'] == '0'
    assert options['RestrictAddressFamilies'] == 'AF_UNIX'
    assert options['SystemCallArchitectures'] == 'native'
    assert options['SystemCallErrorNumber'] == 'EPERM'
    for field in ('NoNewPrivileges', 'RestrictRealtime', 'LockPersonality', 'MemoryDenyWriteExecute'):
        assert options.getboolean(field)
    filters = [line.partition('=')[2] for line in path.read_text().splitlines() if line.startswith('SystemCallFilter=')]
    if path == agent:
        assert unit['Unit']['PartOf'] == 'graphical-session.target'
        assert unit['Unit']['After'] == 'graphical-session-pre.target'
        assert unit['Unit']['ConditionEnvironment'] == 'WAYLAND_DISPLAY'
        assert unit['Install']['WantedBy'] == 'graphical-session.target'
        assert 'User' not in options
        assert options['Restart'] == 'on-failure'
        assert options['RestartSec'] == '2s'
        assert filters == ['@system-service']
        continue
    assert unit['Unit']['CollectMode'] == 'inactive-or-failed'
    assert options['User'] == executable != main['Service']['User']
    assert options['Environment'] == 'GTK_A11Y=none'
    users = (root.parent / 'sysusers.d/platformd-key-prompt.conf').read_text().splitlines()
    assert any(line.split()[:3] == ['u!', executable, '-'] for line in users)
    assert options['StandardInput'] == 'socket'
    assert options['StandardOutput'] == options['StandardError'] == 'null'
    assert options['RuntimeMaxSec'] == '12min'
    assert options['TimeoutStopSec'] == '2s'
    assert int(options['UMask'], 8) == 0o077
    assert options['LimitMEMLOCK'] == '8M'
    assert options['TasksMax'] == '64'
    assert options['CapabilityBoundingSet'] == ''
    assert options['PrivateTmp'] == 'disconnected'
    assert options['ProtectSystem'] == 'strict'
    assert options['ProtectProc'] == 'invisible'
    assert options['DevicePolicy'] == 'closed'
    assert not {'DeviceAllow', 'BindPaths', 'BindReadOnlyPaths', 'LoadCredentialEncrypted'} & options.keys()
    assert filters == ['@system-service', '~connect @aio']
    assert set(options['InaccessiblePaths'].split()) == {
        '-/run/dbus', '-/run/platformd-keyd', '-/var/lib/platformd-keyd', '-/etc/credstore.encrypted', '-/etc/platformd-keyd'}
    for field in ('PrivateDevices', 'PrivateIPC', 'PrivateNetwork', 'ProtectHome', 'ProtectKernelTunables',
                  'ProtectKernelModules', 'ProtectKernelLogs', 'ProtectControlGroups', 'ProtectClock',
                  'ProtectHostname', 'RestrictNamespaces', 'RestrictSUIDSGID'):
        assert options.getboolean(field)
