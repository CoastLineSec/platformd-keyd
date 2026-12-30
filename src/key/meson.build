# SPDX-License-Identifier: LGPL-2.1-or-later

key_idl = configuration_data()
key_idl.set_quoted('KEY_INTERFACE', import('fs').read('io.platformd.Key.varlink').replace('\n', '\\n'))
configure_file(output : 'key-interface.h', configuration : key_idl)

keyd_sources = files('broker.c', 'keyd.c', 'maintenance.c', 'packet.c', 'registry.c', 'service.c', 'session.c', 'store.c', 'tpm.c')
keyd_deps = [libsystemd, libcrypto, utf8proc, esys, sys, mu, tcti_device]

executable('platformd-keyd', 'main.c', keyd_sources,
           dependencies : keyd_deps,
           install : true,
           install_dir : get_option('libexecdir'))
executable('platformd-key', 'platformd-key.c', dependencies : [libsystemd, utf8proc], install : true)

if prompt
        prompt_sources = files('prompt-main.c', 'prompt.c', 'prompt-wire.c', 'packet.c')
        locale_arg = '-DLOCALEDIR="' + (get_option('prefix') / get_option('localedir')) + '"'
        executable('platformd-key-prompt', prompt_sources,
                   dependencies : [gtk, utf8proc, esys, libsystemd], c_args : locale_arg,
                   link_args : ['-Wl,-z,now'], install : true, install_dir : get_option('libexecdir'))
        executable('platformd-key-agent', 'agent.c', 'packet.c',
                   dependencies : [esys, libsystemd], install : true, install_dir : get_option('libexecdir'))
        if tests
                test_agent = executable('test-agent', 'test-agent.c', 'agent.c', 'packet.c', 'test-erasure.c',
                                        dependencies : [esys, libsystemd, libcrypto],
                                        link_args : ['-Wl,-z,now', '-Wl,--wrap=main', '-Wl,--wrap=sleep'])
                test('agent', test_agent, timeout : 20)
                test_prompt = executable('test-prompt', prompt_sources, 'test-prompt-peer.c',
                                         'test-prompt-erasure.c', 'test-erasure.c',
                                         dependencies : [gtk, utf8proc, esys, libsystemd, libcrypto],
                                         c_args : locale_arg,
                                         link_args : ['-Wl,-z,now', '-Wl,--wrap=madvise',
                                                      '-Wl,--wrap=getpwnam', '-Wl,--wrap=geteuid',
                                                      '-Wl,--wrap=prompt_result', '-Wl,--wrap=prompt_run',
                                                      '-Wl,--wrap=munmap', '-Wl,--wrap=mlock', '-Wl,--wrap=munlock'])
        endif
endif

if not tests
        subdir_done()
endif

executable('test-keyd-vm', 'test-keyd-vm.c', keyd_sources, dependencies : keyd_deps)
test_service = executable('test-service', 'test-service.c', '../setup/test-device.c', keyd_sources,
                          dependencies : keyd_deps + [swtpm_tcti],
                          link_args : ['-Wl,--wrap=fstat64', '-Wl,--wrap=Tss2_Tcti_Device_Init',
                                       '-Wl,--wrap=sd_is_socket_unix', '-Wl,--wrap=sd_varlink_server_listen_fd',
                                       '-Wl,--wrap=sd_varlink_server_new',
                                       '-Wl,--wrap=sd_listen_fds_with_names', '-Wl,--wrap=sd_notify',
                                       '-Wl,--wrap=session_monitor_new', '-Wl,--wrap=open64',
                                       '-Wl,--wrap=getpwnam', '-Wl,--wrap=geteuid'])
test('service', test_service, timeout : 15)

test_session = executable('test-session', 'test-session.c', 'session.c',
                          dependencies : libsystemd,
                          link_args : ['-Wl,--wrap=sd_bus_open_system', '-Wl,--wrap=sd_pid_get_session',
                                       '-Wl,--wrap=sd_uid_get_sessions'])
test('session', find_program('dbus-run-session'), args : ['--', test_session], timeout : 30)

test_key = executable(
        'test-key',
        'broker.c',
        'test-broker.c',
        'prompt-wire.c',
        'packet.c',
        'keyd.c',
        'maintenance.c',
        'store.c',
        'registry.c',
        'test-registry.c',
        'tpm.c',
        'key-client.c',
        'test-tpm.c',
        'test-tpm-pin.c',
        'test-maintenance.c',
        'test-pin-recovery.c',
        'test-resource.c',
        'test-key.c',
        'test-store.c',
        'test-permissions.c',
        'test-erasure.c',
        # Lazy binding may spill the reference value to the stack during the erasure check.
        link_args : ['-Wl,-z,now',
                     '-Wl,--wrap=packet_connect', '-Wl,--wrap=getpeername', '-Wl,--wrap=getpwuid',
                     '-Wl,--wrap=recvmsg',
                     '-Wl,--wrap=sd_bus_call', '-Wl,--wrap=getpwuid_r', '-Wl,--wrap=sd_id128_get_machine',
                     '-Wl,--wrap=sd_event_source_set_time',
                     '-Wl,--wrap=Esys_ReadPublic', '-Wl,--wrap=Esys_TR_SetAuth', '-Wl,--wrap=Esys_FlushContext',
                     '-Wl,--wrap=write', '-Wl,--wrap=fsync', '-Wl,--wrap=renameat2', '-Wl,--wrap=renameat',
                     '-Wl,--wrap=fstat64', '-Wl,--wrap=pread64', '-Wl,--wrap=read',
                     '-Wl,--wrap=openat64', '-Wl,--wrap=EVP_CIPHER_CTX_new', '-Wl,--wrap=EVP_Digest',
                     '-Wl,--wrap=pidfd_send_signal',
                     '-Wl,--wrap=PKCS5_PBKDF2_HMAC', '-Wl,--wrap=munmap',
                     '-Wl,--wrap=EVP_DecryptUpdate', '-Wl,--wrap=pidfd_open'],
        dependencies : [libsystemd, libcrypto, utf8proc, esys, sys, mu, swtpm_tcti],
)

test('interface', find_program('varlinkctl'),
     args : ['validate-idl', files('io.platformd.Key.varlink')])

platformd_key = executable('test-platformd-key', 'platformd-key.c', 'test-client-peer.c',
                          link_args : ['-Wl,--wrap=getpwnam', '-Wl,--wrap=getsockopt'],
                          dependencies : [libsystemd, utf8proc])

test('maintenance-interface', find_program('varlinkctl'),
     args : ['validate-idl', files('io.platformd.Key.Maintenance.varlink')])

test('maintenance-client', find_program('python3'),
     args : ['-I', '-B', files('test-maintenance-client.py'), platformd_key],
     timeout : 60)

foreach parent, suffix : test_parents
        parent_env = ['TEST_KEY_PARENT=' + parent]
        test('key' + suffix, find_program('sh'),
             args : [files('test-key.sh'), swtpm.full_path(), test_key],
             # Keep the allocator from overwriting freed memory before the erasure check.
             env : parent_env + ['MALLOC_PERTURB_=0'],
             timeout : 120)

        test('store' + suffix, find_program('sh'),
             args : [files('test-key.sh'), swtpm.full_path(), test_key, 'store'],
             env : parent_env,
             timeout : 120)

        test('restart' + suffix, find_program('python3'),
             args : ['-I', '-B', files('test-restart.py'), swtpm.full_path(), test_key],
             env : parent_env,
             timeout : 60)

        foreach group : ['pin', 'recovery', 'maintenance', 'rotation']
                test(group + suffix, find_program('sh'),
                     args : [files('test-key.sh'), swtpm.full_path(), test_key, group],
                     env : parent_env + ['MALLOC_PERTURB_=0', 'TEST_KEY_CLIENT=' + platformd_key.full_path()],
                     depends : platformd_key,
                     timeout : group == 'rotation' ? 1200 : 600)
        endforeach
endforeach
