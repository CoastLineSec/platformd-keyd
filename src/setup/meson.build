# SPDX-License-Identifier: LGPL-2.1-or-later

setup_sources = files('setup.c', 'storage.c', 'lockout.c', '../key/tpm.c')
setup_deps = [libsystemd, libcrypto, esys, sys, mu]
executable('platformd-keyd-setup', setup_sources, 'device.c',
           dependencies : setup_deps + [tcti_device], install : true)
# systemd-creds loads the transports into an unsanitized process.
shared_module('tss2-tcti-platformd-keyd', 'credential.c', 'device.c',
              name_suffix : 'so.0', gnu_symbol_visibility : 'hidden',
              dependencies : tcti_device, override_options : ['b_sanitize=none'], install : true)

if tests
        setup_tool = executable('test-setup', setup_sources, 'test-device.c', 'test-interrupt.c',
                                c_args : '-DTEST_SETUP',
                                link_args : ['-Wl,--wrap=mkdirat', '-Wl,--wrap=fsync', '-Wl,--wrap=renameat2',
                                             '-Wl,--wrap=tpm_read_parent', '-Wl,--wrap=read', '-Wl,--wrap=mlockall'],
                                dependencies : setup_deps + [swtpm_tcti])
        setup_tcti = shared_module('tss2-tcti-test-platformd-keyd', 'credential.c', 'test-device.c',
                                  name_suffix : 'so.0', gnu_symbol_visibility : 'hidden',
                                  dependencies : swtpm_tcti, override_options : ['b_sanitize=none'])
        foreach parent, suffix : test_parents
                test('setup' + suffix, find_program('python3'),
                     args : ['-I', '-B', files('test-setup.py'), swtpm.full_path(), setup_tool, setup_tcti, test_service],
                     env : ['TEST_KEY_PARENT=' + parent],
                     timeout : 120)
        endforeach
endif
