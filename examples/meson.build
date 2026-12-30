# SPDX-License-Identifier: LGPL-2.1-or-later

executable('key-example', 'key-example.c', dependencies : [platformd_key_dep, libcrypto])
install_data('key-example.c', 'key-example.py', 'key-server.py',
             install_dir : get_option('datadir') / 'doc/platformd-keyd/examples')

if tests
        find_program('openssl')
        test('example-server', find_program('python3'), args : ['-I', '-B', files('test-server.py')])
        if daemon
                example_client = executable('test-key-example', 'key-example.c',
                                            dependencies : [libplatformd_key_test_dep, libcrypto])
                foreach parent, suffix : test_parents
                        test('examples' + suffix, find_program('sh'),
                             args : [files('../src/key/test-key.sh'), swtpm.full_path(), test_key, 'examples'],
                             env : ['TEST_KEY_PARENT=' + parent,
                                    'TEST_KEY_EXAMPLES=' + (meson.current_source_dir() / 'test-examples.py'),
                                    'TEST_KEY_EXAMPLE_CLIENT=' + example_client.full_path()],
                             depends : example_client,
                             timeout : 90)
                endforeach
        endif
endif
