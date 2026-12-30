# SPDX-License-Identifier: LGPL-2.1-or-later

key_symbols = files('libplatformd-key.sym')
libplatformd_key = shared_library(
        'platformd-key',
        'key.c',
        dependencies : libsystemd,
        link_args : ['-Wl,--version-script=' + meson.current_source_dir() / 'libplatformd-key.sym'],
        link_depends : key_symbols,
        version : meson.project_version(),
        soversion : '0',
        install : true,
)
install_headers('platformd/key.h', subdir : 'platformd')
import('pkgconfig').generate(libplatformd_key,
        name : 'libplatformd-key',
        description : 'Client library for application signing keys',
        requires : ['libsystemd >= 263'])

platformd_key_dep = declare_dependency(
        link_with : libplatformd_key,
        include_directories : include_directories('.'),
        dependencies : libsystemd,
)

if tests
        client_test = static_library('platformd-key-test', 'key.c', 'test-peer.c', dependencies : libsystemd)
        libplatformd_key_test_dep = declare_dependency(
                link_whole : client_test,
                link_args : ['-Wl,--wrap=sd_varlink_connect_address', '-Wl,--wrap=getpwnam_r',
                             '-Wl,--wrap=getsockopt', '-Wl,--wrap=sd_event_add_time_relative'],
                include_directories : include_directories('.'),
                dependencies : libsystemd,
        )
        client = executable('test-key-client', 'test-client.c', dependencies : libplatformd_key_test_dep)
        test('key-client', find_program('python3'),
             args : ['-I', '-B', files('test-client.py'), client], timeout : 45)
        test('key-abi', find_program('python3'),
             args : ['-I', '-B', files('test-abi.py'), libplatformd_key, files('test-consumer.c'),
                     meson.project_build_root() / 'meson-info/intro-installed.json', get_option('b_sanitize')],
             env : ['CC=' + meson.get_compiler('c').cmd_array()[-1]])
endif
