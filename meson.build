# SPDX-License-Identifier: LGPL-2.1-or-later
project('platformd', 'c',
        version : '0.1.0',
        license : 'LGPL-2.1-or-later',
        meson_version : '>= 1.1',
        default_options : [
                'c_std=gnu11',
                'warning_level=2',
        ])

add_project_arguments('-D_GNU_SOURCE', '-Wno-unused-parameter',
                      '-DPROGRAM_VERSION="@0@"'.format(meson.project_version()), language : 'c')

daemon = get_option('daemon')
library = get_option('library')
tests = get_option('tests')
examples = get_option('examples').enabled() or (get_option('examples').auto() and daemon and library)
if not daemon and not library
        error('At least one of the service and the client library is required.')
endif
if examples and not library
        error('The examples require libplatformd-key.')
endif
if get_option('prompt').enabled() and not daemon
        error('The PIN prompt requires platformd-keyd.')
endif

libsystemd = dependency('libsystemd', version : '>= 263')
if daemon or examples
        libcrypto = dependency('libcrypto', version : '>= 3')
endif
if library
        subdir('src/libplatformd-key')
endif
if daemon
        utf8proc = dependency('libutf8proc')
        esys = dependency('tss2-esys')
        sys = dependency('tss2-sys')
        mu = dependency('tss2-mu')
        tcti_device = dependency('tss2-tcti-device')
        systemd = dependency('systemd', required : false)
        gtk = dependency('gtk4-wayland', required : get_option('prompt'))
        prompt = gtk.found()

        if tests
                swtpm_tcti = dependency('tss2-tcti-swtpm')
                swtpm = find_program('swtpm')
                test_parents = {'ecc' : '', 'rsa' : '-rsa'}
        endif

        subdir('src/key')
        subdir('src/setup')
        if tests and prompt
                subdir('test/wayland')
        endif
endif
if examples
        subdir('examples')
endif
subdir('man')

if not daemon
        subdir_done()
endif

install_data('src/key/io.platformd.Key.varlink', 'src/key/io.platformd.Key.Maintenance.varlink',
             install_dir : get_option('datadir') / 'varlink')

system_unit_dir = systemd.found() ? systemd.get_variable(pkgconfig : 'systemdsystemunitdir') : get_option('prefix') / 'lib/systemd/system'
sysusers_dir = systemd.found() ? systemd.get_variable(pkgconfig : 'sysusersdir') : get_option('prefix') / 'lib/sysusers.d'
conf = configuration_data()
conf.set('LIBEXECDIR', get_option('prefix') / get_option('libexecdir'))
conf.set('PROMPT_UNITS', prompt ? 'Wants=platformd-keyd-agent.socket platformd-key-prompt.socket' : '')
service = configure_file(
        input : 'units/platformd-keyd.service.in',
        output : 'platformd-keyd.service',
        configuration : conf,
        install_dir : system_unit_dir,
)
install_data('units/platformd-keyd.socket', 'units/platformd-keyd-maintenance.socket',
             install_dir : system_unit_dir)
install_data('sysusers.d/platformd-keyd.conf', install_dir : sysusers_dir)

if prompt
        user_unit_dir = systemd.found() ? systemd.get_variable(pkgconfig : 'systemduserunitdir') : get_option('prefix') / 'lib/systemd/user'
        prompt_service = configure_file(input : 'units/platformd-key-prompt@.service.in',
                                        output : 'platformd-key-prompt@.service',
                                        configuration : conf, install : true, install_dir : system_unit_dir)
        agent_service = configure_file(input : 'units/platformd-key-agent.service.in',
                                       output : 'platformd-key-agent.service',
                                       configuration : conf, install : true, install_dir : user_unit_dir)
        install_data('units/platformd-key-prompt.socket', 'units/platformd-keyd-agent.socket',
                     install_dir : system_unit_dir)
        install_data('sysusers.d/platformd-key-prompt.conf', install_dir : sysusers_dir)
        if tests
                test('prompt-units', find_program('python3'),
                     args : ['-I', '-B', files('units/test-prompt-units.py'), service, prompt_service, agent_service,
                             get_option('prefix') / get_option('libexecdir')])
        endif
endif

if tests
        test('units', find_program('python3'),
             args : ['-I', '-B', files('units/test-units.py'), service, get_option('prefix') / get_option('libexecdir')])
endif
