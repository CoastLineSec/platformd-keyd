project('platformd', 'c',
        version : '0.0.0',
        license : 'LGPL-2.1-or-later',
        meson_version : '>= 1.1',
        default_options : [
                'c_std=gnu11',
                'warning_level=2',
        ])

add_project_arguments('-D_GNU_SOURCE', '-Wno-unused-parameter',
                      '-DPROGRAM_VERSION="@0@"'.format(meson.project_version()), language : 'c')

libsystemd = dependency('libsystemd', version : '>= 263')
libcrypto = dependency('libcrypto', version : '>= 3')
utf8proc = dependency('libutf8proc')
esys = dependency('tss2-esys')
sys = dependency('tss2-sys')
mu = dependency('tss2-mu')
swtpm_tcti = dependency('tss2-tcti-swtpm')
swtpm = find_program('swtpm')

subdir('src/key')
