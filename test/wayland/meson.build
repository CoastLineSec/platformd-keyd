# SPDX-License-Identifier: LGPL-2.1-or-later

scanner = find_program('wayland-scanner')
xdg_shell = dependency('wayland-protocols').get_variable(pkgconfig : 'pkgdatadir') / 'stable/xdg-shell/xdg-shell.xml'
shell_header = custom_target('xdg-shell-server-protocol.h',
                             input : xdg_shell,
                             output : 'xdg-shell-server-protocol.h',
                             command : [scanner, 'server-header', '@INPUT@', '@OUTPUT@'])
shell_code = custom_target('xdg-shell-protocol.c',
                           input : xdg_shell,
                           output : 'xdg-shell-protocol.c',
                           command : [scanner, 'private-code', '@INPUT@', '@OUTPUT@'])
compositor = executable('test-compositor', 'test-compositor.c', shell_header, shell_code,
                        dependencies : [dependency('wayland-server'), dependency('xkbcommon'), dependency('cairo')])

test('prompt-rendering', find_program('python3'),
     args : ['-I', '-B', files('test-rendering.py'), compositor, test_prompt,
             meson.current_build_dir() / 'screenshots'],
     timeout : 120)
