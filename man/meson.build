# SPDX-License-Identifier: LGPL-2.1-or-later

xsltproc = find_program('xsltproc', required : get_option('man'))
if not xsltproc.found()
        subdir_done()
endif

manpages = [
        ['platformd-key', '1', []],
        ['platformd-keyd.service', '8', ['platformd-keyd.8']],
        ['platformd-keyd-setup', '8', []],
]

foreach page : manpages
        stem = page[0]
        section = page[1]
        custom_target(
                stem + '.' + section,
                input : stem + '.xml',
                output : [stem + '.' + section] + page[2],
                command : [
                        xsltproc, '--nonet', '--xinclude',
                        '--stringparam', 'man.output.quietly', '1',
                        '--stringparam', 'man.authors.section.enabled', '0',
                        '--stringparam', 'man.copyright.section.enabled', '0',
                        '-o', '@OUTPUT0@',
                        'http://docbook.sourceforge.net/release/xsl/current/manpages/docbook.xsl',
                        '@INPUT@',
                ],
                install : true,
                install_dir : get_option('mandir') / ('man' + section),
        )
endforeach
