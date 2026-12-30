test_key = executable(
        'test-key',
        'keyd.c',
        'tpm.c',
        'key-client.c',
        'test-tpm.c',
        'test-resource.c',
        'test-key.c',
        'test-erasure.c',
        link_args : ['-Wl,--wrap=Esys_ReadPublic', '-Wl,--wrap=Esys_TR_SetAuth', '-Wl,--wrap=Esys_FlushContext'],
        dependencies : [libsystemd, libcrypto, utf8proc, esys, sys, mu, swtpm_tcti],
)

test('key', find_program('sh'),
     args : [files('test-key.sh'), swtpm.full_path(), test_key],
     # Allocator fill would erase released authorizations before the test can check them.
     env : ['MALLOC_PERTURB_=0'],
     timeout : 60)

test('interface', find_program('varlinkctl'),
     args : ['validate-idl', files('io.platformd.Key.varlink')])
