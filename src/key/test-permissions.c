/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "store.h"
#include "test-permissions.h"
#include "test-store.h"
#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static const struct stat *foreign;
static int credential_fd = -1;
static void *credential_address;
static int (*open_device)(TpmDevice*, TSS2_TCTI_CONTEXT**);

int __real_fstat64(int fd, struct stat *st);
ssize_t __real_pread64(int fd, void *p, size_t size, off_t offset);

int __wrap_fstat64(int fd, struct stat *st) {
        int r = __real_fstat64(fd, st);

        if (r >= 0 && foreign && st->st_dev == foreign->st_dev && st->st_ino == foreign->st_ino)
                st->st_uid ^= 1;
        return r;
}

ssize_t __wrap_pread64(int fd, void *p, size_t size, off_t offset) {
        if (fd == credential_fd) {
                assert(size == 32 && offset == 0);
                credential_address = p;
        }
        return __real_pread64(fd, p, size, offset);
}

static int check_worker(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        unsigned char page;

        /* Check the mapping before opening the TPM connection allocates memory. */
        assert(mincore(credential_address, 1, &page) < 0 && errno == ENOMEM);
        return open_device(device, ret);
}

static void test_directory(int root, int dir, int credential) {
        struct stat st;
        Store *store;

        assert(fstat(dir, &st) == 0);
        foreign = &st;
        assert(store_open(root, credential, 1000, 123, NULL, &store) == -EPERM);
        foreign = NULL;
        assert(fchmod(dir, 0750) == 0);
        assert(store_open(root, credential, 1000, 123, NULL, &store) == -EPERM);
        assert(fchmod(dir, 0700) == 0);
}

void test_permissions(TpmDevice *device, const TpmKey *check, const TpmKey *key, const char *pin, const char *test_root) {
        const uint8_t id[32] = { [31] = 1 };
        uint8_t signature[80];
        char name[69], label[97];
        int dir, root, account, credential;
        unsigned char page;
        struct stat st;
        size_t size;
        Store *store;
        TpmKey found;

        dir = open(test_root, O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        assert(dir >= 0 && mkdirat(dir, "permissions", 0700) == 0);
        root = openat(dir, "permissions", O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        close(dir);
        assert(root >= 0);
        credential = test_credential_new();
        assert(store_open(root, credential, 1000, 123, check, &store) == 0);
        assert(store_put(store, id, key, "Test") == 0);
        store_free(store);
        account = openat(root, "uid-1000", O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        assert(account >= 0);
        test_directory(root, root, credential);
        test_directory(root, account, credential);

        credential_fd = credential;
        assert(store_open(root, credential, 1000, 123, NULL, &store) == 0);
        credential_fd = -1;
        close(credential);
        assert(credential_address && mincore(credential_address, 1, &page) == 0);

        assert(snprintf(name, sizeof name, "%064x.key", 1) == 68);
        assert(fstatat(account, name, &st, AT_SYMLINK_NOFOLLOW) == 0);
        foreign = &st;
        assert(store_get(store, id, &found, label) < 0);
        foreign = NULL;
        assert(fchmodat(account, name, 0640, 0) == 0);
        assert(store_get(store, id, &found, label) < 0);
        assert(fchmodat(account, name, 0600, 0) == 0);
        assert(store_get(store, id, &found, label) == 0);

        open_device = device->open;
        device->open = check_worker;
        assert(tpm_sign(device, &found, pin, (uint8_t[32]) {}, signature, &size) == 0);
        device->open = open_device;
        assert(mincore(credential_address, 1, &page) == 0);
        credential_address = NULL;
        explicit_bzero(&found, sizeof found);
        store_free(store);
        close(account);
        close(root);
}
