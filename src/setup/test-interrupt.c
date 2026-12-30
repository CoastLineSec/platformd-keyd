/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "../key/tpm.h"

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int __real_fsync(int fd);
int __real_mlockall(int flags);
int __real_mkdirat(int dir, const char *name, mode_t mode);
int __real_renameat2(int dir, const char *from, int dest, const char *to, unsigned flags);
int __real_tpm_read_parent(ESYS_CONTEXT *ctx, TPM2B_NAME *ret);
ssize_t __real_read(int fd, void *buf, size_t size);

int __wrap_mlockall(int flags) {
        if (flags != (MCL_CURRENT|MCL_FUTURE))
                abort();
        if (getenv("TEST_LOCK_FAILURE")) {
                errno = ENOMEM;
                return -1;
        }
        /* Root in a user namespace is subject to the host lock limit. */
        if (__real_mlockall(flags) < 0 && errno != ENOMEM && errno != EPERM)
                return -1;
        return 0;
}

int __wrap_tpm_read_parent(ESYS_CONTEXT *ctx, TPM2B_NAME *ret) {
        static unsigned reads;
        int r = __real_tpm_read_parent(ctx, ret);

        if (r >= 0 && ++reads == 2 && getenv("TEST_PARENT_CHANGED"))
                ret->name[2] ^= 1;
        return r;
}

ssize_t __wrap_read(int fd, void *buf, size_t size) {
        struct stat st;
        ssize_t n = __real_read(fd, buf, size);

        /* The decrypted credential arrives on a pipe from systemd-creds. */
        if (n > 0 && getenv("TEST_CREDENTIAL_CHANGED") && fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode))
                ((uint8_t*) buf)[0] ^= 1;
        return n;
}

static int checkpoint(int r) {
        static unsigned count;
        const char *arg = getenv("TEST_INTERRUPT");

        if (r == 0 && arg && ++count == strtoul(arg, NULL, 10))
                raise(SIGKILL);
        return r;
}

int __wrap_fsync(int fd) {
        return checkpoint(__real_fsync(fd));
}

int __wrap_mkdirat(int dir, const char *name, mode_t mode) {
        return checkpoint(__real_mkdirat(dir, name, mode));
}

int __wrap_renameat2(int dir, const char *from, int dest, const char *to, unsigned flags) {
        return checkpoint(__real_renameat2(dir, from, dest, to, flags));
}
