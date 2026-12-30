/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct passwd* __wrap_getpwnam(const char *name) {
        static struct passwd pw;

        assert(strcmp(name, "platformd-keyd") == 0);
        if (getenv("TEST_KEY_NO_ACCOUNT"))
                return NULL;
        pw.pw_uid = geteuid();
        if (getenv("TEST_KEY_OTHER_UID"))
                pw.pw_uid = pw.pw_uid == 1 ? 2 : 1;
        return &pw;
}

int __real_getsockopt(int fd, int level, int option, void *value, socklen_t *size);

int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *size) {
        const char *listener = getenv("TEST_KEY_LISTENER");

        if (level == SOL_SOCKET && option == SO_PEERCRED && listener) {
                assert(*size == sizeof(struct ucred));
                *(struct ucred*) value = (struct ucred) {
                        .uid = 0,
                        .pid = strcmp(listener, "manager") == 0 ? 1 : 2,
                };
                return 0;
        }
        return __real_getsockopt(fd, level, option, value, size);
}
