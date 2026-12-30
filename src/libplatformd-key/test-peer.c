/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <systemd/sd-varlink.h>

int __real_sd_varlink_connect_address(sd_varlink **ret, const char *address);
int __real_getsockopt(int fd, int level, int option, void *value, socklen_t *size);
int __real_sd_event_add_time_relative(sd_event *event, sd_event_source **ret, clockid_t clock,
                                      uint64_t usec, uint64_t accuracy, sd_event_time_handler_t callback, void *userdata);

int __wrap_sd_event_add_time_relative(sd_event *event, sd_event_source **ret, clockid_t clock,
                                      uint64_t usec, uint64_t accuracy, sd_event_time_handler_t callback, void *userdata) {
        assert(clock == CLOCK_BOOTTIME && usec == 30000000);
        return __real_sd_event_add_time_relative(event, ret, clock, getenv("PD_KEY_TEST_TIMEOUT") ? 10000 : usec,
                                                  accuracy, callback, userdata);
}

int __wrap_sd_varlink_connect_address(sd_varlink **ret, const char *address) {
        const char *path = getenv("PD_KEY_TEST_SOCKET");

        assert(strcmp(address, "/run/platformd-keyd/io.platformd.Key") == 0);
        if (!path || path[0] != '/')
                return -ENOENT;
        return __real_sd_varlink_connect_address(ret, path);
}

int __wrap_getpwnam_r(const char *name, struct passwd *pw, char *buf, size_t size, struct passwd **ret) {
        assert(strcmp(name, "platformd-keyd") == 0);
        *pw = (struct passwd) { .pw_uid = geteuid() + !!getenv("PD_KEY_TEST_FOREIGN") };
        *ret = pw;
        return 0;
}

int __wrap_getsockopt(int fd, int level, int option, void *value, socklen_t *size) {
        if (level == SOL_SOCKET && option == SO_PEERCRED && getenv("PD_KEY_TEST_MANAGER")) {
                assert(*size == sizeof(struct ucred));
                *(struct ucred*) value = (struct ucred) { .uid = 0, .pid = 1 };
                return 0;
        }
        return __real_getsockopt(fd, level, option, value, size);
}
