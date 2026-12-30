/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "packet.h"
#include "prompt.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int display_connect(const struct sockaddr_un *sa) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

        if (fd < 0)
                return -errno;
        if (connect(fd, (const struct sockaddr*) sa, sizeof *sa) < 0) {
                int r = -errno;

                close(fd);
                return r;
        }
        return fd;
}

int agent_serve(int fd, const struct sockaddr_un *sa) {
        struct pollfd p = { .fd = fd, .events = POLLIN };

        for (;;) {
                uint32_t version;
                int display, channel, r;

                if (poll(&p, 1, -1) < 0)
                        return -errno;
                r = packet_receive(fd, &version, sizeof version, &channel, (uid_t) -1);
                if (r < 0)
                        return r;
                if (version != PROMPT_VERSION) {
                        close(channel);
                        return -EPROTO;
                }

                display = display_connect(sa);
                if (display >= 0) {
                        (void) packet_send(channel, &version, sizeof version, display);
                        close(display);
                }
                close(channel);
        }
}

int main(void) {
        const char *name = secure_getenv("WAYLAND_DISPLAY");
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        struct stat st;
        unsigned delay = 1;
        char dir[64];

        if (!name || !*name)
                return EXIT_SUCCESS;
        snprintf(dir, sizeof dir, "/run/user/%u/", getuid());
        if (strncmp(name, dir, strlen(dir)) == 0)
                name += strlen(dir);
        if (!*name || strchr(name, '/') ||
            snprintf(sa.sun_path, sizeof sa.sun_path, "%s%s", dir, name) >= (int) sizeof sa.sun_path)
                return EXIT_FAILURE;

        for (;;) {
                if (lstat(sa.sun_path, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == getuid()) {
                        int fd = packet_connect(AGENT_SOCKET);

                        if (fd >= 0) {
                                struct timespec start, end;
                                bool timed = clock_gettime(CLOCK_BOOTTIME, &start) == 0;

                                (void) agent_serve(fd, &sa);
                                close(fd);
                                if (timed && clock_gettime(CLOCK_BOOTTIME, &end) == 0 &&
                                    end.tv_sec - start.tv_sec >= 5)
                                        delay = 1;
                        }
                }
                sleep(delay);
                delay = delay >= 30 ? 60 : delay * 2;
        }
}
