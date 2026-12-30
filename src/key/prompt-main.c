/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "key-label.h"
#include "packet.h"
#include "prompt.h"
#include "service.h"

#include <poll.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>

static bool string_valid(const char *s, size_t n) {
        size_t length = strnlen(s, n);

        return length < n && memcmp(s + length, (char[257]) {}, n - length) == 0;
}

static bool valid(const PromptRequest *r) {
        struct timespec ts;

        if (r->version != PROMPT_VERSION || r->action > ACTION_RESET || r->damaged > 1 ||
            (r->n_keys > 256 && r->n_keys != UINT64_MAX) || r->size > 65536 ||
            memcmp(r->reserved, (uint8_t[6]) {}, sizeof r->reserved) ||
            !string_valid(r->label, sizeof r->label) || !string_valid(r->account, sizeof r->account) ||
            !label_is_valid(r->account))
                return false;
        if (*r->label || r->action == ACTION_SIGN || r->action == ACTION_CREATE ||
            (r->action == ACTION_REMOVE && !r->damaged))
                if (!label_is_valid(r->label))
                        return false;

        return clock_gettime(CLOCK_BOOTTIME, &ts) == 0 &&
               (uint64_t) ts.tv_sec * 1000000 + ts.tv_nsec / 1000 < r->deadline;
}

int main(void) {
        struct pollfd p = { .fd = STDIN_FILENO, .events = POLLIN };
        struct ucred u;
        socklen_t n = sizeof u;
        PromptRequest request;
        struct passwd *pw;
        char number[32];
        int display;

        if (prctl(PR_SET_DUMPABLE, 0) < 0 ||
            getsockopt(p.fd, SOL_SOCKET, SO_PEERCRED, &u, &n) < 0 || n != sizeof u)
                return EXIT_FAILURE;
        pw = getpwnam(KEYD_USER);
        if (!pw || pw->pw_uid != u.uid)
                return EXIT_FAILURE;
        pw = getpwnam(PROMPT_USER);
        if (!pw || pw->pw_uid != geteuid() || pw->pw_uid == u.uid || pw->pw_uid == 0)
                return EXIT_FAILURE;
        if (poll(&p, 1, 5000) <= 0 || packet_receive(p.fd, &request, sizeof request, &display, (uid_t) -1) < 0)
                return EXIT_FAILURE;
        snprintf(number, sizeof number, "%d", display);
        if (!valid(&request) ||
            setenv("GDK_BACKEND", "wayland", 1) < 0 ||
            setenv("GSK_RENDERER", "cairo", 1) < 0 ||
            setenv("GSETTINGS_BACKEND", "memory", 1) < 0 ||
            setenv("WAYLAND_SOCKET", number, 1) < 0) {
                close(display);
                return EXIT_FAILURE;
        }
        return prompt_run(p.fd, &request) < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
