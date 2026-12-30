/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "service.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static bool hold, hang_worker, approved;
static int held = -1;

static int open_device(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        if (approved && hang_worker) {
                fputs("Waiting in test worker.\n", stderr);
                for (;;)
                        pause();
        }
        return device_open(device, ret);
}

static int present(const Operation *o, void *userdata) {
        Decision decision = { .approve = 1 };
        int pair[2], r;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC, 0, pair) < 0)
                return -errno;
        if (hold) {
                if (held >= 0)
                        close(held);
                held = pair[1];
                fputs("Waiting for test approval.\n", stderr);
                return pair[0];
        }
        approved = true;
        r = operation_hash(o, decision.commitment);
        if (o->action == ACTION_SIGN || o->action == ACTION_CREATE)
                strcpy(decision.pin, "41958326");
        if (o->action == ACTION_ENROLL)
                strcpy(decision.new_pin, "41958326");
        if (r >= 0 && send(pair[1], &decision, sizeof decision, MSG_NOSIGNAL) != sizeof decision)
                r = -EIO;
        explicit_bzero(&decision, sizeof decision);
        close(pair[1]);
        if (r < 0)
                close(pair[0]);
        return r < 0 ? r : pair[0];
}

int main(int argc, char **argv) {
        TpmDevice device = { .open = open_device };
        Manager manager = { .device = &device, .present = present };
        struct stat st;
        int r;

        if (lstat("/run/platformd-keyd-test", &st) < 0 || st.st_uid != 0 ||
            !S_ISREG(st.st_mode) || (st.st_mode & 07777) != 0444)
                return EXIT_FAILURE;
        if (argc == 2 && strcmp(argv[1], "--hold") == 0)
                hold = true;
        else if (argc == 2 && strcmp(argv[1], "--hang-worker") == 0)
                hang_worker = true;
        else if (argc != 1)
                return EXIT_FAILURE;

        r = service_run(&manager);
        if (held >= 0)
                close(held);
        return r < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
