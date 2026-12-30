/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
        TpmDevice device = { .open = device_open };
        Manager manager = { .device = &device };
        int r;

        if (argc == 2 && strcmp(argv[1], "--help") == 0) {
                puts("platformd-keyd [--retire=UID]\n\nManage application signing keys.");
                return EXIT_SUCCESS;
        }
        if (argc == 1)
                r = service_run(&manager);
        else if (argc == 2 && strncmp(argv[1], "--retire=", 9) == 0)
                r = service_retire(argv[1] + 9);
        else {
                fputs("Invalid arguments.\n", stderr);
                return EXIT_FAILURE;
        }

        if (r < 0)
                fprintf(stderr, "Key service failed: %s\n", strerror(-r));
        return r < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}
