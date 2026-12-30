/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "prompt.h"
#include "service.h"

#include <pwd.h>
#include <unistd.h>

uid_t __wrap_geteuid(void) {
        return getuid() == 1 ? 2 : 1;
}

struct passwd* __wrap_getpwnam(const char *name) {
        static struct passwd pw;

        if (strcmp(name, PROMPT_USER) == 0)
                pw.pw_uid = __wrap_geteuid();
        else if (strcmp(name, KEYD_USER) == 0)
                pw.pw_uid = getuid();
        else
                return NULL;
        return &pw;
}
