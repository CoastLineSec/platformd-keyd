/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <tss2/tss2_tcti_swtpm.h>

int setup_open(TSS2_TCTI_CONTEXT **ret) {
        const char *path = getenv("TEST_SWTPM");
        TSS2_TCTI_CONTEXT *tcti;
        size_t size = 0;

        if (!path || strncmp(path, "path=/tmp/", 10) != 0 ||
            Tss2_Tcti_Swtpm_Init(NULL, &size, path) != TSS2_RC_SUCCESS || !size)
                return -EIO;
        tcti = calloc(1, size);
        if (!tcti)
                return -ENOMEM;
        if (Tss2_Tcti_Swtpm_Init(tcti, &size, path) != TSS2_RC_SUCCESS) {
                free(tcti);
                return -EIO;
        }
        *ret = tcti;
        return 0;
}
