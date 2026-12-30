/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <errno.h>
#include <stdlib.h>
#include <tss2/tss2_tcti_device.h>

#define TPM_DEVICE "/dev/tpmrm0"

static inline int tpm_device_open(TSS2_TCTI_CONTEXT **ret) {
        TSS2_TCTI_CONTEXT *tcti;
        size_t size = 0;

        if (Tss2_Tcti_Device_Init(NULL, &size, TPM_DEVICE) != TSS2_RC_SUCCESS || !size)
                return -EIO;
        tcti = calloc(1, size);
        if (!tcti)
                return -ENOMEM;
        if (Tss2_Tcti_Device_Init(tcti, &size, TPM_DEVICE) != TSS2_RC_SUCCESS) {
                free(tcti);
                return -EIO;
        }
        *ret = tcti;
        return 0;
}
