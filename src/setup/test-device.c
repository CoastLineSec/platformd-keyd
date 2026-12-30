/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"

#include <endian.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tss2/tss2_tcti_swtpm.h>

static TSS2_TCTI_TRANSMIT_FCN device_transmit;
static TSS2_TCTI_RECEIVE_FCN device_receive;
static bool retry;

static TSS2_RC monitor(TSS2_TCTI_CONTEXT *ctx, size_t n, const uint8_t *data) {
        uint32_t code, handle;

        if (n < 14)
                abort();
        memcpy(&code, data + 6, sizeof code);
        memcpy(&handle, data + 10, sizeof handle);
        switch (be32toh(code)) {
        case TPM2_CC_GetCapability:
        case TPM2_CC_ReadPublic:
        case TPM2_CC_FlushContext:
                break;
        case TPM2_CC_StartAuthSession:
                if (be32toh(handle) != 0x81000001)
                        abort();
                fputs("Starting salted session.\n", stderr);
                break;
        case TPM2_CC_DictionaryAttackLockReset:
                if (be32toh(handle) != TPM2_RH_LOCKOUT || n < 22 || data[18] != TPM2_HT_HMAC_SESSION)
                        abort();
                fputs("Submitting reset.\n", stderr);
                if (getenv("TEST_RESET_RETRY")) {
                        retry = true;
                        return TSS2_RC_SUCCESS;
                }
                break;
        default:
                abort();
        }
        return device_transmit(ctx, n, data);
}

static TSS2_RC receive(TSS2_TCTI_CONTEXT *ctx, size_t *n, uint8_t *data, int32_t timeout) {
        static const uint8_t response[] = { 0x80, 1, 0, 0, 0, 10, 0, 0, TPM2_RC_RETRY >> 8, TPM2_RC_RETRY & 0xff };

        if (!retry)
                return device_receive(ctx, n, data, timeout);
        if (data) {
                if (*n < sizeof response)
                        abort();
                memcpy(data, response, sizeof response);
                retry = false;
        }
        *n = sizeof response;
        return TSS2_RC_SUCCESS;
}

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
        if (getenv("TEST_RESET")) {
                device_transmit = TSS2_TCTI_TRANSMIT(tcti);
                device_receive = TSS2_TCTI_RECEIVE(tcti);
                TSS2_TCTI_TRANSMIT(tcti) = monitor;
                TSS2_TCTI_RECEIVE(tcti) = receive;
        }
        *ret = tcti;
        return 0;
}
