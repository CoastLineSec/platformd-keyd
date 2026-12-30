/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"

#include <endian.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <tss2/tss2_tpm2_types.h>

static uint32_t read_be32(const uint8_t *p) {
        uint32_t v;

        memcpy(&v, p, sizeof v);
        return be32toh(v);
}

/* systemd-creds may provision a missing storage parent. Allow transient
 * objects and sessions, but neither hierarchy changes nor persistence. */
static bool permitted(TPM2_CC code) {
        switch (code) {
        case TPM2_CC_GetCapability:
        case TPM2_CC_TestParms:
        case TPM2_CC_GetRandom:
        case TPM2_CC_ReadPublic:
        case TPM2_CC_StartAuthSession:
        case TPM2_CC_FlushContext:
        case TPM2_CC_Create:
        case TPM2_CC_Load:
        case TPM2_CC_Unseal:
        case TPM2_CC_PolicyGetDigest:
        case TPM2_CC_PCR_Read:
                return true;
        default:
                return false;
        }
}

typedef struct CredentialContext {
        TSS2_TCTI_CONTEXT_COMMON_V1 common;
        TSS2_TCTI_CONTEXT *device;
        bool startup;
} CredentialContext;

static TSS2_RC transmit(TSS2_TCTI_CONTEXT *ctx, size_t n, const uint8_t *command) {
        CredentialContext *c = (CredentialContext*) ctx;

        if (!command || n < 10 || read_be32(command + 2) != n)
                return TSS2_TCTI_RC_BAD_VALUE;
        if (c->startup)
                return TSS2_TCTI_RC_BAD_SEQUENCE;
        if (read_be32(command + 6) == TPM2_CC_Startup) {
                c->startup = true;
                return TSS2_RC_SUCCESS;
        }
        if (!permitted(read_be32(command + 6)))
                return TSS2_TCTI_RC_NOT_PERMITTED;
        return Tss2_Tcti_Transmit(c->device, n, command);
}

static TSS2_RC receive(TSS2_TCTI_CONTEXT *ctx, size_t *n, uint8_t *data, int32_t timeout) {
        CredentialContext *c = (CredentialContext*) ctx;
        /* The firmware starts the TPM. Report an already initialized TPM to
         * systemd-creds rather than sending Startup a second time. */
        static const uint8_t initialized[] = { 0x80, 1, 0, 0, 0, 10, 0, 0, 1, 0 };

        if (!c->startup)
                return Tss2_Tcti_Receive(c->device, n, data, timeout);
        if (!n)
                return TSS2_TCTI_RC_BAD_REFERENCE;
        if (data) {
                if (*n < sizeof initialized)
                        return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
                memcpy(data, initialized, sizeof initialized);
                c->startup = false;
        }
        *n = sizeof initialized;
        return TSS2_RC_SUCCESS;
}

static void finalize(TSS2_TCTI_CONTEXT *ctx) {
        CredentialContext *c = (CredentialContext*) ctx;

        Tss2_Tcti_Finalize(c->device);
        free(c->device);
        c->device = NULL;
}

static TSS2_RC initialize(TSS2_TCTI_CONTEXT *ctx, size_t *n, const char *config) {
        CredentialContext *c = (CredentialContext*) ctx;

        if (!n || (config && *config))
                return TSS2_TCTI_RC_BAD_VALUE;
        if (!ctx) {
                *n = sizeof *c;
                return TSS2_RC_SUCCESS;
        }
        if (*n < sizeof *c)
                return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
        *c = (CredentialContext) {
                .common = {
                        .magic = UINT64_C(0x706c6174666f726d),
                        .version = 1,
                        .transmit = transmit,
                        .receive = receive,
                        .finalize = finalize,
                },
        };
        return setup_open(&c->device) < 0 ? TSS2_TCTI_RC_IO_ERROR : TSS2_RC_SUCCESS;
}

__attribute__((visibility("default")))
const TSS2_TCTI_INFO* Tss2_Tcti_Info(void) {
        static const TSS2_TCTI_INFO info = {
                .version = 1,
                .name = "platformd-keyd",
                .description = "TPM2 credential transport",
                .config_help = "",
                .init = initialize,
        };

        return &info;
}
