/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <tss2/tss2_esys.h>

typedef struct TpmKey {
        TPM2B_PUBLIC public;
        TPM2B_PRIVATE wrapped;
        TPM2B_NAME parent, name;
        uint8_t salt[16], der[128];
        size_t der_size;
} TpmKey;

int tpm_enroll(ESYS_CONTEXT *ctx, const char *pin, TpmKey *ret_check);
int tpm_create(ESYS_CONTEXT *ctx, const TpmKey *check, const char *pin, TpmKey *ret_key);
int tpm_sign(ESYS_CONTEXT *ctx, const TpmKey *key, const char *pin, const uint8_t digest[32], uint8_t sig[80], size_t *ret_size);
int tpm_load(ESYS_CONTEXT *ctx, const TpmKey *key);
