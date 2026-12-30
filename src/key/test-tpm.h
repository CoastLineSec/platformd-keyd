/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

#include <stdbool.h>

typedef struct TestTpm {
        ESYS_CONTEXT *ctx;
        TSS2_TCTI_CONTEXT *tcti;
} TestTpm;

int test_tpm_start(TestTpm *tpm, const char *path);
int test_tpm_idle(TestTpm *tpm);
int test_tpm_failures(TestTpm *tpm, uint32_t expected);
void test_tpm_stop(TestTpm *tpm);
void test_tpm_parent(TestTpm *enrolled, TestTpm *other, const TpmKey *check, const char *pin);
void test_auth_erased(const TpmKey *key, const char *pin, bool wrong);
