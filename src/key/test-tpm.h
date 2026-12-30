/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

#include <stdbool.h>

typedef enum WorkerFault {
        WORKER_OK,
        AFTER_SESSION,
        AFTER_LOAD,
        BEFORE_LOAD_REPLY,
        BEFORE_SIGN_REPLY,
        _WORKER_FAULT_MAX,
} WorkerFault;

typedef struct TestTpm {
        TpmDevice device;
        ESYS_CONTEXT *ctx;
        TSS2_TCTI_CONTEXT *tcti;
        int sockets[2];
        pid_t owner;
        unsigned n_workers;
        TPM2_RC last_rc;
        WorkerFault fault;
        bool by_signal, unexpected_cleanup;
} TestTpm;

void test_tpm_init_device(TestTpm *tpm);
void test_tpm_fail_worker(TestTpm *tpm, WorkerFault fault, bool by_signal);
int test_tpm_start(TestTpm *tpm, const char *path);
int test_tpm_idle(TestTpm *tpm);
int test_tpm_failures(TestTpm *tpm, uint32_t expected);
void test_tpm_stop(TestTpm *tpm);
void test_tpm_parent(TestTpm *enrolled, TestTpm *other, const TpmKey *check, const char *pin);
void test_tpm_isolation(TestTpm *tpm, const TpmKey *key, const char *pin);
void test_auth_erased(const TpmKey *key, const char *pin, bool wrong);
