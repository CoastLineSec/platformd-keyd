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
        AFTER_RESULT,
        _WORKER_FAULT_MAX,
} WorkerFault;

typedef struct TestTpm {
        TpmDevice device;
        ESYS_CONTEXT *ctx;
        TSS2_TCTI_CONTEXT *tcti;
        int sockets[2];
        pid_t owner, worker_pid;
        unsigned n_workers;
        TPM2_RC last_rc;
        TPM2_PT property;
        uint32_t value;
        TPM2_CC fail_command;
        TPM2_RC fail_rc;
        unsigned fail_at;
        unsigned expect_properties, expect_derivations;
        WorkerFault fault;
        bool by_signal, kill_on_reply, unexpected_cleanup, hang, ignore_term, stalled;
        struct Resource *resource;
} TestTpm;

struct Manager;
void test_broker(struct Manager *manager, const uint8_t id[32], const char *pin, const char *dir);

void test_tpm_init_device(TestTpm *tpm);
void test_tpm_pin(TestTpm *tpm, const char *pin);
int test_tpm_change(TestTpm *tpm, TpmKey *keys, size_t n, const char *pin, const char *next);
void test_tpm_fail_worker(TestTpm *tpm, WorkerFault fault, bool by_signal);
void test_tpm_hang_worker(TestTpm *tpm, bool ignore_term);
TPMI_ALG_PUBLIC test_tpm_parent_type(void);
int test_tpm_start(TestTpm *tpm, const char *path);
int test_tpm_reopen(TestTpm *tpm, const char *path);
int test_tpm_idle(TestTpm *tpm);
int test_tpm_failures(TestTpm *tpm, uint32_t expected);
void test_tpm_stop(TestTpm *tpm);
void test_tpm_parent(TestTpm *enrolled, TestTpm *other, const TpmKey *check, const char *pin);
void test_tpm_changed_parent(TestTpm *tpm, const TpmKey *check, const TpmKey *key, const char *pin);
void test_tpm_isolation(TestTpm *tpm, const TpmKey *key, const char *pin);
void test_auth_erased(const TpmKey *key, const char *pin, bool wrong);
void test_pin_erased(const char *pin);
void test_prompt_pin_erased(const char *pin);
int tpm_enroll(TpmDevice *device, const char *pin, TpmKey *ret_check);
int tpm_create(TpmDevice *device, const TpmKey *check, const char *pin, TpmKey *ret_key);
int tpm_sign(TpmDevice *device, const TpmKey *key, const char *pin, const uint8_t digest[32], uint8_t sig[80], size_t *ret_size);
int tpm_load(ESYS_CONTEXT *ctx, const TpmKey *key);
