/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <systemd/sd-event.h>
#include <tss2/tss2_esys.h>

#define TPM_KDF_PBKDF2_SHA256 1U
#define TPM_ITERATIONS_MIN 100000U
#define TPM_ITERATIONS_DEFAULT TPM_ITERATIONS_MIN
#define TPM_ITERATIONS_MAX 200000U

typedef struct TpmDevice TpmDevice;
typedef struct TpmWorker TpmWorker;

typedef struct TpmPolicy {
        TPM2B_NAME parent;
        uint32_t maximum, interval, recovery;
} TpmPolicy;

struct TpmDevice {
        int (*open)(TpmDevice *device, TSS2_TCTI_CONTEXT **ret);
        int (*policy)(TpmPolicy *ret);
        int (*prepare)(TpmDevice *device, int *ret_fd);
        void (*release)(TpmDevice *device, sd_event *event, pid_t pid);
        void (*drain)(TpmDevice *device, const siginfo_t *status, void (*done)(void*), void *userdata);
};

typedef struct TpmKey {
        TPM2B_PUBLIC public, parent_public;
        TPM2B_PRIVATE wrapped;
        TPM2B_NAME parent, name;
        uint32_t iterations;
        uint8_t kdf;
        uint8_t salt[16], der[128];
        size_t der_size;
} TpmKey;

typedef struct TpmResult {
        int error;
        TpmKey key;
        uint8_t signature[80];
        size_t size;
} TpmResult;

bool tpm_pin_valid(const char *pin);
int tpm_start_salted_session(ESYS_CONTEXT *ctx, const TPM2B_NAME *parent, ESYS_TR *ret);
int tpm_get_property(ESYS_CONTEXT *ctx, TPM2_PT property, uint32_t *ret);
int tpm_read_parent(ESYS_CONTEXT *ctx, TPM2B_NAME *ret);
int tpm_read_protection(ESYS_CONTEXT *ctx, TpmPolicy *ret, uint32_t *ret_flags);
bool tpm_parameters_valid(const TpmPolicy *current);
int tpm_check_protection(const TpmPolicy *current, uint32_t flags);
int tpm_key_validate(TpmKey *key, bool check);
int tpm_check_start(sd_event *event, TpmDevice *device,
                    void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret);
int tpm_enroll_start(sd_event *event, TpmDevice *device, const char *pin,
                     void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret);
/* Keep keys alive until completion. They are replaced only on success. */
int tpm_change_start(sd_event *event, TpmDevice *device, TpmKey *keys, size_t n_keys,
                     const char *old_pin, const char *new_pin,
                     void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret);
int tpm_worker_start(sd_event *event, TpmDevice *device, const TpmKey *key, const char *pin, const uint8_t *digest,
                     void (*done)(const TpmResult*, void*), void *userdata, TpmWorker **ret);
void tpm_worker_cancel(TpmWorker *worker);
