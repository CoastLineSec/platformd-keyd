/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/pidfd.h>
#include <unistd.h>

static void worker_done(const TpmResult *result, void *userdata) {
        int *ret = userdata;

        assert(result->size == 0 && result->key.wrapped.size == 0);
        *ret = result->error;
}

static int check(TestTpm *tpm) {
        int r = -EINPROGRESS;
        TpmWorker *worker;
        sd_event *event;

        tpm->expect_properties = tpm->fail_command == TPM2_CC_GetCapability ? tpm->fail_at : 4;
        assert(sd_event_new(&event) >= 0);
        assert(tpm_check_start(event, &tpm->device, worker_done, &r, &worker) >= 0);
        while (r == -EINPROGRESS)
                assert(sd_event_run(event, 5000000) > 0);
        sd_event_unref(event);
        tpm->expect_properties = 0;
        assert(test_tpm_idle(tpm) == 0);
        return r;
}

int test_tpm_change(TestTpm *tpm, TpmKey *keys, size_t n, const char *pin, const char *next) {
        int r = -EINPROGRESS, k;
        TpmWorker *worker;
        sd_event *event;

        assert(sd_event_new(&event) >= 0);
        k = tpm_change_start(event, &tpm->device, keys, n, pin, next, worker_done, &r, &worker);
        if (k < 0)
                r = k;
        else
                while (r == -EINPROGRESS)
                        assert(sd_event_run(event, 120000000) > 0);
        sd_event_unref(event);
        assert(test_tpm_idle(tpm) == 0);
        return r;
}

static int refuse_prepare(TpmDevice *device, int *ret_fd) {
        return -EACCES;
}

static void test_policy(TestTpm *tpm, const char *pin) {
        static const struct {
                TPM2_PT property;
                uint32_t value;
        } unacceptable[] = {
                { TPM2_PT_PERMANENT, 0 },
                { TPM2_PT_MAX_AUTH_FAIL, 0 },
                { TPM2_PT_MAX_AUTH_FAIL, 33 },
                { TPM2_PT_LOCKOUT_INTERVAL, 299 },
                { TPM2_PT_LOCKOUT_INTERVAL, 86401 },
                { TPM2_PT_LOCKOUT_RECOVERY, 299 },
                { TPM2_PT_LOCKOUT_RECOVERY, 86401 },
        };
        TpmDevice device = tpm->device;
        TpmWorker *worker;
        sd_event *event;
        TpmKey key = {};

        assert(sd_event_new(&event) >= 0);
        device.prepare = refuse_prepare;
        assert(tpm_worker_start(event, &device, &key, NULL, NULL, worker_done, NULL, &worker) == -EINVAL);
        assert(tpm_enroll_start(event, &device, NULL, worker_done, NULL, &worker) == -EINVAL);
        assert(tpm_change_start(event, &device, &key, 1, NULL, pin, worker_done, NULL, &worker) == -EINVAL);
        assert(tpm_check_start(event, &device, worker_done, NULL, &worker) == -EIO);
        sd_event_unref(event);

        assert(check(tpm) == 0);
        tpm->fail_command = TPM2_CC_GetCapability;
        for (unsigned i = 1; i <= 4; i++) {
                tpm->fail_at = i;
                assert(check(tpm) == -EIO);
        }
        tpm->fail_command = 0;

        tpm->property = TPM2_PT_MAX_AUTH_FAIL;
        tpm->value = 1;
        assert(check(tpm) == 0);
        tpm->value = 32;
        assert(check(tpm) == 0);

        for (size_t i = 0; i < sizeof unacceptable / sizeof unacceptable[0]; i++) {
                tpm->property = unacceptable[i].property;
                tpm->value = unacceptable[i].value;
                assert(check(tpm) == -EOPNOTSUPP);
                assert(tpm_enroll(&tpm->device, pin, &key) == -EOPNOTSUPP);
        }
        tpm->property = 0;
        assert(test_tpm_failures(tpm, 0) == 0);
}

static void test_derivation(TpmKey key) {
        assert(key.kdf == TPM_KDF_PBKDF2_SHA256 && key.iterations == TPM_ITERATIONS_DEFAULT);
        key.iterations = TPM_ITERATIONS_MIN - 1;
        assert(tpm_key_validate(&key, true) == -EBADMSG);
        key.iterations = TPM_ITERATIONS_MAX + 1;
        assert(tpm_key_validate(&key, true) == -EBADMSG);
        key.iterations = TPM_ITERATIONS_MAX;
        assert(tpm_key_validate(&key, true) == 0);
        key.kdf++;
        assert(tpm_key_validate(&key, true) == -EBADMSG);
}

static void test_change_errors(TestTpm *tpm, const TpmKey *old, const char *pin, const char *next) {
        static const struct {
                TPM2_CC command;
                unsigned count;
        } commands[] = {
                { TPM2_CC_GetCapability, 4 },
                { TPM2_CC_StartAuthSession, 4 },
                { TPM2_CC_Load, 4 },
                { TPM2_CC_ObjectChangeAuth, 3 },
                { TPM2_CC_Unseal, 1 },
        };
        TpmKey keys[2];
        int r = -EINPROGRESS;
        TpmWorker *worker;
        sd_event *event;

        memcpy(keys, old, sizeof keys);
        assert(test_tpm_change(tpm, keys, 2, next + 25, next) == -EINVAL);
        assert(test_tpm_change(tpm, keys, 2, pin, next + 25) == -EINVAL);
        tpm->property = TPM2_PT_PERMANENT;
        tpm->value = 0;
        assert(test_tpm_change(tpm, keys, 2, pin, next) == -EOPNOTSUPP);
        tpm->value = TPMA_PERMANENT_INLOCKOUT | TPMA_PERMANENT_LOCKOUTAUTHSET;
        assert(test_tpm_change(tpm, keys, 2, pin, next) == -ENOLCK);
        tpm->property = 0;
        for (size_t i = 0; i < sizeof commands / sizeof commands[0]; i++) {
                tpm->fail_command = commands[i].command;
                for (unsigned j = 1; j <= commands[i].count; j++) {
                        tpm->fail_at = j;
                        assert(test_tpm_change(tpm, keys, 2, pin, next) == -EIO);
                        assert(memcmp(keys, old, sizeof keys) == 0);
                        tpm->fail_at = j;
                        tpm->kill_on_reply = true;
                        assert(test_tpm_change(tpm, keys, 2, pin, next) == -EIO);
                        assert(memcmp(keys, old, sizeof keys) == 0);
                        tpm->kill_on_reply = false;
                }
        }
        tpm->fail_command = TPM2_CC_FlushContext;
        tpm->fail_at = 1;
        assert(test_tpm_change(tpm, keys, 2, pin, next) == -EIO);
        assert(memcmp(keys, old, sizeof keys) == 0);

        /* Only the check object's first authorization can reject the old PIN. */
        tpm->fail_rc = TPM2_RC_AUTH_FAIL | TPM2_RC_S | TPM2_RC_1;
        tpm->fail_command = TPM2_CC_ObjectChangeAuth;
        for (unsigned i = 1; i <= 3; i++) {
                tpm->fail_at = i;
                assert(test_tpm_change(tpm, keys, 2, pin, next) == (i == 1 ? -EACCES : -EIO));
                assert(memcmp(keys, old, sizeof keys) == 0);
        }
        tpm->fail_command = TPM2_CC_Unseal;
        tpm->fail_at = 1;
        assert(test_tpm_change(tpm, keys, 2, pin, next) == -EIO);
        assert(memcmp(keys, old, sizeof keys) == 0);
        tpm->fail_rc = 0;
        tpm->fail_command = 0;

        /* Cancel after replacing the check object, before changing the signing key. */
        assert(sd_event_new(&event) >= 0);
        test_tpm_hang_worker(tpm, true);
        assert(tpm_change_start(event, &tpm->device, keys, 2, pin, next, worker_done, &r, &worker) >= 0);
        while (!tpm->stalled) {
                assert(r == -EINPROGRESS);
                assert(sd_event_run(event, 5000000) > 0);
        }
        tpm_worker_cancel(worker);
        while (r == -EINPROGRESS)
                assert(sd_event_run(event, 5000000) > 0);
        assert(r == -ECANCELED && memcmp(keys, old, sizeof keys) == 0);
        assert(test_tpm_idle(tpm) == 0 && !tpm->unexpected_cleanup);

        /* A cancellation may also precede dispatch of an already completed change. */
        r = -EINPROGRESS;
        assert(tpm_change_start(event, &tpm->device, keys, 2, pin, next, worker_done, &r, &worker) >= 0);
        struct pollfd pfd = { .fd = pidfd_open(tpm->worker_pid, 0), .events = POLLIN };
        assert(pfd.fd >= 0 && poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN));
        close(pfd.fd);
        tpm_worker_cancel(worker);
        while (r == -EINPROGRESS)
                assert(sd_event_run(event, 5000000) > 0);
        sd_event_unref(event);
        assert(r == -ECANCELED && memcmp(keys, old, sizeof keys) == 0);

        test_tpm_fail_worker(tpm, AFTER_RESULT, true);
        assert(test_tpm_change(tpm, keys, 2, pin, next) == -EIO);
        assert(memcmp(keys, old, sizeof keys) == 0);
        assert(test_tpm_failures(tpm, 0) == 0);
}

void test_tpm_pin(TestTpm *tpm, const char *pin) {
        TpmKey old[3], keys[3], extra;
        uint8_t digest[32] = {}, sig[80];
        char next[34] = {};
        size_t size;

        assert(getentropy(next, 33) == 0);
        for (size_t i = 0; i < 33; i++)
                next[i] = '0' + (unsigned char) next[i] % 10;
        assert(!tpm_pin_valid(next));
        next[32] = 0;
        assert(tpm_pin_valid(next) && tpm_pin_valid(next + 24));
        assert(!tpm_pin_valid(next + 25));
        next[7] = ' ';
        assert(!tpm_pin_valid(next));
        next[7] = '0';

        test_policy(tpm, pin);
        assert(tpm_enroll(&tpm->device, pin, old) == 0);
        test_derivation(old[0]);
        assert(tpm_create(&tpm->device, old, pin, old + 1) == 0);
        assert(tpm_create(&tpm->device, old, pin, old + 2) == 0);
        memcpy(keys, old, sizeof keys);

        test_change_errors(tpm, old, pin, next);
        tpm->expect_derivations = 2;
        assert(test_tpm_change(tpm, keys, 3, next, pin) == -EACCES);
        assert(test_tpm_failures(tpm, 1) == 0);
        assert(memcmp(keys, old, sizeof keys) == 0);
        test_auth_erased(keys, next, false);

        tpm->expect_derivations = 6;
        assert(test_tpm_change(tpm, keys, 3, pin, next) == 0);
        tpm->expect_derivations = 0;
        for (size_t i = 0; i < 3; i++) {
                assert(memcmp(keys[i].salt, old[i].salt, sizeof keys[i].salt) != 0);
                assert(memcmp(&keys[i].wrapped, &old[i].wrapped, sizeof keys[i].wrapped) != 0);
                assert(memcmp(&keys[i].public, &old[i].public, sizeof keys[i].public) == 0);
                assert(memcmp(&keys[i].name, &old[i].name, sizeof keys[i].name) == 0);
                for (size_t j = 0; j < i; j++)
                        assert(memcmp(keys[i].salt, keys[j].salt, sizeof keys[i].salt) != 0);
                if (i > 0)
                        assert(tpm_sign(&tpm->device, keys + i, next, digest, sig, &size) == 0 && size > 0);
                test_auth_erased(old + i, pin, false);
                test_auth_erased(keys + i, next, false);
        }
        assert(tpm_create(&tpm->device, keys, next, &extra) == 0);
        assert(tpm_sign(&tpm->device, old + 1, pin, digest, sig, &size) == 0);
        assert(test_tpm_failures(tpm, 1) == 0);

        extra = keys[1];
        extra.iterations++;
        assert(tpm_sign(&tpm->device, &extra, next, digest, sig, &size) == -EACCES && size == 0);
        assert(test_tpm_failures(tpm, 2) == 0);
        for (uint32_t i = 3; i <= 8; i++) {
                assert(tpm_sign(&tpm->device, keys + 1, pin, digest, sig, &size) == -EACCES && size == 0);
                assert(test_tpm_failures(tpm, i) == 0);
        }
        assert(tpm_sign(&tpm->device, keys + 1, next, digest, sig, &size) == -ENOLCK && size == 0);
        assert(tpm_create(&tpm->device, keys, next, &extra) == -ENOLCK);
        assert(test_tpm_change(tpm, keys, 3, next, pin) == -ENOLCK);
        assert(tpm_enroll(&tpm->device, next, &extra) == -ENOLCK);
        assert(check(tpm) == -ENOLCK);
        assert(test_tpm_failures(tpm, 8) == 0);
        assert(test_tpm_idle(tpm) == 0);
        test_pin_erased(pin);
        test_pin_erased(next);
        explicit_bzero(next, sizeof next);
}
