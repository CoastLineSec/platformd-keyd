/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "test-pin-recovery.h"
#include "test-store.h"
#include "store.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

static const uint8_t ids[2][32] = { { 1 }, { 2 } };
static const char *const labels[] = { "First", "Second" };

static void interrupt_change(int dir, int credential, const TpmKey old[3], const TpmKey next[3], size_t step) {
        pid_t pid;
        int status;

        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                StoreChange *change;
                Store *store;

                assert(store_open(dir, credential, 1000, 123, old, &store) == 0);
                for (size_t i = 0; i < 2; i++)
                        assert(store_put(store, ids[i], old + i + 1, labels[i]) == 0);

                test_store_interrupt_change(step);
                assert(store_change_begin(store, &change) == 0);
                for (size_t i = 0; i < 3; i++)
                        assert(store_change_add(change, next + i) == 0);
                assert(store_change_prepare(change) == 0);
                assert(store_change_commit(change) == 0);
                _exit(1);
        }

        assert(waitpid(pid, &status, 0) == pid);
        assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}

static void verify_key(TestTpm *tpm, const TpmKey *original, const TpmKey *key, const char *pin, const char *wrong) {
        uint8_t message[32], digest[32], signature[80];
        const uint8_t *p = original->der;
        EVP_MD_CTX *ctx;
        EVP_PKEY *public;
        size_t size;

        assert(getentropy(message, sizeof message) == 0);
        assert(EVP_Digest(message, sizeof message, digest, NULL, EVP_sha256(), NULL) == 1);
        assert(tpm_sign(&tpm->device, key, pin, digest, signature, &size) == 0);

        public = d2i_PUBKEY(NULL, &p, original->der_size);
        assert(public && p == original->der + original->der_size);
        ctx = EVP_MD_CTX_new();
        assert(ctx);
        assert(EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, public) == 1);
        assert(EVP_DigestVerify(ctx, signature, size, message, sizeof message) == 1);
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(public);

        if (wrong) {
                assert(tpm_sign(&tpm->device, key, wrong, digest, signature, &size) == -EACCES);
                assert(size == 0);
        }
}

static void verify_object(const TpmKey *key, const TpmKey *expected) {
        assert(key->kdf == expected->kdf && key->iterations == expected->iterations);
        assert(memcmp(key->salt, expected->salt, sizeof key->salt) == 0);
        assert(key->wrapped.size == expected->wrapped.size);
        assert(memcmp(key->wrapped.buffer, expected->wrapped.buffer, key->wrapped.size) == 0);
}

void test_pin_recovery(TestTpm *tpm, const char *pin, const char *test_root) {
        TpmKey old[3], next[3], key;
        int root, credential;
        char new_pin[33] = {};

        assert(getentropy(new_pin, sizeof new_pin - 1) == 0);
        for (size_t i = 0; i < sizeof new_pin - 1; i++)
                new_pin[i] = '0' + (unsigned char) new_pin[i] % 10;
        assert(strcmp(pin, new_pin) != 0);

        assert(tpm_enroll(&tpm->device, pin, old) == 0);
        for (size_t i = 1; i < 3; i++)
                assert(tpm_create(&tpm->device, old, pin, old + i) == 0);
        memcpy(next, old, sizeof next);
        assert(test_tpm_change(tpm, next, 3, pin, new_pin) == 0);
        assert(test_tpm_failures(tpm, 0) == 0);

        root = open(test_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        assert(root >= 0);
        credential = test_credential_new();
        for (size_t step = 1; step <= TEST_STORE_CHANGE_STEPS; step++) {
                /* The directory exchange precedes the final directory sync. Check the rejected PIN
                 * immediately before and after the exchange to stay below the lockout threshold. */
                const size_t exchange = TEST_STORE_CHANGE_STEPS - 1;
                const TpmKey *expected = step < exchange ? old : next;
                const char *current = step < exchange ? pin : new_pin;
                const char *wrong = step == exchange - 1 ? new_pin : step == exchange ? pin : NULL;
                char name[32], label[97];
                size_t n;
                Store *store;
                int dir;

                snprintf(name, sizeof name, "change-%zu", step);
                assert(mkdirat(root, name, 0700) == 0);
                dir = openat(root, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
                assert(dir >= 0);
                interrupt_change(dir, credential, old, next, step);

                assert(store_open(dir, credential, 1000, 123, NULL, &store) == 0);
                assert(store_snapshot(store, NULL, &n) == 0 && n == 2);
                verify_object(store_check(store), expected);
                assert(tpm_create(&tpm->device, store_check(store), current, &key) == 0);
                if (wrong)
                        assert(tpm_create(&tpm->device, store_check(store), wrong, &key) == -EACCES);
                for (size_t i = 0; i < 2; i++) {
                        assert(store_get(store, ids[i], &key, label) == 0);
                        assert(strcmp(label, labels[i]) == 0);
                        verify_object(&key, expected + i + 1);
                        verify_key(tpm, old + i + 1, &key, current, wrong);
                }
                assert(test_tpm_idle(tpm) == 0);
                store_free(store);
                close(dir);
        }
        assert(test_tpm_failures(tpm, 6) == 0);
        close(credential);
        close(root);
        explicit_bzero(new_pin, sizeof new_pin);
}
