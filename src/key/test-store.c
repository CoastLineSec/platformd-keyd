/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "test-store.h"
#include "store.h"

#undef NDEBUG
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <tss2/tss2_mu.h>

static const uint8_t first[32] = { [31] = 1 }, second[32] = { [31] = 2 };
static bool change_class, ambiguous_rename, ambiguous_account;
static int pending_orphan_sync = -1;
static uint32_t change_iterations;
static bool change_kdf;

typedef enum Step {
        WRITE_FILE,
        SYNC_FILE,
        PUBLISH_KEY,
        SYNC_DIRECTORY,
        PUBLISH_MANIFEST,
} Step;

static const Step transaction[] = {
        WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
        WRITE_FILE, SYNC_FILE, PUBLISH_MANIFEST, SYNC_DIRECTORY,
        PUBLISH_KEY, SYNC_DIRECTORY,
};

static const Step change_steps[] = {
        WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
        WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
        WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
        WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
        PUBLISH_KEY, SYNC_DIRECTORY,
};
static const Step removal_steps[] = { WRITE_FILE, SYNC_FILE, PUBLISH_MANIFEST, SYNC_DIRECTORY };
static const Step reset_steps[] = { PUBLISH_KEY, SYNC_DIRECTORY };
static const Step reclaim_steps[] = { SYNC_DIRECTORY };
_Static_assert(sizeof change_steps / sizeof change_steps[0] == TEST_STORE_CHANGE_STEPS, "Unexpected number of writes");
static const Step *sequence = transaction;
static size_t position, interrupt_at;
static bool disk_full;

ssize_t __real_write(int fd, const void *p, size_t size);
int __real_fsync(int fd);
int __real_renameat2(int old_dir, const char *old, int new_dir, const char *new, unsigned flags);
int __real_renameat(int old_dir, const char *old, int new_dir, const char *new);
int __real_EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, uint8_t *out, int *n, const uint8_t *in, int size);

static bool fail_before(Step step) {
        if (!interrupt_at)
                return false;
        assert(position < interrupt_at && sequence[position] == step);
        if (++position != interrupt_at || !disk_full)
                return false;

        interrupt_at = 0;
        errno = ENOSPC;
        return true;
}

static void exit_after(bool ok) {
        if (interrupt_at && position == interrupt_at) {
                assert(ok);
                if (sequence != transaction)
                        assert(kill(getpid(), SIGKILL) == 0);
                _exit(77);
        }
}

ssize_t __wrap_write(int fd, const void *p, size_t size) {
        ssize_t n;

        if (fail_before(WRITE_FILE))
                return -1;
        n = __real_write(fd, p, size);
        exit_after(n == (ssize_t) size);
        return n;
}

int __wrap_fsync(int fd) {
        int r;

        if (interrupt_at) {
                struct stat st;

                assert(fstat(fd, &st) == 0);
                if (fail_before(S_ISDIR(st.st_mode) ? SYNC_DIRECTORY : SYNC_FILE))
                        return -1;
        }
        r = __real_fsync(fd);
        if (fd == pending_orphan_sync && r == 0)
                pending_orphan_sync = -1;
        exit_after(r == 0);
        return r;
}

int __wrap_renameat2(int old_dir, const char *old, int new_dir, const char *new, unsigned flags) {
        int r;

        if (fail_before(PUBLISH_KEY))
                return -1;
        r = __real_renameat2(old_dir, old, new_dir, new, flags);
        if (r == 0 && strncmp(new, ".orphan-", 8) == 0) {
                assert(flags == RENAME_NOREPLACE && pending_orphan_sync < 0);
                pending_orphan_sync = new_dir;
        }
        if (ambiguous_account && strncmp(new, "uid-", 4) == 0) {
                assert(r == 0);
                ambiguous_account = false;
                errno = EIO;
                return -1;
        }
        exit_after(r == 0);
        return r;
}

int __wrap_renameat(int old_dir, const char *old, int new_dir, const char *new) {
        int r;

        if (fail_before(PUBLISH_MANIFEST))
                return -1;
        r = __real_renameat(old_dir, old, new_dir, new);
        if (ambiguous_rename) {
                assert(r == 0);
                ambiguous_rename = false;
                errno = EIO;
                return -1;
        }
        exit_after(r == 0);
        return r;
}

int __wrap_EVP_DecryptUpdate(EVP_CIPHER_CTX *ctx, uint8_t *out, int *n, const uint8_t *in, int size) {
        int r = __real_EVP_DecryptUpdate(ctx, out, n, in, size);

        /* Exercise class validation independently of authentication of the ciphertext. */
        if (change_class && r == 1 && out && *n >= 3 && out[0] == 1 && out[1] == 1 && out[2] == 1) {
                out[0] = 3;
                change_class = false;
        }
        if (r == 1 && out && *n >= 9 && (out[0] == 1 || out[0] == 2)) {
                if (change_kdf) {
                        out[4] = 0;
                        change_kdf = false;
                }
                if (change_iterations) {
                        uint32_t iterations = htobe32(change_iterations);

                        memcpy(out + 5, &iterations, sizeof iterations);
                        change_iterations = 0;
                }
        }
        return r;
}

void test_coerce_wrong_class(void) {
        change_class = true;
}

void test_store_interrupt_change(size_t step) {
        assert(step > 0 && step <= TEST_STORE_CHANGE_STEPS);
        sequence = change_steps;
        position = 0;
        interrupt_at = step;
        disk_full = false;
}

void test_store_interrupt_registry(size_t step, bool reset, bool replace) {
        static const Step enroll[] = {
                SYNC_DIRECTORY,
                WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
                WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
                WRITE_FILE, SYNC_FILE, PUBLISH_MANIFEST, SYNC_DIRECTORY,
                PUBLISH_KEY, SYNC_DIRECTORY,
        };
        static const Step clear[] = {
                SYNC_DIRECTORY,
                WRITE_FILE, SYNC_FILE, PUBLISH_KEY, SYNC_DIRECTORY,
                PUBLISH_KEY, SYNC_DIRECTORY,
        };

        sequence = reset ? clear : enroll + (replace ? 0 : 1);
        position = 0;
        interrupt_at = step;
        disk_full = false;
}

void test_store_uncertain_rename(void) {
        ambiguous_rename = true;
}

int test_credential_new(void) {
        uint8_t key[32];
        int fd;

        fd = memfd_create("storage-key", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        assert(fd >= 0 && getentropy(key, sizeof key) == 0);
        assert(write(fd, key, sizeof key) == sizeof key);
        explicit_bzero(key, sizeof key);
        assert(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0);
        return fd;
}

static int directory(int parent, const char *name) {
        int fd;

        fd = openat(parent, name, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
        assert(fd >= 0);
        return fd;
}

static int new_directory(int parent, const char *name) {
        assert(mkdirat(parent, name, 0700) == 0);
        return directory(parent, name);
}

static Store *open_store(int dir, int credential, const TpmKey *initial) {
        Store *store = NULL;

        assert(store_open(dir, credential, 1000, 123, initial, &store) == 0);
        assert(store_matches(store, 1000, 123));
        assert(!store_matches(store, 1001, 123));
        assert(!store_matches(store, 1000, 124));
        return store;
}

static void expect_key(Store *store, const uint8_t id[32], const TpmKey *key, const char *label) {
        TpmKey found;
        char name[97];

        if (!key) {
                assert(store_get(store, id, &found, name) == -ENOKEY);
                return;
        }

        assert(store_get(store, id, &found, name) == 0);
        assert(strcmp(name, label) == 0);
        assert(found.der_size == key->der_size && memcmp(found.der, key->der, key->der_size) == 0);
        assert(found.wrapped.size == key->wrapped.size &&
               memcmp(found.wrapped.buffer, key->wrapped.buffer, key->wrapped.size) == 0);
        assert(memcmp(found.salt, key->salt, sizeof key->salt) == 0);
        assert(found.kdf == key->kdf && found.iterations == key->iterations);
        explicit_bzero(&found, sizeof found);
}

static void test_interruption(int root, int credential, const TpmKey *check, const TpmKey *key,
                              size_t step, bool full, bool initialize) {
        char name[64];
        Store *store, *other = NULL;
        pid_t pid;
        int dir, status;
        bool published;

        assert(snprintf(name, sizeof name, "%s-%s-%zu", initialize ? "account" : "record",
                        full ? "full" : "exit", step) > 0);
        dir = new_directory(root, name);
        store = open_store(dir, credential, check);
        assert(store_put(store, first, key, "old") == 0);
        store_free(store);

        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                int r;

                store = open_store(dir, credential, NULL);
                position = 0;
                disk_full = full;
                interrupt_at = step;
                if (initialize)
                        r = store_open_account(store, 1001, 124, check, &other);
                else
                        r = store_put(store, second, key, "new");
                assert(full && !interrupt_at && position == step);
                if (step == 8 || step == 10) {
                        assert(r == -EUCLEAN);
                        assert(store_get(store, first, &(TpmKey) {}, (char[97]) {}) == -EUCLEAN);
                        assert(store_can_create(store) == -EUCLEAN);
                        assert(store_put(store, (uint8_t[32]) { 3 }, key, "third") == -EUCLEAN);
                } else
                        assert(r == -ENOSPC);
                store_free(store);
                _exit(EXIT_SUCCESS);
        }
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == (full ? 0 : 77));

        /* Exit follows the selected operation. ENOSPC precedes it. */
        published = step >= (initialize ? 9U : 7U) + full;
        store = open_store(dir, credential, NULL);
        expect_key(store, first, key, "old");
        if (initialize) {
                if (full)
                        assert(faccessat(dir, ".uid-1001", F_OK, 0) < 0 && errno == ENOENT);
                if (published) {
                        assert(store_open_account(store, 1001, 124, check, &other) == -EEXIST);
                        assert(store_open_account(store, 1001, 124, NULL, &other) == 0);
                } else {
                        assert(store_open_account(store, 1001, 124, NULL, &other) == -ENOENT);
                        assert(store_open_account(store, 1001, 124, check, &other) == 0);
                }
                assert(faccessat(dir, ".uid-1001", F_OK, 0) < 0 && errno == ENOENT);
                assert(store_put(other, first, key, "first") == 0);
                store_free(other);
                assert(store_open_account(store, 1001, 124, NULL, &other) == 0);
                expect_key(other, first, key, "first");
                store_free(other);
        } else {
                expect_key(store, second, published ? key : NULL, "new");
                if (!published)
                        assert(store_put(store, second, key, "retry") == 0);
        }
        assert(store_put(store, (uint8_t[32]) { 3 }, key, "third") == 0);
        store_free(store);
        close(dir);
}

static int change_store(Store *store, const TpmKey replacement[3]) {
        StoreChange *change;
        int r;

        r = store_change_begin(store, &change);
        if (r < 0)
                return r;
        for (size_t i = 0; i < 3; i++) {
                r = store_change_add(change, replacement + i);
                if (r < 0)
                        break;
        }
        if (r >= 0)
                r = store_change_prepare(change);
        if (r >= 0)
                r = store_change_commit(change);
        store_change_free(change);
        return r;
}

static void test_maintenance_interruption(int root, int credential, const TpmKey *check, const TpmKey *key,
                                          const TpmKey replacement[3], const Step *steps, size_t n_steps,
                                          size_t step, bool full) {
        bool changed, removed, reset;
        char name[64];
        StoreRoot *base;
        Store *store;
        size_t n;
        pid_t pid;
        int dir, status;

        assert(snprintf(name, sizeof name, "%s-%s-%zu",
                        steps == change_steps ? "change" : steps == removal_steps ? "remove" : "reset",
                        full ? "full" : "kill", step) > 0);
        dir = new_directory(root, name);
        store = open_store(dir, credential, check);
        assert(store_put(store, first, key, "first") == 0);
        assert(store_put(store, second, key, "second") == 0);
        store_free(store);

        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                int r;

                assert(store_root_open(dir, credential, &base) == 0);
                assert(store_account_open(base, 1000, 123, NULL, &store) == 0);
                sequence = steps;
                interrupt_at = step;
                position = 0;
                disk_full = full;
                if (steps == change_steps)
                        r = change_store(store, replacement);
                else if (steps == removal_steps)
                        r = store_remove(store, first);
                else
                        r = store_reset(base, 1000);
                assert(full && !interrupt_at && position == step);
                if (step == n_steps) {
                        assert(r == -EUCLEAN);
                        assert(store_current(store) == -EUCLEAN);
                        assert(store_reset(base, 1000) == -EUCLEAN);
                } else {
                        assert(r == -ENOSPC);
                        expect_key(store, first, key, "first");
                        expect_key(store, second, key, "second");
                }
                store_free(store);
                store_root_unref(base);
                _exit(EXIT_SUCCESS);
        }
        assert(waitpid(pid, &status, 0) == pid);
        if (full)
                assert(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
        else
                assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);

        /* Publication is the penultimate step. SIGKILL follows it, ENOSPC precedes it. */
        changed = steps == change_steps && step >= n_steps - 1 + full;
        removed = steps == removal_steps && step >= n_steps - 1 + full;
        reset = steps == reset_steps && step >= n_steps - 1 + full;
        assert(store_root_open(dir, credential, &base) == 0);
        if (!full && step == n_steps - 1) {
                /* An interrupted publication has to be durable before reclaiming the old files. */
                sequence = reclaim_steps;
                position = 0;
                disk_full = true;
                interrupt_at = 1;
                assert(store_account_open(base, 1000, 123, NULL, &store) == -ENOSPC);
                assert(interrupt_at == 0);
                sequence = transaction;
                if (changed || reset)
                        assert(faccessat(dir, changed ? ".change-1000/manifest" : ".retired-1000/manifest", F_OK, 0) == 0);
                else {
                        char file[96];

                        assert(snprintf(file, sizeof file, "uid-1000/%064x.key", 1) > 0);
                        assert(faccessat(dir, file, F_OK, 0) == 0);
                }
        }
        if (reset) {
                assert(store_account_open(base, 1000, 123, NULL, &store) == -ENOENT);
                assert(store_account_open(base, 1000, 124, check, &store) == 0);
                assert(store_snapshot(store, NULL, &n) == 0 && n == 0);
        } else {
                const TpmKey *expected = changed ? replacement : check;

                assert(store_account_open(base, 1000, 123, NULL, &store) == 0);
                assert(store_snapshot(store, NULL, &n) == 0 && n == (removed ? 1U : 2U));
                assert(memcmp(store_check(store)->salt, expected->salt, sizeof expected->salt) == 0);
                assert(store_check(store)->wrapped.size == expected->wrapped.size);
                assert(memcmp(store_check(store)->wrapped.buffer, expected->wrapped.buffer, expected->wrapped.size) == 0);
                expect_key(store, first, removed ? NULL : changed ? replacement + 1 : key, "first");
                expect_key(store, second, changed ? replacement + 2 : key, "second");
        }
        assert(faccessat(dir, ".change-1000", F_OK, 0) < 0 && errno == ENOENT);
        assert(faccessat(dir, ".retired-1000", F_OK, 0) < 0 && errno == ENOENT);
        assert(faccessat(dir, "uid-1000/.new", F_OK, 0) < 0 && errno == ENOENT);
        assert(store_put(store, (uint8_t[32]) { 3 }, key, "third") == 0);
        store_free(store);
        store_root_unref(base);
        close(dir);
}

static void make_file(int dir, const char *name, off_t size) {
        int fd;

        fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        assert(fd >= 0);
        assert(ftruncate(fd, size) == 0);
        assert(close(fd) == 0);
}

static void test_staging(int root, int credential, const TpmKey *check, const TpmKey *key) {
        int dir = new_directory(root, "staging");
        int stage = new_directory(dir, ".uid-1000");
        Store *store = NULL;
        char name[69];

        make_file(stage, ".new", 1);
        assert(snprintf(name, sizeof name, "%064x.key", 1) == 68);
        make_file(stage, name, 1);
        assert(store_open(dir, credential, 1000, 123, check, &store) < 0);
        assert(faccessat(stage, ".new", F_OK, 0) == 0);
        assert(unlinkat(stage, name, 0) == 0);

        assert(symlinkat(".new", stage, "manifest") == 0);
        assert(store_open(dir, credential, 1000, 123, check, &store) < 0);
        assert(faccessat(stage, ".new", F_OK, 0) == 0);
        assert(unlinkat(stage, "manifest", 0) == 0);
        assert(linkat(stage, ".new", stage, "manifest", 0) == 0);
        assert(store_open(dir, credential, 1000, 123, check, &store) < 0);
        assert(unlinkat(stage, "manifest", 0) == 0);
        assert(mkdirat(stage, "manifest", 0700) == 0);
        assert(store_open(dir, credential, 1000, 123, check, &store) < 0);
        assert(unlinkat(stage, "manifest", AT_REMOVEDIR) == 0);
        assert(faccessat(stage, ".new", F_OK, 0) == 0);
        close(stage);

        store = open_store(dir, credential, check);
        assert(store_put(store, first, key, "retained") == 0);
        store_free(store);
        stage = new_directory(dir, ".uid-1000");
        make_file(stage, ".new", 1);
        assert(store_open(dir, credential, 1000, 123, check, &store) == -EEXIST);
        assert(faccessat(stage, ".new", F_OK, 0) == 0);
        store = open_store(dir, credential, NULL);
        expect_key(store, first, key, "retained");
        store_free(store);
        close(stage);
        close(dir);
}

static void test_orphans(int root, int credential, const TpmKey *check, const TpmKey *key) {
        int dir = new_directory(root, "orphans"), account;
        Store *store = open_store(dir, credential, check);
        char name[69], check_name[69];
        const char *damage[] = { "manifest", check_name };

        assert(store_put(store, first, key, "retained") == 0);
        account = directory(dir, "uid-1000");
        assert(snprintf(check_name, sizeof check_name, "%064x.key", 0) == 68);
        assert(snprintf(name, sizeof name, "%064x.key", 2) == 68);
        make_file(account, ".new", 1);
        make_file(account, "other.key", 1);
        make_file(account, name, 8 * 1024 * 1024);
        assert(store_can_create(store) == -EDQUOT);
        store_free(store);

        for (size_t i = 0; i < sizeof damage / sizeof damage[0]; i++) {
                uint8_t byte;
                int fd = openat(account, damage[i], O_RDWR | O_CLOEXEC | O_NOFOLLOW);

                assert(fd >= 0 && pread(fd, &byte, 1, 60) == 1);
                byte ^= 1;
                assert(pwrite(fd, &byte, 1, 60) == 1);
                assert(store_open(dir, credential, 1000, 123, NULL, &store) < 0);
                assert(faccessat(account, name, F_OK, 0) == 0);
                assert(faccessat(account, ".new", F_OK, 0) == 0);
                byte ^= 1;
                assert(pwrite(fd, &byte, 1, 60) == 1);
                close(fd);
        }

        store = open_store(dir, credential, NULL);
        assert(faccessat(account, name, F_OK, 0) < 0 && errno == ENOENT);
        assert(faccessat(account, ".new", F_OK, 0) < 0 && errno == ENOENT);
        assert(faccessat(account, "other.key", F_OK, 0) == 0);
        assert(store_can_create(store) == 0);
        expect_key(store, first, key, "retained");
        assert(store_put(store, second, key, "new") == 0);
        store_free(store);
        close(account);
        close(dir);
}

static void test_uncertain(int root, int credential, const TpmKey *check, const TpmKey *key) {
        int dir;
        Store *store, *other;

        dir = new_directory(root, "uncertain");
        store = open_store(dir, credential, check);
        assert(store_open_account(store, 1001, 248, check, &other) == 0);
        ambiguous_rename = true;
        assert(store_put(store, first, key, "uncertain") == -EUCLEAN);
        assert(!ambiguous_rename);
        assert(store_can_create(store) == -EUCLEAN);
        assert(store_put(other, second, key, "second") == -EUCLEAN);
        store_free(other);
        store_free(store);
        store = open_store(dir, credential, NULL);
        expect_key(store, first, key, "uncertain");
        ambiguous_account = true;
        assert(store_open_account(store, 1002, 249, check, &other) == -EUCLEAN);
        assert(!ambiguous_account);
        assert(store_can_create(store) == -EUCLEAN);
        store_free(store);
        store = open_store(dir, credential, NULL);
        assert(store_open_account(store, 1002, 249, NULL, &other) == 0);
        assert(store_put(other, second, key, "second") == 0);
        store_free(other);
        store_free(store);
        close(dir);
}

static void test_ciphertext(int dir, int credential, const char *pin, const TpmKey *check, const TpmKey *key) {
        int status;
        pid_t pid;

        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                const TpmKey *keys[] = { check, key };
                uint8_t secret[32], auth[2][32];

                assert(pread(credential, secret, 32, 0) == 32);
                for (size_t i = 0; i < 2; i++)
                        assert(PKCS5_PBKDF2_HMAC(pin, strlen(pin), keys[i]->salt, sizeof keys[i]->salt,
                                                 keys[i]->iterations, EVP_sha256(), 32, auth[i]) == 1);
                for (unsigned i = 0; i <= 3; i++) {
                        char name[69] = "manifest";
                        uint8_t bytes[4096];
                        struct stat st;
                        int fd;

                        if (i < 3)
                                assert(snprintf(name, sizeof name, "%064x.key", i) == 68);
                        fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                        assert(fd >= 0 && fstat(fd, &st) == 0);
                        assert((st.st_mode & 07777) == 0600 && st.st_size > 0 && st.st_size <= (off_t) sizeof bytes);
                        assert(read(fd, bytes, sizeof bytes) == st.st_size);
                        close(fd);

                        assert(!memmem(bytes, st.st_size, pin, strlen(pin)));
                        assert(!memmem(bytes, st.st_size, secret, sizeof secret));
                        assert(!memmem(bytes, st.st_size, "private label", strlen("private label")));
                        for (size_t j = 0; j < 2; j++) {
                                const TpmKey *k = keys[j];

                                assert(!memmem(bytes, st.st_size, auth[j], 32));
                                assert(!memmem(bytes, st.st_size, k->salt, sizeof k->salt));
                                assert(!memmem(bytes, st.st_size, k->wrapped.buffer, k->wrapped.size));
                        }
                }
                explicit_bzero(secret, sizeof secret);
                explicit_bzero(auth, sizeof auth);
                _exit(EXIT_SUCCESS);
        }
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
}

static void test_foreign(int root, Store *store, int account_dir, const char *name, int credential,
                         const TpmKey *check, const TpmKey *key, uid_t uid, uint64_t account) {
        Store *foreign;
        char path[64];
        int dir, other;

        assert(snprintf(path, sizeof path, "foreign-%u-%u", uid, (unsigned) account) > 0);
        dir = new_directory(root, path);
        assert(store_open(dir, credential, uid, account, check, &foreign) == 0);
        assert(store_put(foreign, first, key, "foreign") == 0);
        other = directory(dir, uid == 1000 ? "uid-1000" : "uid-1001");
        assert(renameat2(other, name, account_dir, name, RENAME_EXCHANGE) == 0);
        expect_key(store, first, NULL, NULL);
        expect_key(foreign, first, NULL, NULL);
        assert(renameat2(other, name, account_dir, name, RENAME_EXCHANGE) == 0);
        expect_key(store, first, key, "private label");
        expect_key(foreign, first, key, "foreign");
        store_free(foreign);
        close(other);
        close(dir);
}

static void test_records(int root, int credential, const TpmKey *check, const TpmKey *key, const char *pin) {
        int dir, account, fd, wrong;
        Store *store, *other = NULL;
        char a[69], b[69];
        uint8_t byte;

        dir = new_directory(root, "records");
        wrong = test_credential_new();
        assert(store_open(dir, -1, 1000, 123, check, &other) < 0);
        assert(store_open(dir, credential, 1000, 0, check, &other) < 0);
        assert(store_open(dir, credential, 1000, 123, NULL, &other) == -ENOENT);

        store = open_store(dir, credential, check);
        assert(store_open(dir, credential, 1000, 123, NULL, &other) == -EWOULDBLOCK);
        assert(store_put(store, first, key, "private label") == 0);
        assert(store_put(store, first, key, "duplicate") == -EEXIST);
        assert(store_put(store, second, key, "second") == 0);
        expect_key(store, (uint8_t[32]) {}, NULL, NULL);
        expect_key(store, first, key, "private label");
        expect_key(store, second, key, "second");

        account = directory(dir, "uid-1000");
        test_ciphertext(account, credential, pin, check, key);
        change_class = true;
        expect_key(store, first, NULL, NULL);
        assert(!change_class);
        change_class = true;
        assert(store_get_entry(store, first, &(TpmKey) {}, (char[97]) {}) == -ENOKEY);
        assert(!change_class);
        change_kdf = true;
        expect_key(store, first, NULL, NULL);
        assert(!change_kdf);
        change_iterations = TPM_ITERATIONS_MIN - 1;
        expect_key(store, first, NULL, NULL);
        assert(!change_iterations);
        change_iterations = TPM_ITERATIONS_MAX + 1;
        expect_key(store, first, NULL, NULL);
        assert(!change_iterations);
        TpmKey elevated = *key;
        elevated.iterations = TPM_ITERATIONS_MAX;
        change_iterations = elevated.iterations;
        expect_key(store, first, &elevated, "private label");
        assert(!change_iterations);

        assert(snprintf(a, sizeof a, "%064x.key", 1) == 68);
        assert(snprintf(b, sizeof b, "%064x.key", 2) == 68);
        assert(fchmodat(account, b, 0000, 0) == 0);
        assert(store_get_entry(store, second, &(TpmKey) {}, (char[97]) {}) == -ENOKEY);
        assert(fchmodat(account, b, 0600, 0) == 0);
        assert(renameat2(account, a, account, b, RENAME_EXCHANGE) == 0);
        expect_key(store, first, NULL, NULL);
        expect_key(store, second, NULL, NULL);
        assert(renameat2(account, a, account, b, RENAME_EXCHANGE) == 0);

        test_foreign(root, store, account, a, credential, check, key, 1001, 123);
        test_foreign(root, store, account, a, credential, check, key, 1000, 124);
        test_foreign(root, store, account, a, credential, check, key, 1000, 123);
        assert(renameat(dir, "uid-1000", dir, "uid-1001") == 0);
        assert(store_can_create(store) == -ESTALE);
        store_free(store);
        assert(store_open(dir, credential, 1001, 123, NULL, &other) < 0);
        assert(renameat(dir, "uid-1001", dir, "uid-1000") == 0);

        assert(store_open(dir, -1, 1000, 123, NULL, &other) < 0);
        assert(store_open(dir, wrong, 1000, 123, NULL, &other) < 0);
        assert(store_open(dir, credential, 1000, 124, NULL, &other) < 0);
        store = open_store(dir, credential, NULL);
        expect_key(store, first, key, "private label");

        fd = openat(account, b, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        assert(fd >= 0 && ftruncate(fd, 32) == 0);
        close(fd);
        expect_key(store, second, NULL, NULL);
        expect_key(store, first, key, "private label");

        fd = openat(account, "manifest", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        assert(fd >= 0 && pread(fd, &byte, 1, 60) == 1);
        byte ^= 1;
        assert(pwrite(fd, &byte, 1, 60) == 1);
        assert(store_can_create(store) == -ESTALE);
        assert(store_put(store, (uint8_t[32]) { 3 }, key, "third") == -ESTALE);
        store_free(store);
        assert(store_open(dir, credential, 1000, 123, NULL, &other) == -EBADMSG);
        assert(store_open(dir, credential, 1000, 123, check, &other) == -EEXIST);

        byte ^= 1;
        assert(pwrite(fd, &byte, 1, 60) == 1);
        close(fd);
        store = open_store(dir, credential, NULL);
        expect_key(store, first, key, "private label");
        store_free(store);
        close(wrong);
        close(account);
        close(dir);
}

static void test_changed_name(StoreChange *change, const TpmKey *replacement) {
        TpmKey other = *replacement;
        TPMT_PUBLIC *pub = &other.public.publicArea;
        uint8_t buf[sizeof *pub];
        size_t n = 0;

        /* A different check object with a valid Name and the same parent. */
        assert(pub->type == TPM2_ALG_KEYEDHASH && pub->unique.keyedHash.size > 0);
        pub->unique.keyedHash.buffer[0] ^= 1;
        assert(Tss2_MU_TPMT_PUBLIC_Marshal(pub, buf, sizeof buf, &n) == TSS2_RC_SUCCESS);
        assert(EVP_Digest(buf, n, other.name.name + 2, NULL, EVP_sha256(), NULL) == 1);
        assert(tpm_key_validate(&other, true) == 0);
        assert(store_change_add(change, &other) == -EBADMSG);
}

static void test_maintenance(int root, int credential, const TpmKey *check, const TpmKey *key) {
        static const struct {
                const Step *steps;
                size_t n;
        } sequences[] = {
                { change_steps, TEST_STORE_CHANGE_STEPS },
                { removal_steps, sizeof removal_steps / sizeof removal_steps[0] },
                { reset_steps, sizeof reset_steps / sizeof reset_steps[0] },
        };
        TpmKey replacement[] = { *check, *key, *key }, found;
        uint8_t before[32], after[32], id[32];
        int dir = new_directory(root, "maintenance"), fd, wrong;
        char label[97], filename[96];
        StoreChange *change;
        Store *store, *other;
        StoreRoot *base;
        size_t n;

        /* Use distinct wrapped areas and salts to detect mixed generations. */
        for (size_t i = 0; i < 3; i++) {
                replacement[i].salt[0] ^= i + 1;
                replacement[i].wrapped.buffer[0] ^= i + 1;
        }
        for (size_t i = 0; i < sizeof sequences / sizeof sequences[0]; i++)
                for (size_t step = 1; step <= sequences[i].n; step++)
                        for (unsigned full = 0; full <= 1; full++)
                                test_maintenance_interruption(root, credential, check, key, replacement,
                                                              sequences[i].steps, sequences[i].n, step, full);

        assert(store_root_open(dir, credential, &base) == 0);
        assert(store_account_stat(base, 1000, before) == -ENOENT);
        assert(store_account_open(base, 1000, 123, check, &store) == 0);
        assert(store_account_open(base, 1001, 124, check, &other) == 0);
        assert(store_put(other, first, key, "foreign") == 0);
        assert(store_put(store, first, key, "first") == 0);
        assert(store_put(store, second, key, "second") == 0);
        assert(store_snapshot(store, before, &n) == 0 && n == 2);
        assert(store_change_begin(store, &change) == 0);
        assert(store_can_create(store) == -EBUSY);
        assert(store_put(store, (uint8_t[32]) { 3 }, key, "busy") == -EBUSY);
        assert(store_remove(store, second) == -EBUSY);
        assert(store_reset(base, 1000) == -EBUSY);
        assert(store_change_begin(store, &(StoreChange*) {}) == -EBUSY);
        assert(store_change_add(change, check) == -EBADMSG);
        test_changed_name(change, replacement);
        assert(store_change_add(change, replacement) == 0);
        assert(store_change_add(change, replacement + 1) == 0);
        assert(store_change_prepare(change) == -EINVAL);
        assert(store_change_commit(change) == -EINVAL);
        assert(store_snapshot(store, after, &n) == 0 && n == 2 && memcmp(before, after, 32) == 0);
        expect_key(store, second, key, "second");
        store_change_free(change);

        for (unsigned i = 0; i < 2; i++) {
                assert(store_change_begin(store, &change) == 0);
                for (size_t j = 0; j < 3; j++)
                        assert(store_change_add(change, replacement + j) == 0);
                assert(store_change_add(change, key) == -EINVAL);
                assert(store_change_commit(change) == -EINVAL);
                if (i == 0) {
                        assert(snprintf(filename, sizeof filename, ".change-1000/%064x.key", 1) > 0);
                        assert(unlinkat(dir, filename, 0) == 0);
                        assert(store_change_prepare(change) == -ENOKEY);
                } else {
                        assert(store_change_prepare(change) == 0);
                        assert(renameat(dir, ".change-1000", dir, ".moved") == 0);
                        assert(mkdirat(dir, ".change-1000", 0700) == 0);
                        assert(store_change_commit(change) == -ESTALE);
                        assert(unlinkat(dir, ".change-1000", AT_REMOVEDIR) == 0);
                        assert(renameat(dir, ".moved", dir, ".change-1000") == 0);
                }
                store_change_free(change);
                expect_key(store, first, key, "first");
                expect_key(store, second, key, "second");
        }

        assert(change_store(store, replacement) == 0);
        assert(store_snapshot(store, after, &n) == 0 && n == 2 && memcmp(before, after, 32) != 0);
        expect_key(store, first, replacement + 1, "first");
        expect_key(store, second, replacement + 2, "second");
        assert(store_remove(store, (uint8_t[32]) {}) == -ENOKEY);
        assert(store_remove(store, first) == 0);
        expect_key(store, first, NULL, NULL);
        assert(store_remove(store, first) == -ENOKEY);
        assert(store_entry(store, 0, id, &found, label) == 0);
        assert(memcmp(id, second, sizeof id) == 0 && strcmp(label, "second") == 0);
        assert(store_entry(store, 1, id, &found, label) == -ERANGE);
        assert(store_get_entry(store, first, &found, label) == -ENXIO);
        assert(store_get_entry(store, second, &found, label) == 0);

        assert(snprintf(filename, sizeof filename, "uid-1000/%064x.key", 2) > 0);
        fd = openat(dir, filename, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        assert(fd >= 0 && ftruncate(fd, 40) == 0);
        close(fd);
        memset(id, 0, sizeof id);
        assert(store_entry(store, 0, id, &found, label) == -ENOKEY);
        assert(memcmp(id, second, sizeof id) == 0);
        assert(store_get_entry(store, second, &found, label) == -ENOKEY);
        assert(store_change_begin(store, &change) == 0);
        assert(store_change_add(change, check) == 0);
        assert(store_change_add(change, key) == -ENOKEY);
        assert(store_change_commit(change) == -EINVAL);
        store_change_free(change);
        assert(store_snapshot(store, after, &n) == 0 && n == 1);
        assert(store_account_stat(base, 1000, before) == 0);
        assert(unlinkat(dir, "uid-1000/manifest", 0) == 0);
        assert(store_get_entry(store, first, &found, label) == -ENOENT);
        assert(store_account_stat(base, 1000, after) == 0 && memcmp(before, after, 32) != 0);
        assert(mkdirat(dir, ".change-1000", 0700) == 0);
        assert(store_reset(base, 1000) == 0);
        assert(faccessat(dir, ".change-1000", F_OK, 0) < 0 && errno == ENOENT);
        assert(store_current(store) == -ESTALE);
        store_free(store);
        assert(store_account_open(base, 1000, 125, check, &store) == 0);
        assert(store_snapshot(store, NULL, &n) == 0 && n == 0);
        store_free(store);
        expect_key(other, first, key, "foreign");
        store_free(other);
        store_root_unref(base);

        wrong = test_credential_new();
        assert(store_root_open(dir, wrong, &base) == 0);
        assert(store_account_open(base, 1000, 125, NULL, &store) == -EBADMSG);
        assert(store_reset(base, 1000) == 0);
        assert(store_account_open(base, 1000, 126, check, &store) == 0);
        store_free(store);
        store_root_unref(base);
        close(wrong);
        assert(store_open(dir, credential, 1001, 124, NULL, &other) == 0);
        expect_key(other, first, key, "foreign");
        store_free(other);
        close(dir);
}

static void expect_orphan(int dir, int retained, int log_fd) {
        static const char prefix[] = "Unexpected files in the key store, retained as ";
        struct stat old, new;
        char line[128], *name;
        ssize_t n;

        assert(pending_orphan_sync < 0);
        n = read(log_fd, line, sizeof line - 1);
        assert(n > 0);
        line[n] = 0;
        assert(strncmp(line, prefix, strlen(prefix)) == 0);
        name = line + strlen(prefix);
        assert(strncmp(name, ".orphan-", 8) == 0 && strspn(name + 8, "0123456789abcdef") == 16);
        assert(strcmp(name + 24, ".\n") == 0);
        name[24] = 0;
        assert(fstatat(dir, name, &new, AT_SYMLINK_NOFOLLOW) == 0);
        assert(fstat(retained, &old) == 0 && old.st_dev == new.st_dev && old.st_ino == new.st_ino);
}

static void test_leftovers(int root, int credential, const TpmKey *check, const TpmKey *key) {
        int dir = new_directory(root, "leftovers");
        char record[69];
        uint64_t generation = 1;
        StoreRoot *base;
        Store *store;

        assert(snprintf(record, sizeof record, "%064x.key", 1) == 68);
        assert(store_root_open(dir, credential, &base) == 0);
        assert(store_account_open(base, 1000, generation, check, &store) == 0);
        assert(store_put(store, first, key, "first") == 0);
        for (unsigned change = 0; change <= 1; change++)
                for (unsigned i = 0; i < 5; i++) {
                        int retained, saved, fds[2];
                        struct stat st;

                        if (change) {
                                store_free(store);
                                retained = new_directory(dir, ".change-1000");
                                make_file(retained, "manifest", 1);
                                make_file(retained, record, 1);
                        } else
                                retained = directory(dir, "uid-1000");

                        if (i == 0)
                                make_file(retained, "unexpected", 19);
                        else if (i == 1)
                                assert(fchmodat(retained, "manifest", 0640, 0) == 0);
                        else if (i == 2)
                                assert(fchmodat(retained, record, 0400, 0) == 0);
                        else {
                                int child = new_directory(retained, "subdirectory");

                                make_file(child, "unexpected", 256U * 1024 * 1024);
                                close(child);
                                if (i == 4)
                                        assert(symlinkat("subdirectory/unexpected", retained, "unexpected") == 0);
                        }

                        assert(pipe2(fds, O_CLOEXEC) == 0);
                        saved = dup(STDERR_FILENO);
                        assert(saved >= 0 && dup2(fds[1], STDERR_FILENO) == STDERR_FILENO);
                        close(fds[1]);
                        if (change)
                                assert(store_account_open(base, 1000, generation, NULL, &store) == 0);
                        else {
                                assert(store_reset(base, 1000) == 0);
                                store_free(store);
                        }
                        assert(dup2(saved, STDERR_FILENO) == STDERR_FILENO);
                        close(saved);
                        expect_orphan(dir, retained, fds[0]);
                        close(fds[0]);

                        if (change) {
                                StoreChange *c;

                                expect_key(store, first, key, "first");
                                assert(store_change_begin(store, &c) == 0);
                                store_change_free(c);
                        } else {
                                assert(store_account_open(base, 1000, ++generation, check, &store) == 0);
                                assert(store_put(store, first, key, "first") == 0);
                        }
                        assert(store_can_create(store) == 0);
                        assert(fstatat(retained, record, &st, AT_SYMLINK_NOFOLLOW) == 0);
                        assert((st.st_mode & 07777) == (i == 2 ? 0400 : 0600));
                        assert(fstatat(retained, "manifest", &st, AT_SYMLINK_NOFOLLOW) == 0);
                        assert((st.st_mode & 07777) == (i == 1 ? 0640 : 0600));
                        if (i == 0)
                                assert(fstatat(retained, "unexpected", &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_size == 19);
                        if (i == 3)
                                assert(faccessat(retained, "subdirectory/unexpected", F_OK, 0) == 0);
                        if (i == 4)
                                assert(fstatat(retained, "unexpected", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode));
                        close(retained);
                }
        assert(store_reset(base, 1000) == 0);
        store_free(store);
        store_root_unref(base);
        close(dir);
}

static void test_quota(int root, int credential, const TpmKey *check, const TpmKey *key) {
        int dir, account, other;
        struct stat manifest, record;
        off_t used;
        char name[69];
        Store *store;

        dir = new_directory(root, "quota");
        store = open_store(dir, credential, check);
        account = directory(dir, "uid-1000");
        other = new_directory(dir, "uid-1001");
        assert(snprintf(name, sizeof name, "%064x.key", 0) == 68);
        assert(fstatat(account, name, &record, AT_SYMLINK_NOFOLLOW) == 0);
        assert(fstatat(account, "manifest", &manifest, AT_SYMLINK_NOFOLLOW) == 0);
        used = record.st_size + manifest.st_size;
        int orphan = new_directory(dir, ".orphan-0000000000000001");

        make_file(orphan, "retained", 256U * 1024 * 1024 - used - 8192);
        assert(store_can_create(store) == -EDQUOT);
        assert(unlinkat(orphan, "retained", 0) == 0);
        close(orphan);
        assert(unlinkat(dir, ".orphan-0000000000000001", AT_REMOVEDIR) == 0);
        for (unsigned i = 0; i < 2; i++) {
                off_t limit = (i == 0 ? 8 : 256) * 1024 * 1024;
                int fd;

                fd = openat(i == 0 ? account : other, "padding", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
                assert(fd >= 0);
                assert(ftruncate(fd, limit - used - 1) == 0);
                assert(store_can_create(store) == -EDQUOT);
                assert(store_put(store, first, key, "over limit") == -EDQUOT);
                StoreChange *change;
                TpmKey replacement = *check;

                replacement.salt[0] ^= 1;
                assert(store_change_begin(store, &change) == 0);
                assert(store_change_add(change, &replacement) == -EDQUOT);
                store_change_free(change);
                assert(ftruncate(fd, limit - used - 8192) == 0);
                assert(store_can_create(store) == 0);
                assert(ftruncate(fd, 0) == 0);
                close(fd);
        }

        for (unsigned i = 1; i <= 256; i++) {
                uint8_t id[32] = { [30] = i >> 8, [31] = i };

                assert(store_can_create(store) == 0);
                assert(store_put(store, id, key, "stored") == 0);
        }

        store_free(store);
        store = open_store(dir, credential, NULL);
        expect_key(store, first, key, "stored");
        expect_key(store, (uint8_t[32]) { [30] = 1 }, key, "stored");
        assert(store_can_create(store) == -EDQUOT);
        assert(store_put(store, (uint8_t[32]) { 1 }, key, "extra") == -EDQUOT);
        store_free(store);
        close(other);
        close(account);
        close(dir);
}

void test_store(const TpmKey *check, const TpmKey *key, const char *pin, const char *test_root) {
        int root, credential;

        root = directory(AT_FDCWD, test_root);
        credential = test_credential_new();
        test_records(root, credential, check, key, pin);
        test_uncertain(root, credential, check, key);
        test_staging(root, credential, check, key);
        test_orphans(root, credential, check, key);
        test_maintenance(root, credential, check, key);
        test_leftovers(root, credential, check, key);
        test_quota(root, credential, check, key);
        for (size_t i = 1; i <= sizeof transaction / sizeof transaction[0]; i++) {
                if (i <= 8) {
                        test_interruption(root, credential, check, key, i, false, false);
                        test_interruption(root, credential, check, key, i, true, false);
                }
                test_interruption(root, credential, check, key, i, false, true);
                test_interruption(root, credential, check, key, i, true, true);
        }
        close(credential);
        close(root);
}
