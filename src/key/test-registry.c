/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "registry.h"
#include "test-store.h"

#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>

#define MACHINE_ID "1f3c34ca59214fe4b48589d88c61e26d"
#define HOME_RECORD(name, uid, extra)                                    \
        "{\"userName\":\"" name "\",\"disposition\":\"regular\","          \
        "\"binding\":{\"" MACHINE_ID "\":{\"uid\":" uid                   \
        ",\"gid\":1000,\"storage\":\"directory\"}},"                     \
        "\"status\":{\"" MACHINE_ID "\":{\"service\":\"io.systemd.Home\"," \
        "\"state\":\"active\"}}" extra "}"
#define HOME_UUID ",\"uuid\":\"d181591b-d0fa-4c7e-96ae-196107858191\""
#define OTHER_UUID ",\"uuid\":\"d181591b-d0fa-4c7e-96ae-196107858192\""

static const char *user = "local", *home, *bus_error;
static uid_t reported_uid = 1000;
static const uint8_t key_id[32] = { 1 };
static sd_bus* new_bus(int *peer);

int __wrap_sd_id128_get_machine(sd_id128_t *ret) {
        return sd_id128_from_string(MACHINE_ID, ret);
}

int __wrap_getpwuid_r(uid_t uid, struct passwd *pw, char *buf, size_t size, struct passwd **ret) {
        assert(uid == 1000);
        if (!user) {
                *ret = NULL;
                return 0;
        }
        assert(strlen(user) < size);
        *pw = (struct passwd) { .pw_uid = reported_uid, .pw_name = strcpy(buf, user) };
        *ret = pw;
        return 0;
}

int __wrap_sd_bus_call(sd_bus *bus, sd_bus_message *m, uint64_t timeout, sd_bus_error *error, sd_bus_message **ret) {
        uint32_t uid;

        assert(sd_bus_message_is_method_call(m, "org.freedesktop.home1.Manager", "GetUserRecordByUID"));
        assert(strcmp(sd_bus_message_get_destination(m), "org.freedesktop.home1") == 0);
        assert(strcmp(sd_bus_message_get_path(m), "/org/freedesktop/home1") == 0);
        assert(sd_bus_message_get_auto_start(m) == 0 && timeout > 0 && timeout <= 50000);
        assert(sd_bus_message_seal(m, 1, 0) >= 0 && sd_bus_message_rewind(m, true) >= 0);
        assert(sd_bus_message_read(m, "u", &uid) > 0 && uid == 1000);
        if (bus_error || !home)
                return sd_bus_error_set_const(error, bus_error ?: "org.freedesktop.home1.NoSuchHome", "No record.");
        assert(sd_bus_message_new_method_return(m, ret) >= 0);
        assert(sd_bus_message_append(*ret, "sbo", home, true, "/org/freedesktop/home1/home/1000") >= 0);
        assert(sd_bus_message_seal(*ret, 2, 0) >= 0 && sd_bus_message_rewind(*ret, true) >= 0);
        return 1;
}

static Account* acquire(StoreRoot *root, sd_bus *bus) {
        Account *a;

        assert(registry_acquire(root, bus, 1000, false, &a) == 0);
        assert(a->managed && a->generation && a->uid == 1000);
        assert(registry_verify(bus, a) == 0);
        return a;
}

static int make_directory(int parent, const char *name) {
        int fd;

        assert(mkdirat(parent, name, 0700) == 0);
        fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        assert(fd >= 0);
        return fd;
}

static void test_change(int dir, Account *a, const TpmKey *check, const TpmKey *key) {
        StoreChange *c;
        TpmKey replacement = *check;

        assert(store_change_begin(a->store, &c) == 0);
        replacement.salt[0] ^= 1;
        assert(store_change_add(c, &replacement) == 0);
        replacement = *key;
        replacement.salt[0] ^= 1;
        assert(store_change_add(c, &replacement) == 0);
        assert(store_change_prepare(c) == 0);
        assert(renameat(dir, ".change-1000/account", dir, "saved") == 0);
        assert(store_change_commit(c) == -ENOENT);
        assert(renameat(dir, "saved", dir, ".change-1000/account") == 0);
        assert(store_change_commit(c) == 0);
        store_change_free(c);
}

static void test_identity(int dir, sd_bus *bus, const TpmKey *check, const TpmKey *key) {
        int fd, credential = test_credential_new();
        Account *a, *other;
        StoreRoot *root;
        uint64_t generation;
        char label[97];
        TpmKey found;

        assert(store_root_open(dir, credential, &root) == 0);
        assert(registry_retire(dir, 1000) == -EWOULDBLOCK);
        assert(registry_acquire(root, bus, (uid_t) -1, false, &other) == -EINVAL);
        assert(registry_acquire(root, NULL, 1000, false, &other) == -ENOTCONN);
        reported_uid = 1001;
        assert(registry_acquire(root, bus, 1000, false, &other) == -ESRCH);
        reported_uid = 1000;
        user = NULL;
        assert(registry_acquire(root, bus, 1000, false, &other) == -ESRCH);
        user = "local";
        bus_error = SD_BUS_ERROR_ACCESS_DENIED;
        assert(registry_acquire(root, bus, 1000, false, &other) < 0);
        bus_error = NULL;
        home = "{}";
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        home = "invalid";
        assert(registry_acquire(root, bus, 1000, false, &other) == -EBADMSG);
        home = "{\"uuid\":\"invalid\"}";
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        home = "{\"uuid\":\"00000000-0000-0000-0000-000000000000\"}";
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        home = NULL;
        bus_error = SD_BUS_ERROR_NAME_HAS_NO_OWNER;
        a = acquire(root, bus);
        assert(a->empty && !a->store && !a->next_generation);
        assert(faccessat(dir, "uid-1000", F_OK, 0) < 0 && errno == ENOENT);
        user = "other";
        assert(registry_verify(bus, a) == -EACCES);
        user = "local";
        bus_error = NULL;
        other = acquire(root, bus);
        assert(a->enroll(a, check) == 0);
        assert(registry_verify(bus, other) == -ESTALE);
        registry_release(other);
        assert(!a->empty && a->store && registry_verify(bus, a) == 0);
        assert(a->enroll(a, check) == -EEXIST);
        assert(store_put(a->store, key_id, key, "record") == 0);
        test_change(dir, a, check, key);
        generation = a->generation;
        registry_release(a);

        fd = openat(dir, "uid-1000/.new", O_WRONLY | O_CREAT | O_EXCL, 0600);
        assert(fd >= 0);
        close(fd);
        user = "other";
        assert(registry_acquire(root, bus, 1000, false, &a) == -EACCES);
        user = "local";
        assert(registry_acquire(root, bus, 1000, true, &a) == 0);
        assert(a->store && !a->empty && !a->enroll && !a->reset && generation == a->generation);
        assert(faccessat(dir, "uid-1000/.new", F_OK, 0) == 0);
        registry_release(a);
        a = acquire(root, bus);
        assert(faccessat(dir, "uid-1000/.new", F_OK, 0) < 0 && errno == ENOENT);
        assert(store_get(a->store, key_id, &found, label) == 0 && strcmp(label, "record") == 0);
        uint64_t next = a->next_generation;
        a->next_generation = 0;
        assert(a->reset(a) == -EINVAL);
        a->next_generation = a->generation;
        assert(a->reset(a) == -EINVAL);
        a->next_generation = next;
        assert(renameat(dir, "uid-1000/account", dir, "saved") == 0);
        assert(registry_verify(bus, a) < 0 && store_current(a->store) < 0);
        assert(registry_acquire(root, bus, 1000, false, &other) < 0);
        assert(renameat(dir, "saved", dir, "uid-1000/account") == 0);
        assert(registry_verify(bus, a) == 0);
        assert(fchmodat(dir, "uid-1000/account", 0640, 0) == 0);
        assert(registry_verify(bus, a) < 0);
        assert(fchmodat(dir, "uid-1000/account", 0600, 0) == 0);
        assert(renameat(dir, "uid-1000", dir, "uid-1001") == 0);
        assert(store_identity_read(root, 1001, &(StoreIdentity) {}) == -EBADMSG);
        assert(renameat(dir, "uid-1001", dir, "uid-1000") == 0);
        fd = openat(dir, "uid-1000/account", O_RDWR | O_CLOEXEC);
        assert(fd >= 0);
        uint8_t original[81], changed[81];
        assert(pread(fd, original, sizeof original, 0) == sizeof original);
        memcpy(changed, original, sizeof original);
        changed[16] ^= 1;
        assert(pwrite(fd, changed, sizeof changed, 0) == sizeof changed);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EBADMSG);
        assert(EVP_Digest(changed, 49, changed + 49, NULL, EVP_sha256(), NULL) == 1);
        assert(pwrite(fd, changed, sizeof changed, 0) == sizeof changed);
        StoreIdentity identity;
        Store *store;
        assert(store_identity_read(root, 1000, &identity) == 0);
        assert(store_identity_open(root, 1000, &identity, true, &store) == -EBADMSG);
        assert(registry_verify(bus, a) == -ESTALE);
        memcpy(changed, original, sizeof original);
        changed[8] ^= 1;
        assert(EVP_Digest(changed, 49, changed + 49, NULL, EVP_sha256(), NULL) == 1);
        assert(pwrite(fd, changed, sizeof changed, 0) == sizeof changed);
        assert(registry_verify(bus, a) == -ESTALE);
        assert(a->reset(a) == -ESTALE);
        assert(pwrite(fd, original, sizeof original, 0) == sizeof original);
        close(fd);
        assert(registry_verify(bus, a) == 0);

        home = HOME_RECORD("local", "1000", "");
        assert(registry_verify(bus, a) == -EACCES);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        home = HOME_RECORD("local", "1000", HOME_UUID);
        assert(registry_verify(bus, a) == -EACCES);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        registry_release(a);
        store_root_unref(root);
        assert(registry_retire(dir, 1000) == 0);
        assert(registry_retire(dir, 1000) == -ENOENT);
        DIR *d = fdopendir(dup(dir));
        assert(d);
        bool retained = false;
        for (struct dirent *de; (de = readdir(d)); )
                if (strncmp(de->d_name, ".archive-1000-", 14) == 0) {
                        fd = openat(dir, de->d_name, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
                        assert(fd >= 0 && faccessat(fd, "manifest", F_OK, 0) == 0 && faccessat(fd, "account", F_OK, 0) == 0);
                        close(fd);
                        retained = true;
                }
        closedir(d);
        assert(retained);

        assert(store_root_open(dir, credential, &root) == 0);
        a = acquire(root, bus);
        assert(a->empty && a->generation != generation);
        assert(a->enroll(a, check) == 0);
        user = "renamed";
        home = HOME_RECORD("renamed", "1000", HOME_UUID);
        assert(registry_verify(bus, a) == 0);
        int peer;
        sd_bus *pending = new_bus(&peer);
        sd_bus_message *signal;
        assert(sd_bus_message_new_signal(pending, &signal, "/org/freedesktop/login1",
                                         "org.freedesktop.login1.Manager", "PrepareForSleep") >= 0);
        assert(sd_bus_message_append(signal, "b", true) >= 0 && sd_bus_message_seal(signal, 11, 0) >= 0);
        assert(sd_bus_enqueue_for_read(pending, signal) >= 0);
        assert(registry_verify(pending, a) == -EAGAIN);
        sd_bus_message_unref(signal);
        sd_bus_close_unref(pending);
        close(peer);
        user = "local";
        home = HOME_RECORD("local", "1000", OTHER_UUID);
        assert(registry_verify(bus, a) == -EACCES);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        home = HOME_RECORD("local", "1000", "");
        assert(registry_verify(bus, a) == -EACCES);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        home = NULL;
        assert(registry_verify(bus, a) == -EACCES);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        bus_error = SD_BUS_ERROR_NAME_HAS_NO_OWNER;
        assert(registry_verify(bus, a) == -EACCES);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        bus_error = NULL;
        home = HOME_RECORD("local", "1000", HOME_UUID);
        other = acquire(root, bus);
        assert(other->store && other->generation == a->generation);
        registry_release(other);
        home = NULL;
        registry_release(a);
        store_root_unref(root);
        close(credential);
        close(dir);
}

static void test_home_name(int dir, sd_bus *bus, const TpmKey *check, const TpmKey *key) {
        static const char *const invalid[] = {
                HOME_RECORD("other", "1000", ""),
                HOME_RECORD("other", "1000", HOME_UUID),
                HOME_RECORD("local", "1001", HOME_UUID),
                HOME_RECORD("local", "1001", ""),
                HOME_RECORD("local", "1000.0", ""),
                HOME_RECORD("local", "\"1000\"", ""),
                HOME_RECORD("local", "1001", ",\"uid\":1000"),
                HOME_RECORD("local", "1000", ",\"uuid\":null"),
                HOME_RECORD("local", "1000", ",\"uuid\":1234"),
                HOME_RECORD("local", "1000", ",\"uuid\":\"invalid\""),
                HOME_RECORD("local", "1000", ",\"uuid\":\"00000000000000000000000000000000\""),
                "{\"userName\":\"local\"}",
                "{\"uid\":1000}",
                "{\"userName\":\"local\",\"uid\":1000,\"uuid\":\"\"}",
                "{\"userName\":\"local\",\"uid\":1001}",
                "{\"userName\":\"local\",\"binding\":{\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\":{\"uid\":1000}}}",
        };
        int credential = test_credential_new();
        Account *a, *other;
        StoreRoot *root;
        char label[97];
        TpmKey found;

        assert(store_root_open(dir, credential, &root) == 0);
        home = HOME_RECORD("local", "1000", "");
        a = acquire(root, bus);
        assert(a->empty && a->enroll(a, check) == 0);
        assert(store_put(a->store, key_id, key, "record") == 0);
        for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
                home = invalid[i];
                assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
                assert(registry_verify(bus, a) == -EACCES);
        }

        home = "{\"userName\":\"local\",\"uid\":1000,\"binding\":[]}";
        assert(registry_verify(bus, a) == -EBADMSG);
        home = "{\"userName\":\"local\",\"uid\":1000,\"binding\":{\"" MACHINE_ID "\":null}}";
        assert(registry_verify(bus, a) == -EBADMSG);
        home = HOME_RECORD("local", "1000", ",\"uid\":1001");
        assert(registry_verify(bus, a) == 0);

        home = HOME_RECORD("local", "1000", "");
        reported_uid = 1001;
        assert(registry_acquire(root, bus, 1000, false, &other) == -ESRCH);
        reported_uid = 1000;
        user = "other";
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        assert(registry_verify(bus, a) == -EACCES);
        home = HOME_RECORD("other", "1000", HOME_UUID);
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        assert(registry_verify(bus, a) == -EACCES);
        user = "local";
        home = NULL;
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        assert(registry_verify(bus, a) == -EACCES);
        bus_error = SD_BUS_ERROR_NAME_HAS_NO_OWNER;
        assert(registry_acquire(root, bus, 1000, false, &other) == -EACCES);
        assert(registry_verify(bus, a) == -EACCES);
        bus_error = SD_BUS_ERROR_NO_REPLY;
        assert(registry_acquire(root, bus, 1000, false, &other) < 0);
        assert(registry_verify(bus, a) < 0);
        bus_error = NULL;

        home = HOME_RECORD("local", "1000", HOME_UUID);
        assert(registry_verify(bus, a) == 0);
        other = acquire(root, bus);
        assert(other->generation == a->generation && other->store);
        assert(store_get(other->store, key_id, &found, label) == 0 && strcmp(label, "record") == 0);
        registry_release(other);
        home = "{\"userName\":\"local\",\"uid\":1000}";
        assert(registry_verify(bus, a) == 0);
        home = HOME_RECORD("local", "1000", "");
        assert(registry_acquire(root, bus, 1000, true, &other) == 0);
        assert(other->generation == a->generation && other->store);
        registry_release(other);
        registry_release(a);
        home = NULL;
        store_root_unref(root);
        close(credential);
        close(dir);
}

static sd_bus* new_bus(int *peer) {
        int sockets[2];
        sd_bus *bus;

        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
        assert(sd_bus_new(&bus) == 0);
        assert(sd_bus_set_fd(bus, sockets[0], sockets[0]) >= 0);
        assert(sd_bus_start(bus) >= 0);
        *peer = sockets[1];
        return bus;
}

sd_bus *test_registry_bus(int *peer) {
        return new_bus(peer);
}

void test_registry_user(const char *name) {
        user = name;
}

static void test_interruption(int dir, sd_bus *bus, const TpmKey *check, const TpmKey *key,
                              size_t step, bool reset, bool replace) {
        int credential = test_credential_new(), status;
        const size_t exchange = reset ? 6 : replace ? 14 : 13;
        StoreRoot *root;
        uint64_t next = 0, previous = 0;
        Account *a;
        pid_t child;

        assert(store_root_open(dir, credential, &root) == 0);
        a = acquire(root, bus);
        if (reset || replace) {
                assert(a->enroll(a, check) == 0);
                assert(store_put(a->store, key_id, key, "record") == 0);
                previous = a->generation;
                registry_release(a);
                store_root_unref(root);
                if (replace) {
                        close(credential);
                        credential = test_credential_new();
                }
                assert(store_root_open(dir, credential, &root) == 0);
                a = acquire(root, bus);
                next = a->next_generation;
                assert(next && next != previous && !a->empty);
                if (replace) {
                        assert(!a->store && a->reset(a) == 0);
                        registry_release(a);
                        a = acquire(root, bus);
                        assert(a->empty && a->generation == next);
                }
        } else
                next = a->generation;

        registry_release(a);
        store_root_unref(root);
        int pipe_fd[2];
        assert(pipe2(pipe_fd, O_CLOEXEC) == 0);
        child = fork();
        assert(child >= 0);
        if (child == 0) {
                int peer;

                /* The storage credential is not inherited across fork. */
                assert(store_root_open(dir, credential, &root) == 0);
                a = acquire(root, new_bus(&peer));
                next = reset ? a->next_generation : a->generation;
                assert(write(pipe_fd[1], &next, sizeof next) == sizeof next);
                test_store_interrupt_registry(step, reset, replace);
                if (reset)
                        (void) a->reset(a);
                else
                        (void) a->enroll(a, check);
                _exit(2);
        }
        assert(waitpid(child, &status, 0) == child);
        assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        assert(read(pipe_fd[0], &next, sizeof next) == sizeof next);
        close(pipe_fd[0]);
        close(pipe_fd[1]);
        assert(next && next != previous);

        assert(store_root_open(dir, credential, &root) == 0);
        a = acquire(root, bus);
        if (reset && step < exchange) {
                TpmKey existing;
                char label[97];

                assert(a->generation == previous && a->store && !a->empty);
                assert(store_get(a->store, key_id, &existing, label) == 0);
                assert(a->reset(a) == 0);
        } else if (reset || step < exchange) {
                assert(!a->store && a->empty);
                if (reset || replace) {
                        int fd = openat(dir, "uid-1000/unexpected", O_CREAT | O_WRONLY | O_EXCL, 0600);

                        assert(a->generation == next);
                        assert(fd >= 0);
                        close(fd);
                        assert(a->enroll(a, check) == -EBADMSG);
                        assert(unlinkat(dir, "uid-1000/unexpected", 0) == 0);
                }
                assert(a->enroll(a, check) == 0);
        } else
                assert(a->generation == next && a->store && !a->empty);
        registry_release(a);
        store_root_unref(root);
        close(credential);
        close(dir);
}

void test_registry(const TpmKey *check, const TpmKey *key, const char *test_root) {
        int peer;
        sd_bus *bus = new_bus(&peer);
        int dir = open(test_root, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
        assert(dir >= 0);
        test_identity(make_directory(dir, "registry"), bus, check, key);
        test_home_name(make_directory(dir, "home"), bus, check, key);
        for (unsigned i = 0; i < 3; i++)
                for (size_t step = 1; step <= (i == 0 ? 14 : i == 1 ? 7 : 15); step++) {
                        char name[64];

                        snprintf(name, sizeof name, "registry-%u-%zu", i, step);
                        test_interruption(make_directory(dir, name), bus, check, key, step, i == 1, i == 2);
                }
        close(dir);
        sd_bus_close_unref(bus);
        close(peer);
}
