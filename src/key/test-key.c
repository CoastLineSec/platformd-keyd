/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "key-client.h"
#include "keyd.h"
#include "test-maintenance.h"
#include "test-permissions.h"
#include "test-pin-recovery.h"
#include "test-store.h"
#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/x509.h>

static const uint8_t message[] = { 'a', 0, 'b', 0xff };
static bool refuse_pidfd;
static bool defer_kill, fail_allocation;
static unsigned fail_manifest, fail_record, fail_digest, record_reads;
static const char *unreadable_record;

static int record_error = EIO;

void test_fail_record_read(int error) {
        record_error = error;
        fail_record = 1;
}

int __real_pidfd_open(pid_t pid, unsigned flags);
int __real_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned flags);
int __real_openat64(int fd, const char *name, int flags, ...);
EVP_CIPHER_CTX *__real_EVP_CIPHER_CTX_new(void);
int __real_EVP_Digest(const void *p, size_t size, uint8_t *out, unsigned *n, const EVP_MD *type, ENGINE *impl);

int __wrap_EVP_Digest(const void *p, size_t size, uint8_t *out, unsigned *n, const EVP_MD *type, ENGINE *impl) {
        if (fail_digest && --fail_digest == 0)
                return 0;
        return __real_EVP_Digest(p, size, out, n, type, impl);
}

int __wrap_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned flags) {
        if (defer_kill && sig == SIGKILL) {
                defer_kill = false;
                return 0;
        }
        return __real_pidfd_send_signal(pidfd, sig, info, flags);
}

int __wrap_openat64(int fd, const char *name, int flags, ...) {
        if (flags & O_CREAT) {
                va_list ap;
                mode_t mode;

                va_start(ap, flags);
                mode = va_arg(ap, mode_t);
                va_end(ap);
                return __real_openat64(fd, name, flags, mode);
        }
        if (fail_manifest && strcmp(name, "manifest") == 0 && --fail_manifest == 0) {
                errno = EMFILE;
                return -1;
        }
        if (strlen(name) == 68 && strcmp(name + 64, ".key") == 0) {
                record_reads++;
                if ((unreadable_record && strcmp(name, unreadable_record) == 0) ||
                    (fail_record && --fail_record == 0)) {
                        errno = record_error;
                        record_error = EIO;
                        return -1;
                }
        }
        return __real_openat64(fd, name, flags);
}

EVP_CIPHER_CTX *__wrap_EVP_CIPHER_CTX_new(void) {
        if (fail_allocation) {
                fail_allocation = false;
                return NULL;
        }
        return __real_EVP_CIPHER_CTX_new();
}

int __wrap_pidfd_open(pid_t pid, unsigned flags) {
        if (refuse_pidfd) {
                refuse_pidfd = false;
                errno = EMFILE;
                return -1;
        }
        return __real_pidfd_open(pid, flags);
}

typedef struct Fixture {
        TestTpm tpm;
        Manager manager;
        Store *store;
        TpmKey check, key;
        uint64_t account;
        uid_t uid;
        uint8_t id[32];
        sd_event *event;
        Session sessions[2];
        int lookup, presenter;
        bool asleep;
        unsigned n_prompts, invalidate_after;
        Store *others[8];
        int channels[8];
        Operation shown;
        KeyClient client;
        char pin[17];
} Fixture;

static Store *account(uid_t uid, uint64_t *ret_generation, void *userdata) {
        Fixture *f = userdata;

        *ret_generation = f->account;
        if (uid >= 100000 && uid - 100000 < 8)
                return f->others[uid - 100000];
        return uid == f->uid ? f->store : NULL;
}

static int lookup(pid_t pid, Session *ret, void *userdata) {
        Fixture *f = userdata;

        if (f->asleep)
                return -EHOSTDOWN;
        if (f->lookup < 0)
                return f->lookup;
        if (f->invalidate_after > 0 && --f->invalidate_after == 0)
                f->sessions[f->lookup].generation++;
        *ret = f->sessions[f->lookup];
        return 0;
}

static int enumerate(uid_t uid, const Session **ret, size_t *ret_n, void *userdata) {
        Fixture *f = userdata;

        *ret = f->sessions;
        *ret_n = 2;
        return 0;
}

static int present(const Operation *o, void *userdata) {
        Fixture *f = userdata;
        int pair[2];

        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        f->shown = *o;
        f->n_prompts++;
        if (o->uid != getuid()) {
                assert(o->uid >= 100000 && o->uid - 100000 < 8);
                f->channels[o->uid - 100000] = pair[0];
                return pair[1];
        }
        assert(f->presenter < 0);
        f->presenter = pair[0];
        return pair[1];
}

static void connect_client(Fixture *f, KeyClient *client) {
        int pair[2];

        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
        assert(sd_varlink_server_add_connection(f->manager.server, pair[0], NULL) >= 0);
        assert(key_client_open(client, f->event, pair[1]) >= 0);
}

static void step(Fixture *f) {
        assert(sd_event_run(f->event, 5000000) > 0);
}

static void wait_prompt(Fixture *f) {
        unsigned n = f->n_prompts;

        while (!f->client.done && f->n_prompts == n)
                step(f);
        assert(f->n_prompts == n + 1);
        assert(f->manager.pending);
}

static void respond(Fixture *f, const Operation *o, bool approve, bool wrong) {
        Decision d = { .approve = approve };

        assert(mlock(&d, sizeof d) == 0);
        assert(operation_hash(o, d.commitment) == 0);
        if (approve)
                memcpy(d.pin, f->pin, sizeof f->pin);
        if (wrong)
                d.pin[0] = d.pin[0] == '0' ? '1' : '0';

        assert(send(f->presenter, &d, sizeof d, MSG_NOSIGNAL) == sizeof d);
        explicit_bzero(&d, sizeof d);
        munlock(&d, sizeof d);
}

static void finish(Fixture *f, const char *error) {
        while (!f->client.done)
                step(f);

        assert(!f->manager.pending);
        assert(strcmp(f->client.error, error) == 0);
        if (*error)
                assert(f->client.signature_size == 0 && f->client.der_size == 0);
        key_client_close(&f->client);

        if (f->presenter >= 0) {
                char c;

                assert(recv(f->presenter, &c, 1, MSG_DONTWAIT) == 0);
                close(f->presenter);
                f->presenter = -1;
        }
        while (sd_varlink_server_current_connections(f->manager.server) > 0 || f->manager.worker)
                step(f);
        assert(test_tpm_idle(&f->tpm) == 0);
}

static void sign_request(Fixture *f) {
        connect_client(f, &f->client);
        assert(key_client_sign(&f->client, f->id, message, sizeof message) >= 0);
        wait_prompt(f);
}

static void check_signature(const KeyClient *key, const KeyClient *reply) {
        static const uint8_t prefix[] = "io.platformd.Key.Sign.v1";
        uint8_t bytes[sizeof prefix + 32 + 4 + sizeof message] = {};
        const unsigned char *p = key->der;
        EVP_PKEY *public;
        EVP_MD_CTX *ctx;

        public = d2i_PUBKEY(NULL, &p, key->der_size);
        assert(public && p == key->der + key->der_size);
        assert(EVP_PKEY_is_a(public, "EC") && EVP_PKEY_get_bits(public) == 256);
        memcpy(bytes, prefix, sizeof prefix);
        memcpy(bytes + sizeof prefix, key->id, 32);
        bytes[sizeof prefix + 32 + 3] = sizeof message;
        memcpy(bytes + sizeof prefix + 32 + 4, message, sizeof message);

        ctx = EVP_MD_CTX_new();
        assert(ctx);
        assert(EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, public) == 1);
        assert(EVP_DigestVerify(ctx, reply->signature, reply->signature_size, bytes, sizeof bytes) == 1);
        bytes[sizeof bytes - 1] ^= 1;
        assert(EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, public) == 1);
        assert(EVP_DigestVerify(ctx, reply->signature, reply->signature_size, bytes, sizeof bytes) == 0);
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(public);
}

static int on_discovery(sd_varlink *link, sd_json_variant *parameters, const char *error_id,
                        sd_varlink_reply_flags_t flags, void *userdata) {
        sd_json_variant **reply = userdata;

        assert(!error_id && !flags && parameters && !*reply);
        *reply = sd_json_variant_ref(parameters);
        return 0;
}

static void test_discovery(Fixture *f) {
        sd_json_variant *reply = NULL, *interfaces;
        sd_varlink_interface *description = NULL;
        sd_varlink *link;
        bool found = false;
        int pair[2];

        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
        assert(sd_varlink_server_add_connection(f->manager.server, pair[0], NULL) >= 0);
        assert(sd_varlink_connect_fd(&link, pair[1]) >= 0);
        sd_varlink_set_userdata(link, &reply);
        assert(sd_varlink_bind_reply(link, on_discovery) >= 0);
        assert(sd_varlink_attach_event(link, f->event, SD_EVENT_PRIORITY_NORMAL) >= 0);
        assert(sd_varlink_invoke(link, "org.varlink.service.GetInfo", NULL) >= 0);
        while (!reply)
                step(f);
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(reply, "version")), PROGRAM_VERSION) == 0);
        interfaces = sd_json_variant_by_key(reply, "interfaces");
        for (size_t i = 0; i < sd_json_variant_elements(interfaces); i++) {
                const char *name = sd_json_variant_string(sd_json_variant_by_index(interfaces, i));

                assert(strcmp(name, "io.platformd.Key.Maintenance") != 0);
                found |= strcmp(name, "io.platformd.Key") == 0;
        }
        assert(found);
        reply = sd_json_variant_unref(reply);
        assert(sd_varlink_invokebo(link, "org.varlink.service.GetInterfaceDescription",
                                   SD_JSON_BUILD_PAIR_STRING("interface", "io.platformd.Key")) >= 0);
        while (!reply)
                step(f);
        const char *text = sd_json_variant_string(sd_json_variant_by_key(reply, "description"));
        assert(text && sd_varlink_idl_parse(text, NULL, NULL, &description) >= 0);
        assert(strcmp(description->name, "io.platformd.Key") == 0);
        assert(strstr(text, "method Sign(") && strstr(text, "method CreateKey(") && strstr(text, "method GetAvailability("));
        sd_varlink_interface_free(description);
        sd_json_variant_unref(reply);
        sd_varlink_close_unref(link);
        while (sd_varlink_server_current_connections(f->manager.server))
                step(f);
}

static void test_labels(Fixture *f) {
        static const char *const invalid[] = {
                "a\nb", "a\x1f", "a\xc2\x85", "a\xc2\x9f", "a\u2028", "a\u2029",
                "a\u0600", "a\u202e", "a\u2066", "a\u200b", "a\u200d", "a\ufeff", "a\u034f", "a\ufe0f",
        };
        unsigned before = f->n_prompts;

        for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++) {
                connect_client(f, &f->client);
                assert(key_client_create(&f->client, invalid[i]) >= 0);
                while (!f->client.done) {
                        step(f);
                        assert(f->n_prompts == before);
                }
                finish(f, "io.platformd.Key.Unsupported");
        }
}

static void test_busy(Fixture *f) {
        Request *pending = f->manager.pending;
        unsigned before = f->n_prompts;
        KeyClient second;

        connect_client(f, &second);
        assert(key_client_sign(&second, f->id, message, sizeof message) >= 0);
        while (!second.done)
                step(f);
        assert(strcmp(second.error, "io.platformd.Key.Busy") == 0);
        assert(second.signature_size == 0);
        assert(f->n_prompts == before && !f->client.done && f->manager.pending == pending);
        key_client_close(&second);
}

static void test_worker_failure(Fixture *f, const KeyClient *public, WorkerFault fault, bool by_signal) {
        for (unsigned i = 0; i < 10; i++) {
                unsigned workers = f->tpm.n_workers, prompts = f->n_prompts;

                test_tpm_fail_worker(&f->tpm, fault, by_signal);
                sign_request(f);
                assert(f->tpm.n_workers == workers);
                respond(f, &f->shown, true, false);
                finish(f, "io.platformd.Key.NotReady");
                assert(f->n_prompts == prompts + 1);
                assert(f->tpm.n_workers == workers + 1);
                assert(f->tpm.last_rc == TPM2_RC_SUCCESS);
                assert(test_tpm_failures(&f->tpm, 1) == 0);
        }

        sign_request(f);
        respond(f, &f->shown, true, false);
        finish(f, "");
        check_signature(public, &f->client);
        assert(test_tpm_failures(&f->tpm, 1) == 0);
}

static void test_sign(Fixture *f, TestTpm *other) {
        Operation first;
        KeyClient public;
        char label[97];

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Test") >= 0);
        wait_prompt(f);
        respond(f, &f->shown, true, true);
        finish(f, "io.platformd.Key.Denied");
        assert(store_get(f->store, f->shown.id, &f->key, label) < 0);
        test_auth_erased(&f->check, f->pin, true);
        assert(test_tpm_failures(&f->tpm, 1) == 0);

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Clé 試験") >= 0);
        wait_prompt(f);
        assert(strcmp(f->shown.label, "Clé 試験") == 0);
        respond(f, &f->shown, true, false);
        finish(f, "");
        public = f->client;
        memcpy(f->id, public.id, sizeof f->id);
        assert(store_get(f->store, f->id, &f->key, label) == 0);
        assert(strcmp(label, "Clé 試験") == 0);
        test_auth_erased(&f->check, f->pin, false);
        test_auth_erased(&f->key, f->pin, false);
        assert(public.der_size > 0);
        assert(memcmp(public.id, f->shown.id, 32) == 0);
        assert(tpm_load(other->ctx, &f->key) == -EXDEV);
        assert(test_tpm_idle(other) == 0);

        sign_request(f);
        test_busy(f);
        first = f->shown;
        respond(f, &first, true, false);
        finish(f, "");
        test_auth_erased(&f->key, f->pin, false);
        check_signature(&public, &f->client);

        sign_request(f);
        assert(memcmp(first.nonce, f->shown.nonce, sizeof first.nonce) != 0);
        respond(f, &first, true, false);
        finish(f, "io.platformd.Key.Cancelled");

        f->lookup = -ENODATA;
        sign_request(f);
        respond(f, &f->shown, true, false);
        close(f->presenter);
        f->presenter = -1;
        finish(f, "");
        check_signature(&public, &f->client);
        f->lookup = 0;

        for (WorkerFault fault = AFTER_SESSION; fault < _WORKER_FAULT_MAX; fault++) {
                test_worker_failure(f, &public, fault, false);
                test_worker_failure(f, &public, fault, true);
        }
        test_tpm_isolation(&f->tpm, &f->key, f->pin);
        assert(test_tpm_failures(&f->tpm, 1) == 0);
        test_auth_erased(&f->key, f->pin, false);
}

static void refuse_without_prompt(Fixture *f, const uint8_t id[32], const char *error) {
        unsigned before = f->n_prompts;

        connect_client(f, &f->client);
        assert(key_client_sign(&f->client, id, message, sizeof message) >= 0);
        while (!f->client.done) {
                step(f);
                assert(f->n_prompts == before);
        }
        finish(f, error);
}

static void test_session(Fixture *f) {
        Manager *m = &f->manager;
        uint8_t unknown[32];

        f->lookup = 1;
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->lookup = -EIO;
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->lookup = -ENODATA;
        f->sessions[1].local = true;
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->sessions[1].local = false;
        f->lookup = 0;
        f->sessions[0].active = false;
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->sessions[0].active = true;
        f->sessions[0].user = false;
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->sessions[0].user = true;

        memcpy(unknown, f->id, sizeof unknown);
        unknown[0] ^= 1;
        refuse_without_prompt(f, unknown, "io.platformd.Key.KeyUnavailable");
        f->uid = getuid() ^ 1;
        refuse_without_prompt(f, f->id, "io.platformd.Key.KeyUnavailable");
        f->uid = getuid();

        sign_request(f);
        f->sessions[0].unlocked = false;
        f->sessions[0].generation++;
        manager_invalidate(m);
        finish(f, "io.platformd.Key.Cancelled");
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->sessions[0].unlocked = true;

        sign_request(f);
        f->asleep = true;
        f->sessions[0].generation++;
        manager_invalidate(m);
        finish(f, "io.platformd.Key.Cancelled");
        refuse_without_prompt(f, f->id, "io.platformd.Key.Denied");
        f->asleep = false;

        sign_request(f);
        f->sessions[0].id++;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Denied");

        sign_request(f);
        f->invalidate_after = 2;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Denied");
        assert(f->invalidate_after == 0);
}

static void test_approval(Fixture *f) {
        sign_request(f);
        respond(f, &f->shown, true, true);
        finish(f, "io.platformd.Key.Denied");
        assert(test_tpm_failures(&f->tpm, 2) == 0);
        test_auth_erased(&f->key, f->pin, true);
        test_auth_erased(&f->key, f->pin, false);

        test_tpm_fail_worker(&f->tpm, BEFORE_SIGN_REPLY, true);
        sign_request(f);
        respond(f, &f->shown, true, true);
        finish(f, "io.platformd.Key.NotReady");
        assert(f->tpm.last_rc == (TPM2_RC_AUTH_FAIL | TPM2_RC_S | TPM2_RC_1));
        assert(test_tpm_failures(&f->tpm, 3) == 0);

        sign_request(f);
        respond(f, &f->shown, false, false);
        finish(f, "io.platformd.Key.Cancelled");

        sign_request(f);
        f->shown.id[3] ^= 1;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Cancelled");

        sign_request(f);
        f->shown.digest[4] ^= 1;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Cancelled");

        sign_request(f);
        f->shown.session++;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Cancelled");

        sign_request(f);
        f->shown.connection[0] ^= 1;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Cancelled");

        sign_request(f);
        f->account++;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.KeyUnavailable");
        f->account--;
}

static void test_lifetime(Fixture *f) {
        char c;

        sign_request(f);
        close(f->presenter);
        f->presenter = -1;
        finish(f, "io.platformd.Key.Cancelled");

        f->manager.timeout_usec = 50000;
        sign_request(f);
        finish(f, "io.platformd.Key.TimedOut");
        f->manager.timeout_usec = 60000000;

        sign_request(f);
        key_client_close(&f->client);
        while (f->manager.pending)
                step(f);
        assert(recv(f->presenter, &c, 1, MSG_DONTWAIT) == 0);
        assert(!f->client.done && f->client.signature_size == 0);
        close(f->presenter);
        f->presenter = -1;
        assert(test_tpm_idle(&f->tpm) == 0);
}

static void stall(Fixture *f, bool ignore_term) {
        test_tpm_hang_worker(&f->tpm, ignore_term);
        sign_request(f);
        respond(f, &f->shown, true, false);
        while (!f->tpm.stalled) {
                step(f);
                assert(!f->client.done);
        }
        assert(f->manager.worker && f->manager.active);
        if (ignore_term)
                assert(kill(f->tpm.worker_pid, SIGTERM) == 0);
        test_busy(f);
}

static void test_supervision(Fixture *f) {
        unsigned workers = f->tpm.n_workers;

        sign_request(f);
        refuse_pidfd = true;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.NotReady");
        assert(!refuse_pidfd && f->tpm.n_workers == workers);
        assert(waitid(P_ALL, 0, &(siginfo_t) {}, WEXITED | WNOHANG) < 0 && errno == ECHILD);

        f->manager.timeout_usec = 1500000;
        stall(f, true);
        finish(f, "io.platformd.Key.TimedOut");
        assert(!f->tpm.stalled && f->tpm.n_workers == ++workers);
        f->manager.timeout_usec = 60000000;

        stall(f, false);
        manager_invalidate(&f->manager);
        assert(!f->manager.pending && !f->manager.active && f->manager.worker);
        finish(f, "io.platformd.Key.Cancelled");
        assert(!f->tpm.stalled && f->tpm.n_workers == ++workers);

        stall(f, true);
        key_client_close(&f->client);
        while (f->manager.worker)
                step(f);
        assert(!f->manager.pending && !f->client.done && !f->tpm.stalled);
        assert(f->tpm.n_workers == ++workers);
        close(f->presenter);
        f->presenter = -1;
        assert(test_tpm_idle(&f->tpm) == 0);

        sign_request(f);
        respond(f, &f->shown, true, false);
        finish(f, "");
        assert(f->tpm.n_workers == workers + 1);
}

static uint64_t monotonic_now(void) {
        struct timespec ts;

        assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
        return (uint64_t) ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static int stop_manager(Fixture *f, uint64_t timeout) {
        uint64_t deadline = monotonic_now() + timeout;
        int r;

        while ((r = manager_stop(&f->manager)) == -EINPROGRESS) {
                uint64_t now = monotonic_now();

                if (now >= deadline)
                        return -ETIMEDOUT;
                assert(sd_event_run(f->event, deadline - now) >= 0);
        }
        return r;
}

static void test_shutdown(Fixture *f) {
        Manager *m = &f->manager;

        stall(f, true);
        /* Delay delivery of SIGKILL until after the stop deadline. */
        defer_kill = true;
        assert(manager_stop(m) == -EINPROGRESS);
        assert(!defer_kill && !m->pending && !m->active && !m->server && m->worker);
        assert(stop_manager(f, 50000) == -ETIMEDOUT);
        assert(m->worker && manager_start(m, f->event) == -EBUSY);
        assert(kill(f->tpm.worker_pid, SIGKILL) == 0);
        assert(stop_manager(f, 5000000) == 0);
        assert(!m->worker && !f->tpm.stalled && !f->tpm.resource);
        assert(waitid(P_ALL, 0, &(siginfo_t) {}, WEXITED | WNOHANG) < 0 && errno == ECHILD);
        assert(f->client.signature_size == 0 && test_tpm_idle(&f->tpm) == 0);
        key_client_close(&f->client);
        close(f->presenter);
        f->presenter = -1;
        assert(manager_start(m, f->event) == 0);
        sign_request(f);
        respond(f, &f->shown, true, false);
        finish(f, "");
}

static void test_late_result(Fixture *f) {
        struct pollfd pfd;
        TpmKey key;
        char label[97];

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Cancelled") >= 0);
        wait_prompt(f);
        respond(f, &f->shown, true, false);
        while (!f->manager.worker)
                step(f);

        /* Cancel after the TPM has completed the operation, before dispatching the exit event. */
        pfd = (struct pollfd) { .fd = pidfd_open(f->tpm.worker_pid, 0), .events = POLLIN };
        assert(pfd.fd >= 0 && poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN));
        close(pfd.fd);
        manager_invalidate(&f->manager);
        finish(f, "io.platformd.Key.Cancelled");
        assert(store_get(f->store, f->shown.id, &key, label) == -ENOKEY);

        sign_request(f);
        respond(f, &f->shown, true, false);
        while (!f->manager.worker)
                step(f);
        test_coerce_wrong_class();
        finish(f, "io.platformd.Key.KeyUnavailable");
}

static void test_peer_exit(Fixture *f) {
        int channel[2], pair[2], status;
        char byte = 0;
        struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
        union {
                struct cmsghdr align;
                uint8_t bytes[CMSG_SPACE(sizeof pair)];
        } control = {};
        struct msghdr msg = {
                .msg_iov = &iov,
                .msg_iovlen = 1,
                .msg_control = control.bytes,
                .msg_controllen = sizeof control,
        };
        struct cmsghdr *cmsg;
        pid_t pid;

        /* Keep both ends open after the connecting process exits. */
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel) == 0);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                close(channel[0]);
                assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
                cmsg = CMSG_FIRSTHDR(&msg);
                cmsg->cmsg_level = SOL_SOCKET;
                cmsg->cmsg_type = SCM_RIGHTS;
                cmsg->cmsg_len = CMSG_LEN(sizeof pair);
                memcpy(CMSG_DATA(cmsg), pair, sizeof pair);
                assert(sendmsg(channel[1], &msg, MSG_NOSIGNAL) == 1);
                assert(read(channel[1], &byte, 1) == 0);
                _exit(EXIT_SUCCESS);
        }

        close(channel[1]);
        assert(recvmsg(channel[0], &msg, MSG_CMSG_CLOEXEC) == 1);
        cmsg = CMSG_FIRSTHDR(&msg);
        assert(cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
               cmsg->cmsg_len == CMSG_LEN(sizeof pair));
        memcpy(pair, CMSG_DATA(cmsg), sizeof pair);
        assert(sd_varlink_server_add_connection(f->manager.server, pair[0], NULL) >= 0);
        assert(key_client_open(&f->client, f->event, pair[1]) >= 0);
        test_tpm_hang_worker(&f->tpm, true);
        assert(key_client_sign(&f->client, f->id, message, sizeof message) >= 0);
        wait_prompt(f);
        assert(f->shown.pid == pid);
        respond(f, &f->shown, true, false);
        while (!f->tpm.stalled)
                step(f);
        close(channel[0]);
        finish(f, "io.platformd.Key.Cancelled");
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static int add_connection(Fixture *f, uid_t uid, int *ret) {
        struct ucred cred = { .uid = uid, .gid = getgid(), .pid = getpid() };
        int pair[2], r;

        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
        r = sd_varlink_server_add_connection_pair(f->manager.server, pair[0], pair[0], &cred, NULL);
        if (r < 0) {
                close(pair[0]);
                close(pair[1]);
                return r;
        }
        *ret = pair[1];
        return 0;
}

static void test_limits(Fixture *f) {
        uint8_t data[65537] = {};
        KeyClient clients[8];
        int peers[64], fd;

        for (unsigned i = 0; i < 64; i++) {
                assert(add_connection(f, 100000 + i / 4, peers + i) == 0);
                if (i == 3)
                        assert(add_connection(f, 100000, &fd) == -EPERM);
        }
        assert(add_connection(f, 100016, &fd) == -EPERM);
        for (unsigned i = 0; i < 64; i++)
                close(peers[i]);
        while (sd_varlink_server_current_connections(f->manager.server))
                step(f);

        connect_client(f, &f->client);
        assert(key_client_sign(&f->client, f->id, data, sizeof data) == -EINVAL);
        assert(sd_varlink_invokebo(f->client.link, "io.platformd.Key.Sign",
                                   SD_JSON_BUILD_PAIR_BASE64("keyId", f->id, sizeof f->id),
                                   SD_JSON_BUILD_PAIR_BASE64("data", data, sizeof data)) >= 0);
        finish(f, "io.platformd.Key.Unsupported");
        connect_client(f, &f->client);
        assert(key_client_sign(&f->client, f->id, data, sizeof data - 1) >= 0);
        wait_prompt(f);
        respond(f, &f->shown, false, false);
        finish(f, "io.platformd.Key.Cancelled");

        for (unsigned i = 0; i < 8; i++) {
                unsigned before = f->n_prompts;

                f->sessions[0].uid = 100000 + i;
                assert(store_open_account(f->store, 100000 + i, f->account, &f->check, &f->others[i]) == 0);
                assert(add_connection(f, 100000 + i, &fd) == 0);
                assert(key_client_open(clients + i, f->event, fd) >= 0);
                assert(key_client_create(clients + i, "Limit") >= 0);
                while (before == f->n_prompts) {
                        step(f);
                        assert(!clients[i].done);
                }
        }
        f->sessions[0].uid = getuid();
        connect_client(f, &f->client);
        assert(key_client_sign(&f->client, f->id, message, sizeof message) >= 0);
        while (!f->client.done)
                step(f);
        assert(strcmp(f->client.error, "io.platformd.Key.Busy") == 0);
        key_client_close(&f->client);
        manager_invalidate(&f->manager);
        for (unsigned i = 0; i < 8; i++) {
                while (!clients[i].done)
                        step(f);
                assert(strcmp(clients[i].error, "io.platformd.Key.Cancelled") == 0);
                key_client_close(clients + i);
                close(f->channels[i]);
                store_free(f->others[i]);
                f->others[i] = NULL;
        }
        while (sd_varlink_server_current_connections(f->manager.server))
                step(f);
}

static void test_serialization(Fixture *f) {
        KeyClient other;
        Operation prompt;
        unsigned before = f->n_prompts;
        int fd, channel;

        f->sessions[0].uid = 100000;
        assert(store_open_account(f->store, 100000, f->account, NULL, &f->others[0]) == 0);
        assert(add_connection(f, 100000, &fd) == 0);
        assert(key_client_open(&other, f->event, fd) >= 0);
        assert(key_client_create(&other, "Concurrent") >= 0);
        while (f->n_prompts == before) {
                step(f);
                assert(!other.done);
        }
        prompt = f->shown;
        f->sessions[0].uid = getuid();
        stall(f, false);

        f->sessions[0].uid = 100000;
        channel = f->presenter;
        f->presenter = f->channels[0];
        respond(f, &prompt, true, false);
        while (!other.done)
                step(f);
        assert(strcmp(other.error, "io.platformd.Key.Busy") == 0);
        assert(other.der_size == 0 && f->tpm.stalled);
        key_client_close(&other);
        close(f->presenter);
        f->presenter = channel;
        assert(add_connection(f, 100000, &fd) == 0);
        assert(key_client_open(&other, f->event, fd) >= 0);
        assert(key_client_create(&other, "Busy") >= 0);
        while (!other.done) {
                step(f);
                assert(f->n_prompts == before + 2);
        }
        assert(strcmp(other.error, "io.platformd.Key.Busy") == 0);
        key_client_close(&other);
        f->sessions[0].uid = getuid();
        store_free(f->others[0]);
        f->others[0] = NULL;
        manager_invalidate(&f->manager);
        finish(f, "io.platformd.Key.Cancelled");
}

static void test_restart(Fixture *f, bool create) {
        const TpmKey *check = store_check(f->store);

        assert(check && check->parent_public.publicArea.type == test_tpm_parent_type());
        for (unsigned i = 0; i < 2; i++) {
                KeyClient key = { .der_size = 91 };
                unsigned before = f->n_prompts;

                if (create) {
                        connect_client(f, &f->client);
                        assert(key_client_create(&f->client, i ? "Second" : "First") >= 0);
                        wait_prompt(f);
                        respond(f, &f->shown, true, false);
                        finish(f, "");
                        key = f->client;
                        assert(key.der_size == 91);
                        assert(write(STDOUT_FILENO, key.id, sizeof key.id) == sizeof key.id);
                        assert(write(STDOUT_FILENO, key.der, key.der_size) == (ssize_t) key.der_size);
                } else {
                        assert(read(STDIN_FILENO, key.id, sizeof key.id) == sizeof key.id);
                        assert(read(STDIN_FILENO, key.der, key.der_size) == (ssize_t) key.der_size);
                        memcpy(f->id, key.id, sizeof f->id);
                        sign_request(f);
                        assert(strcmp(f->shown.label, i ? "Second" : "First") == 0);
                        assert(!f->client.done && !f->manager.worker);
                        respond(f, &f->shown, true, false);
                        finish(f, "");
                        check_signature(&key, &f->client);
                }
                assert(f->n_prompts == before + 1);
        }
}

static void test_record_lookup(Fixture *f) {
        const uint8_t other[32] = { [31] = 2 }, foreign[32] = { [31] = 3 };
        char name[69];
        Store *store;

        assert(store_put(f->store, other, &f->key, "Other") == 0);
        assert(store_open_account(f->store, 100001, f->account, NULL, &store) == 0);
        assert(store_put(store, foreign, &f->key, "Foreign") == 0);
        store_free(store);

        assert(snprintf(name, sizeof name, "%064x.key", 2) == 68);
        unreadable_record = name;
        record_reads = 0;
        refuse_without_prompt(f, (uint8_t[32]) { 1 }, "io.platformd.Key.KeyUnavailable");
        refuse_without_prompt(f, foreign, "io.platformd.Key.KeyUnavailable");
        assert(record_reads == 0);
        refuse_without_prompt(f, other, "io.platformd.Key.NotReady");
        assert(record_reads == 1);

        record_reads = 0;
        sign_request(f);
        respond(f, &f->shown, true, false);
        finish(f, "");
        assert(record_reads == 3);
        unreadable_record = NULL;
}

static void test_read_errors(Fixture *f) {
        const uint8_t unknown[32] = { 1 };
        const uint8_t *ids[] = { f->id, unknown };
        unsigned workers = f->tpm.n_workers;
        TpmKey key;
        char label[97];

        fail_manifest = 1;
        assert(store_get(f->store, f->id, &key, label) == -EMFILE);
        fail_record = 1;
        assert(store_get(f->store, f->id, &key, label) == -EIO);
        fail_allocation = true;
        assert(store_get(f->store, f->id, &key, label) == -ENOMEM);
        /* Manifest, record, parent Name and child Name. */
        for (unsigned i = 1; i <= 4; i++) {
                fail_digest = i;
                assert(store_get(f->store, f->id, &key, label) == -EIO);
                assert(!fail_digest);
        }

        for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) {
                fail_manifest = 1;
                refuse_without_prompt(f, ids[i], "io.platformd.Key.NotReady");
                assert(!fail_manifest);
        }
        fail_allocation = true;
        refuse_without_prompt(f, f->id, "io.platformd.Key.NotReady");
        assert(!fail_allocation);

        sign_request(f);
        fail_record = 1;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.NotReady");
        assert(!fail_record && f->tpm.n_workers == workers);

        sign_request(f);
        respond(f, &f->shown, true, false);
        while (!f->manager.worker)
                step(f);
        fail_record = 1;
        finish(f, "io.platformd.Key.NotReady");
        workers++;
        assert(!fail_record && f->tpm.n_workers == workers);

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Unavailable") >= 0);
        wait_prompt(f);
        fail_manifest = 1;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.NotReady");
        assert(!fail_manifest && f->tpm.n_workers == workers);

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Published") >= 0);
        wait_prompt(f);
        respond(f, &f->shown, true, false);
        while (!f->manager.worker)
                step(f);
        /* Revalidate before publication, in store_put(), and before replying. */
        fail_manifest = 3;
        finish(f, "io.platformd.Key.NotReady");
        assert(!fail_manifest && store_get(f->store, f->shown.id, &key, label) == 0);
        explicit_bzero(&key, sizeof key);

        sign_request(f);
        respond(f, &f->shown, true, false);
        finish(f, "");
}

static void test_store_errors(Fixture *f) {
        unsigned before = f->n_prompts;
        int fd;

        test_coerce_wrong_class();
        refuse_without_prompt(f, f->id, "io.platformd.Key.KeyUnavailable");
        refuse_without_prompt(f, (uint8_t[32]) {}, "io.platformd.Key.KeyUnavailable");
        f->account++;
        refuse_without_prompt(f, f->id, "io.platformd.Key.KeyUnavailable");
        f->account--;

        assert(store_open_account(f->store, 100000, f->account, NULL, &f->others[0]) == 0);
        assert(store_put(f->others[0], f->id, &f->key, "Other account") == 0);
        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Uncertain") >= 0);
        wait_prompt(f);
        test_store_uncertain_rename();
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.StorageUncertain");

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Refused") >= 0);
        finish(f, "io.platformd.Key.StorageUncertain");
        refuse_without_prompt(f, f->id, "io.platformd.Key.StorageUncertain");
        refuse_without_prompt(f, (uint8_t[32]) { 1 }, "io.platformd.Key.StorageUncertain");
        f->sessions[0].uid = 100000;
        assert(add_connection(f, 100000, &fd) == 0);
        assert(key_client_open(&f->client, f->event, fd) >= 0);
        assert(key_client_sign(&f->client, f->id, message, sizeof message) >= 0);
        finish(f, "io.platformd.Key.StorageUncertain");
        f->sessions[0].uid = getuid();
        store_free(f->others[0]);
        f->others[0] = NULL;
        assert(f->n_prompts == before + 1);
}

static void test_examples(Fixture *f, const char *dir) {
        char path[256];
        pid_t pid, r;
        int status;

        assert(snprintf(path, sizeof path, "%s/service", dir) < (int) sizeof path);
        assert(sd_varlink_server_listen_address(f->manager.server, path, 0600) >= 0);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                assert(setenv("PD_KEY_TEST_SOCKET", path, 1) == 0);
                execlp("python3", "python3", "-I", "-B", getenv("TEST_KEY_EXAMPLES"), getenv("TEST_KEY_EXAMPLE_CLIENT"), NULL);
                _exit(EXIT_FAILURE);
        }

        while ((r = waitpid(pid, &status, WNOHANG)) == 0) {
                assert(sd_event_run(f->event, 50000) >= 0);
                if (f->presenter >= 0) {
                        respond(f, &f->shown, true, false);
                        close(f->presenter);
                        f->presenter = -1;
                }
        }
        assert(r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        assert(f->n_prompts == 4 && !f->manager.pending && !f->manager.worker);
        assert(test_tpm_idle(&f->tpm) == 0);
}

int main(int argc, char **argv) {
        TestTpm other;
        Fixture f = { .presenter = -1, .uid = getuid() };
        int root, state, credential;
        bool restart, create;

        assert(argc == 4 || argc == 5);
        restart = argc == 5;
        create = !restart || strcmp(argv[2], "create") == 0;
        assert(prctl(PR_SET_DUMPABLE, 0) == 0);
        if (create)
                assert(test_tpm_start(&f.tpm, argv[1]) == 0);
        else
                assert(test_tpm_reopen(&f.tpm, argv[1]) == 0);
        assert(sd_event_new(&f.event) == 0);
        f.sessions[0] = (Session) {
                .uid = getuid(), .id = 1, .generation = 1,
                .local = true, .active = true, .unlocked = true, .user = true,
        };
        f.sessions[1] = f.sessions[0];
        f.sessions[1].id = 2;
        f.sessions[1].local = false;
        f.manager = (Manager) {
                .account = account,
                .device = &f.tpm.device, .timeout_usec = 60000000,
                .lookup = lookup, .enumerate = enumerate,
                .present = present, .userdata = &f,
        };

        assert(mlock(f.pin, sizeof f.pin) == 0);
        if (restart) {
                assert(read(STDIN_FILENO, &f.account, sizeof f.account) == sizeof f.account);
                assert(read(STDIN_FILENO, f.pin, sizeof f.pin - 1) == sizeof f.pin - 1);
        } else {
                assert(getentropy(&f.account, sizeof f.account) == 0);
                assert(getentropy(f.pin, sizeof f.pin - 1) == 0);
                for (size_t i = 0; i < sizeof f.pin - 1; i++)
                        f.pin[i] = '0' + (unsigned char) f.pin[i] % 10;
        }
        if (!restart && (strcmp(argv[2], "maintenance") == 0 || strcmp(argv[2], "rotation") == 0)) {
                test_maintenance(&f.tpm, f.pin, argv[3], strcmp(argv[2], "rotation") == 0);
                goto finish;
        }
        if (!restart && strcmp(argv[2], "pin") == 0) {
                test_tpm_pin(&f.tpm, f.pin);
                goto finish;
        }
        if (!restart && strcmp(argv[2], "recovery") == 0) {
                test_pin_recovery(&f.tpm, f.pin, argv[3]);
                goto finish;
        }
        if (create)
                assert(tpm_enroll(f.manager.device, f.pin, &f.check) == 0);
        if (!restart && strcmp(argv[2], "store") == 0) {
                assert(tpm_create(f.manager.device, &f.check, f.pin, &f.key) == 0);
                test_store(&f.check, &f.key, f.pin, argv[3]);
                test_registry(&f.check, &f.key, argv[3]);
                test_permissions(f.manager.device, &f.check, &f.key, f.pin, argv[3]);
                assert(test_tpm_idle(&f.tpm) == 0);
                goto finish;
        }
        root = open(argv[3], O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        assert(root >= 0);
        if (create)
                assert(mkdirat(root, "state", 0700) == 0);
        state = openat(root, "state", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        assert(state >= 0);
        credential = restart ? atoi(argv[4]) : test_credential_new();
        assert(store_open(state, credential, f.uid, f.account, create ? &f.check : NULL, &f.store) == 0);
        close(credential);
        close(state);
        close(root);
        assert(test_tpm_idle(&f.tpm) == 0);
        assert(manager_start(&f.manager, f.event) == 0);
        if (!restart && strcmp(argv[2], "examples") == 0) {
                test_examples(&f, argv[3]);
                goto finish;
        }

        if (restart) {
                test_restart(&f, create);
                if (create)
                        assert(Esys_Shutdown(f.tpm.ctx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE,
                                             TPM2_SU_CLEAR) == TSS2_RC_SUCCESS);
                goto finish;
        }
        assert(test_tpm_start(&other, argv[2]) == 0);
        test_auth_erased(&f.check, f.pin, false);
        test_tpm_parent(&f.tpm, &other, &f.check, f.pin);
        test_discovery(&f);
        test_labels(&f);
        test_sign(&f, &other);
        test_broker(&f.manager, f.id, f.pin, argv[3]);
        assert(test_tpm_idle(&f.tpm) == 0);
        test_session(&f);
        test_approval(&f);
        test_lifetime(&f);
        test_supervision(&f);
        test_shutdown(&f);
        test_late_result(&f);
        test_peer_exit(&f);
        test_limits(&f);
        test_serialization(&f);
        test_record_lookup(&f);
        test_read_errors(&f);
        test_store_errors(&f);
        assert(test_tpm_failures(&f.tpm, 3) == 0);
        assert(!f.tpm.unexpected_cleanup && !other.unexpected_cleanup);
        test_tpm_changed_parent(&f.tpm, &f.check, &f.key, f.pin);
        test_tpm_stop(&other);

finish:
        assert(stop_manager(&f, 5000000) == 0);
        store_free(f.store);
        explicit_bzero(&f.key, sizeof f.key);
        explicit_bzero(&f.check, sizeof f.check);
        explicit_bzero(f.pin, sizeof f.pin);
        munlock(f.pin, sizeof f.pin);
        sd_event_unref(f.event);
        test_tpm_stop(&f.tpm);
        return 0;
}
