/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "key-client.h"
#include "keyd.h"
#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/x509.h>

static const uint8_t message[] = { 'a', 0, 'b', 0xff };

static bool refuse_pidfd, defer_kill;

int __real_pidfd_open(pid_t pid, unsigned flags);
int __real_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned flags);

int __wrap_pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned flags) {
        if (defer_kill && sig == SIGKILL) {
                defer_kill = false;
                return 0;
        }
        return __real_pidfd_send_signal(pidfd, sig, info, flags);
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
        sd_event *event;
        Session sessions[2];
        int lookup, presenter;
        bool asleep;
        unsigned n_prompts, invalidate_after;
        Operation shown;
        KeyClient client;
        char pin[17];
} Fixture;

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

        assert(f->presenter < 0);
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        f->shown = *o;
        f->n_prompts++;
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
        assert(key_client_sign(&f->client, f->manager.id, message, sizeof message) >= 0);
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
        assert(key_client_sign(&second, f->manager.id, message, sizeof message) >= 0);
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
                finish(f, "io.platformd.Key.Denied");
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

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Test") >= 0);
        wait_prompt(f);
        respond(f, &f->shown, true, true);
        finish(f, "io.platformd.Key.Denied");
        assert(f->manager.key.der_size == 0);
        test_auth_erased(&f->manager.check, f->pin, true);
        assert(test_tpm_failures(&f->tpm, 1) == 0);

        connect_client(f, &f->client);
        assert(key_client_create(&f->client, "Clé 試験") >= 0);
        wait_prompt(f);
        assert(strcmp(f->shown.label, "Clé 試験") == 0);
        respond(f, &f->shown, true, false);
        finish(f, "");
        public = f->client;
        test_auth_erased(&f->manager.check, f->pin, false);
        test_auth_erased(&f->manager.key, f->pin, false);
        assert(public.der_size > 0);
        assert(memcmp(public.id, f->manager.id, 32) == 0);
        assert(tpm_load(other->ctx, &f->manager.key) == -EXDEV);
        assert(test_tpm_idle(other) == 0);

        sign_request(f);
        test_busy(f);
        first = f->shown;
        respond(f, &first, true, false);
        finish(f, "");
        test_auth_erased(&f->manager.key, f->pin, false);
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
        test_tpm_isolation(&f->tpm, &f->manager.key, f->pin);
        assert(test_tpm_failures(&f->tpm, 1) == 0);
        test_auth_erased(&f->manager.key, f->pin, false);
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
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
        f->lookup = -EIO;
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
        f->lookup = -ENODATA;
        f->sessions[1].local = true;
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
        f->sessions[1].local = false;
        f->lookup = 0;
        f->sessions[0].active = false;
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
        f->sessions[0].active = true;
        f->sessions[0].user = false;
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
        f->sessions[0].user = true;

        memcpy(unknown, m->id, sizeof unknown);
        unknown[0] ^= 1;
        refuse_without_prompt(f, unknown, "io.platformd.Key.KeyUnavailable");
        m->uid = getuid() ^ 1;
        refuse_without_prompt(f, m->id, "io.platformd.Key.KeyUnavailable");
        m->uid = getuid();

        sign_request(f);
        f->sessions[0].unlocked = false;
        f->sessions[0].generation++;
        manager_invalidate(m);
        finish(f, "io.platformd.Key.Cancelled");
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
        f->sessions[0].unlocked = true;

        sign_request(f);
        f->asleep = true;
        f->sessions[0].generation++;
        manager_invalidate(m);
        finish(f, "io.platformd.Key.Cancelled");
        refuse_without_prompt(f, m->id, "io.platformd.Key.Denied");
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
        test_auth_erased(&f->manager.key, f->pin, true);
        test_auth_erased(&f->manager.key, f->pin, false);

        test_tpm_fail_worker(&f->tpm, BEFORE_SIGN_REPLY, true);
        sign_request(f);
        respond(f, &f->shown, true, true);
        finish(f, "io.platformd.Key.Denied");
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
        f->manager.id[0] ^= 1;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.KeyUnavailable");
        f->manager.id[0] ^= 1;

        sign_request(f);
        f->manager.account++;
        respond(f, &f->shown, true, false);
        finish(f, "io.platformd.Key.Denied");
        f->manager.account--;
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
        finish(f, "io.platformd.Key.Denied");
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
        sd_varlink_server *server = sd_varlink_server_ref(m->server);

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
        while (sd_varlink_server_current_connections(server) > 0)
                step(f);
        sd_varlink_server_unref(server);
        close(f->presenter);
        f->presenter = -1;
}

static void test_late_result(Fixture *f) {
        struct pollfd pfd;

        sign_request(f);
        respond(f, &f->shown, true, false);
        while (!f->manager.worker)
                step(f);

        /* Cancel after the TPM has completed the operation, before dispatching the exit event. */
        pfd = (struct pollfd) { .fd = pidfd_open(f->tpm.worker_pid, 0), .events = POLLIN };
        assert(pfd.fd >= 0 && poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN));
        close(pfd.fd);
        manager_invalidate(&f->manager);
        finish(f, "io.platformd.Key.Cancelled");

        sign_request(f);
        respond(f, &f->shown, true, false);
        while (!f->manager.worker)
                step(f);
        f->manager.id[0] ^= 1;
        finish(f, "io.platformd.Key.KeyUnavailable");
        f->manager.id[0] ^= 1;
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
        assert(key_client_sign(&f->client, f->manager.id, message, sizeof message) >= 0);
        wait_prompt(f);
        assert(f->shown.pid == pid);
        respond(f, &f->shown, true, false);
        while (!f->tpm.stalled)
                step(f);
        close(channel[0]);
        finish(f, "io.platformd.Key.Cancelled");
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv) {
        TestTpm other;
        Fixture f = { .presenter = -1 };

        assert(argc == 3);
        assert(prctl(PR_SET_DUMPABLE, 0) == 0);
        assert(test_tpm_start(&f.tpm, argv[1]) == 0);
        assert(test_tpm_start(&other, argv[2]) == 0);
        assert(sd_event_new(&f.event) == 0);
        f.sessions[0] = (Session) {
                .uid = getuid(), .id = 1, .generation = 1,
                .local = true, .active = true, .unlocked = true, .user = true,
        };
        f.sessions[1] = f.sessions[0];
        f.sessions[1].id = 2;
        f.sessions[1].local = false;
        f.manager = (Manager) {
                .uid = getuid(), .account = 1,
                .device = &f.tpm.device, .timeout_usec = 60000000,
                .lookup = lookup, .enumerate = enumerate,
                .present = present, .userdata = &f,
        };

        assert(mlock(f.pin, sizeof f.pin) == 0);
        assert(getentropy(f.pin, sizeof f.pin - 1) == 0);
        for (size_t i = 0; i < sizeof f.pin - 1; i++)
                f.pin[i] = '0' + (unsigned char) f.pin[i] % 10;
        assert(tpm_enroll(f.manager.device, f.pin, &f.manager.check) == 0);
        test_auth_erased(&f.manager.check, f.pin, false);
        assert(test_tpm_idle(&f.tpm) == 0);
        test_tpm_parent(&f.tpm, &other, &f.manager.check, f.pin);
        assert(manager_start(&f.manager, f.event) == 0);

        test_labels(&f);
        test_sign(&f, &other);
        test_session(&f);
        test_approval(&f);
        test_lifetime(&f);
        test_supervision(&f);
        test_late_result(&f);
        test_peer_exit(&f);
        test_shutdown(&f);
        assert(test_tpm_failures(&f.tpm, 3) == 0);
        assert(!f.tpm.unexpected_cleanup && !other.unexpected_cleanup);

        assert(stop_manager(&f, 5000000) == 0);
        explicit_bzero(f.pin, sizeof f.pin);
        munlock(f.pin, sizeof f.pin);
        sd_event_unref(f.event);
        test_tpm_stop(&other);
        test_tpm_stop(&f.tpm);
        return 0;
}
