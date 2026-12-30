/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <tss2/tss2_mu.h>
#include <tss2/tss2_sys.h>

typedef struct Transport {
        TSS2_TCTI_CONTEXT_COMMON_V1 common;
        TestTpm *tpm;
        TPM2_CC command;
        unsigned commands, derivations;
        TPM2B_SENSITIVE_CREATE *sensitive;
} Transport;

static Transport *active;

int __real_PKCS5_PBKDF2_HMAC(const char *pin, int len, const unsigned char *salt, int n,
                             int iterations, const EVP_MD *digest, int size, unsigned char *out);
int __real_munmap(void *address, size_t length);

int __wrap_PKCS5_PBKDF2_HMAC(const char *pin, int len, const unsigned char *salt, int n,
                             int iterations, const EVP_MD *digest, int size, unsigned char *out) {
        if (active) {
                TPM2B_SENSITIVE_CREATE *p = (TPM2B_SENSITIVE_CREATE*)
                        ((uintptr_t) out - offsetof(TPM2B_SENSITIVE_CREATE, sensitive.userAuth.buffer));

                assert(!active->sensitive || active->sensitive == p);
                assert(size == 32 && memcmp(out, (uint8_t[32]) {}, 32) == 0);
                active->sensitive = p;
                active->derivations++;
        }
        return __real_PKCS5_PBKDF2_HMAC(pin, len, salt, n, iterations, digest, size, out);
}

int __wrap_munmap(void *address, size_t length) {
        if (active && active->sensitive && address == active->sensitive) {
                assert(length == sizeof *active->sensitive);
                assert(memcmp(address, &(TPM2B_SENSITIVE_CREATE) {}, length) == 0);
                active->sensitive = NULL;
        }
        return __real_munmap(address, length);
}

static uint32_t get_be32(const uint8_t *p) {
        uint32_t x;

        memcpy(&x, p, sizeof x);
        return be32toh(x);
}

static void fail_worker(TestTpm *tpm) {
        if (tpm->by_signal)
                raise(SIGKILL);
        _exit(77);
}

static TSS2_RC transmit(TSS2_TCTI_CONTEXT *context, size_t size, const uint8_t *command) {
        Transport *t = (Transport*) context;
        TestTpm *tpm = t->tpm;
        int fd = tpm->sockets[1];

        if ((tpm->fault == AFTER_SESSION && t->command == TPM2_CC_StartAuthSession) ||
            (tpm->fault == AFTER_LOAD && t->command == TPM2_CC_Load))
                fail_worker(tpm);

        assert(size >= 10);
        t->command = get_be32(command + 6);
        if (tpm->expect_properties)
                assert(t->command == TPM2_CC_GetCapability);
        if (tpm->expect_derivations &&
            (t->command == TPM2_CC_ObjectChangeAuth || t->command == TPM2_CC_Unseal))
                assert(t->sensitive);
        t->commands++;
        assert(send(fd, command, size, MSG_NOSIGNAL) == (ssize_t) size);
        if ((tpm->fault == BEFORE_LOAD_REPLY && t->command == TPM2_CC_Load) ||
            (tpm->fault == BEFORE_SIGN_REPLY && t->command == TPM2_CC_Sign)) {
                struct pollfd pfd = { .fd = fd, .events = POLLIN };

                assert(poll(&pfd, 1, -1) == 1 && (pfd.revents & POLLIN));
                fail_worker(tpm);
        }
        return TSS2_RC_SUCCESS;
}

static TSS2_RC receive(TSS2_TCTI_CONTEXT *context, size_t *size, uint8_t *response, int32_t timeout) {
        Transport *t = (Transport*) context;
        ssize_t n;

        n = recv(t->tpm->sockets[1], response, response ? *size : 0, MSG_TRUNC | (response ? 0 : MSG_PEEK));
        assert(n >= 10 && (!response || (size_t) n <= *size));
        if (response && t->command == t->tpm->fail_command && --t->tpm->fail_at == 0) {
                if (t->tpm->kill_on_reply)
                        raise(SIGKILL);
                if (t->command == TPM2_CC_FlushContext) {
                        uint32_t rc = htobe32(TPM2_RC_FAILURE);

                        /* Report the error after the TPM has released the object. */
                        assert(n == 10);
                        memcpy(response + 6, &rc, sizeof rc);
                }
        }
        *size = n;
        return TSS2_RC_SUCCESS;
}

static void finalize(TSS2_TCTI_CONTEXT *context) {
        Transport *t = (Transport*) context;

        assert(active == t && !t->sensitive);
        if (t->tpm->expect_properties)
                assert(t->commands == t->tpm->expect_properties && t->derivations == 0);
        if (t->tpm->expect_derivations)
                assert(t->derivations == t->tpm->expect_derivations);
        active = NULL;
        if (t->tpm->fault == AFTER_RESULT)
                fail_worker(t->tpm);
        close(t->tpm->sockets[1]);
}

static int prepare_device(TpmDevice *device, int *ret_fd) {
        TestTpm *tpm = (TestTpm*) device;

        assert(!tpm->resource);
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tpm->sockets) < 0)
                return -errno;
        tpm->owner = getpid();
        *ret_fd = tpm->sockets[1];
        return 0;
}

static int open_device(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        TestTpm *tpm = (TestTpm*) device;
        Transport *t;

        assert(getppid() == tpm->owner);
        if (tpm->ignore_term)
                assert(signal(SIGTERM, SIG_IGN) != SIG_ERR);
        t = calloc(1, sizeof *t);
        if (!t)
                return -ENOMEM;
        t->common = (TSS2_TCTI_CONTEXT_COMMON_V1) {
                .version = 1,
                .transmit = transmit,
                .receive = receive,
                .finalize = finalize,
        };
        t->tpm = tpm;
        active = t;
        *ret = (TSS2_TCTI_CONTEXT*) t;
        return 0;
}

typedef struct Resource {
        sd_event_source *child, *input;
        int fd;
        siginfo_t status;
        void (*done)(void*);
        void *userdata;
} Resource;

typedef struct Report {
        TPM2_RC last_rc;
        bool session, child, stalled;
} Report;

/* swtpm does not release objects on disconnect. Record the handles
 * before forwarding the reply, even if the worker has already exited. */
static void serve(TestTpm *tpm, pid_t pid, int report) {
        TPM2_HANDLE session = 0, child = 0;
        int fd = tpm->sockets[0];
        TSS2_SYS_CONTEXT *sys;
        assert(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == tpm->owner);
        assert(fd >= 3 && report > fd);
        if (fd > 3)
                assert(close_range(3, fd - 1, 0) == 0);
        if (report > fd + 1)
                assert(close_range(fd + 1, report - 1, 0) == 0);
        assert(close_range(report + 1, ~0U, 0) == 0);

        for (;;) {
                uint8_t command[8192], response[8192];
                size_t size = sizeof response;
                TPM2_CC cc;
                ssize_t n;

                n = recv(fd, command, sizeof command, MSG_TRUNC);
                if (n == 0 || (n < 0 && errno == ECONNRESET))
                        break;
                assert(n >= 10 && (size_t) n <= sizeof command);
                cc = get_be32(command + 6);
                if (cc == TPM2_CC_ObjectChangeAuth) {
                        TPMS_AUTH_COMMAND auth;
                        size_t offset = 10 + 2 * sizeof(TPM2_HANDLE) + sizeof(uint32_t);

                        assert(Tss2_MU_TPMS_AUTH_COMMAND_Unmarshal(command, n, &offset, &auth) == TSS2_RC_SUCCESS);
                        assert(auth.sessionHandle == session);
                        assert(auth.sessionAttributes & TPMA_SESSION_DECRYPT);
                        assert(auth.sessionAttributes & TPMA_SESSION_ENCRYPT);
                }
                if (!tpm->kill_on_reply && cc != TPM2_CC_FlushContext &&
                    cc == tpm->fail_command && --tpm->fail_at == 0) {
                        uint8_t failure[10] = { 0x80, 0x01, 0, 0, 0, 10 };
                        uint32_t rc = htobe32(tpm->fail_rc ?: TPM2_RC_FAILURE);

                        memcpy(failure + 6, &rc, sizeof rc);
                        assert(send(fd, failure, sizeof failure, MSG_NOSIGNAL) == sizeof failure);
                        continue;
                }
                if (cc == TPM2_CC_FlushContext) {
                        assert(n == 14);
                        TPM2_HANDLE handle = get_be32(command + 10);
                        assert(handle != 0 && (handle == session || handle == child));
                }

                assert(Tss2_Tcti_Transmit(tpm->tcti, n, command) == TSS2_RC_SUCCESS);
                if (tpm->fault == BEFORE_LOAD_REPLY && cc == TPM2_CC_Load) {
                        struct pollfd pfd = { .fd = pidfd_open(pid, 0), .events = POLLIN };

                        /* The worker must exit before the fixture reads the new handle. */
                        assert(pfd.fd >= 0);
                        assert(shutdown(fd, SHUT_WR) == 0);
                        assert(poll(&pfd, 1, -1) == 1);
                        close(pfd.fd);
                }
                assert(Tss2_Tcti_Receive(tpm->tcti, &size, response, TSS2_TCTI_TIMEOUT_BLOCK) == TSS2_RC_SUCCESS);
                assert(size >= 10 && size <= sizeof response);
                tpm->last_rc = get_be32(response + 6);
                if (cc == TPM2_CC_GetCapability && tpm->property && size == 27 &&
                    get_be32(response + 19) == tpm->property) {
                        uint32_t value = htobe32(tpm->value);

                        memcpy(response + 23, &value, sizeof value);
                }
                if (tpm->last_rc == TPM2_RC_SUCCESS) {
                        if (cc == TPM2_CC_StartAuthSession) {
                                assert(!session && size >= 14);
                                session = get_be32(response + 10);
                        } else if (cc == TPM2_CC_Load) {
                                assert(!child && size >= 14);
                                child = get_be32(response + 10);
                        } else if (cc == TPM2_CC_FlushContext) {
                                if (get_be32(command + 10) == child)
                                        child = 0;
                                else
                                        session = 0;
                        }
                }

                if (tpm->hang && (cc == TPM2_CC_Sign || cc == TPM2_CC_Unseal)) {
                        Report notice = { .stalled = true };

                        assert(send(report, &notice, sizeof notice, MSG_NOSIGNAL) == sizeof notice);
                        continue;
                }

                n = send(fd, response, size, MSG_NOSIGNAL);
                if (n < 0 && (errno == EPIPE || errno == ECONNRESET))
                        break;
                assert(n == (ssize_t) size);
        }

        Report result = { .last_rc = tpm->last_rc, .child = child != 0, .session = session != 0 };

        assert(Esys_GetSysContext(tpm->ctx, &sys) == TSS2_RC_SUCCESS);
        if (child)
                assert(Tss2_Sys_FlushContext(sys, child) == TSS2_RC_SUCCESS);
        if (session)
                assert(Tss2_Sys_FlushContext(sys, session) == TSS2_RC_SUCCESS);
        assert(send(report, &result, sizeof result, MSG_NOSIGNAL) == sizeof result);
        _exit(EXIT_SUCCESS);
}

static void resource_done(TestTpm *tpm) {
        Resource *res = tpm->resource;
        const siginfo_t *si = &res->status;
        Report report;

        if (!res->done || res->child)
                return;

        do
                assert(recv(res->fd, &report, sizeof report, MSG_DONTWAIT | MSG_TRUNC) == sizeof report);
        while (report.stalled);
        close(res->fd);

        assert(si->si_code == CLD_EXITED || si->si_status != SIGABRT);
        if (tpm->fault != WORKER_OK) {
                assert(report.session == (tpm->fault != AFTER_RESULT));
                assert(report.child == (tpm->fault != AFTER_SESSION && tpm->fault != AFTER_RESULT));
                if (tpm->by_signal)
                        assert(si->si_code == CLD_KILLED && si->si_status == SIGKILL);
                else
                        assert(si->si_code == CLD_EXITED && si->si_status == 77);
        } else if (tpm->hang || tpm->kill_on_reply)
                assert(si->si_code == CLD_KILLED && si->si_status == SIGKILL);
        else if ((report.child || report.session) && si->si_code != CLD_KILLED)
                tpm->unexpected_cleanup = true;

        tpm->resource = NULL;
        tpm->fault = WORKER_OK;
        tpm->last_rc = report.last_rc;
        tpm->stalled = tpm->hang = tpm->ignore_term = false;
        res->done(res->userdata);
        free(res);
}

static void drain_device(TpmDevice *device, const siginfo_t *status, void (*done)(void*), void *userdata) {
        TestTpm *tpm = (TestTpm*) device;
        Resource *res = tpm->resource;

        res->status = *status;
        res->done = done;
        res->userdata = userdata;
        resource_done(tpm);
}

static int on_stall(sd_event_source *s, int fd, uint32_t events, void *userdata) {
        TestTpm *tpm = userdata;
        Report report;

        tpm->resource->input = sd_event_source_unref(s);
        if (recv(fd, &report, sizeof report, MSG_DONTWAIT | MSG_TRUNC | MSG_PEEK) == sizeof report && report.stalled)
                tpm->stalled = true;
        return 0;
}

static int on_proxy_exit(sd_event_source *s, const siginfo_t *si, void *userdata) {
        TestTpm *tpm = userdata;
        Resource *res = tpm->resource;

        assert(si->si_code == CLD_EXITED && si->si_status == EXIT_SUCCESS);
        res->child = sd_event_source_unref(s);
        res->input = sd_event_source_unref(res->input);
        resource_done(tpm);
        return 0;
}

static void release_device(TpmDevice *device, sd_event *event, pid_t pid) {
        TestTpm *tpm = (TestTpm*) device;
        Resource *res;
        int pair[2];
        pid_t proxy;

        close(tpm->sockets[1]);
        if (pid < 0) {
                close(tpm->sockets[0]);
                return;
        }

        /* Keep the command channel in a separate process. A stalled TPM
         * must not prevent the service from dispatching its event loop. */
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        proxy = fork();
        assert(proxy >= 0);
        if (proxy == 0)
                serve(tpm, pid, pair[1]);
        close(pair[1]);
        close(tpm->sockets[0]);
        tpm->n_workers++;
        tpm->worker_pid = pid;
        tpm->resource = res = calloc(1, sizeof *res);
        assert(res);
        res->fd = pair[0];
        assert(sd_event_add_child(event, &res->child, proxy, WEXITED, on_proxy_exit, tpm) >= 0);
        if (tpm->hang)
                assert(sd_event_add_io(event, &res->input, res->fd, EPOLLIN, on_stall, tpm) >= 0);
}

void test_tpm_init_device(TestTpm *tpm) {
        tpm->device = (TpmDevice) {
                .prepare = prepare_device,
                .open = open_device,
                .release = release_device,
                .drain = drain_device,
        };
}

void test_tpm_fail_worker(TestTpm *tpm, WorkerFault fault, bool by_signal) {
        assert(!tpm->hang && tpm->fault == WORKER_OK);
        tpm->fault = fault;
        tpm->by_signal = by_signal;
}

void test_tpm_hang_worker(TestTpm *tpm, bool ignore_term) {
        assert(!tpm->hang && tpm->fault == WORKER_OK);
        tpm->hang = true;
        tpm->ignore_term = ignore_term;
}
