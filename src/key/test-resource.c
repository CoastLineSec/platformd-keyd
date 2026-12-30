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
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <tss2/tss2_sys.h>

typedef struct Transport {
        TSS2_TCTI_CONTEXT_COMMON_V1 common;
        TestTpm *tpm;
        TPM2_CC command;
} Transport;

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
        *size = n;
        return TSS2_RC_SUCCESS;
}

static void finalize(TSS2_TCTI_CONTEXT *context) {
        Transport *t = (Transport*) context;

        close(t->tpm->sockets[1]);
}

static int prepare_device(TpmDevice *device) {
        TestTpm *tpm = (TestTpm*) device;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, tpm->sockets) < 0)
                return -errno;
        tpm->owner = getpid();
        return 0;
}

static int open_device(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        TestTpm *tpm = (TestTpm*) device;
        Transport *t;

        assert(getppid() == tpm->owner);
        close(tpm->sockets[0]);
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
        *ret = (TSS2_TCTI_CONTEXT*) t;
        return 0;
}

/* swtpm does not provide per-open resource management. Account for the
 * returned handles before delivering the reply, even if the peer has gone. */
static void serve(TestTpm *tpm, pid_t pid) {
        TPM2_HANDLE session = 0, child = 0;
        int fd = tpm->sockets[0];
        TSS2_SYS_CONTEXT *sys;
        siginfo_t si;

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
                if (cc == TPM2_CC_FlushContext) {
                        assert(n == 14);
                        TPM2_HANDLE handle = get_be32(command + 10);
                        assert(handle != 0 && (handle == session || handle == child));
                }

                assert(Tss2_Tcti_Transmit(tpm->tcti, n, command) == TSS2_RC_SUCCESS);
                if (tpm->fault == BEFORE_LOAD_REPLY && cc == TPM2_CC_Load) {
                        /* Wake the worker and wait for it to exit before reading the new handle. */
                        assert(shutdown(fd, SHUT_WR) == 0);
                        assert(waitid(P_PID, pid, &si, WEXITED | WNOWAIT) == 0);
                }
                assert(Tss2_Tcti_Receive(tpm->tcti, &size, response, TSS2_TCTI_TIMEOUT_BLOCK) == TSS2_RC_SUCCESS);
                assert(size >= 10 && size <= sizeof response);
                tpm->last_rc = get_be32(response + 6);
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

                n = send(fd, response, size, MSG_NOSIGNAL);
                if (n < 0 && (errno == EPIPE || errno == ECONNRESET))
                        break;
                assert(n == (ssize_t) size);
        }

        if (!child && !session && tpm->fault == WORKER_OK)
                return;

        if (tpm->fault != WORKER_OK) {
                assert(waitid(P_PID, pid, &si, WEXITED | WNOWAIT) == 0);
                assert(session != 0);
                assert((child != 0) == (tpm->fault != AFTER_SESSION));
                if (tpm->by_signal)
                        assert(si.si_code == CLD_KILLED && si.si_status == SIGKILL);
                else
                        assert(si.si_code == CLD_EXITED && si.si_status == 77);
                tpm->fault = WORKER_OK;
        } else
                tpm->unexpected_cleanup = true;

        assert(Esys_GetSysContext(tpm->ctx, &sys) == TSS2_RC_SUCCESS);
        if (child)
                assert(Tss2_Sys_FlushContext(sys, child) == TSS2_RC_SUCCESS);
        if (session)
                assert(Tss2_Sys_FlushContext(sys, session) == TSS2_RC_SUCCESS);
}

static void release_device(TpmDevice *device, pid_t pid) {
        TestTpm *tpm = (TestTpm*) device;

        close(tpm->sockets[1]);
        if (pid > 0) {
                tpm->n_workers++;
                serve(tpm, pid);
        }
        close(tpm->sockets[0]);
}

void test_tpm_init_device(TestTpm *tpm) {
        tpm->device = (TpmDevice) {
                .prepare = prepare_device,
                .open = open_device,
                .release = release_device,
        };
}

void test_tpm_fail_worker(TestTpm *tpm, WorkerFault fault, bool by_signal) {
        assert(tpm->fault == WORKER_OK);
        tpm->fault = fault;
        tpm->by_signal = by_signal;
}
