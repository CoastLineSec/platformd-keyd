/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"
#include "../key/tpm.h"

#include <endian.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <termios.h>
#include <unistd.h>

enum {
        NO_AUTHORIZATION = 2,
        CANCELLED,
        INCORRECT,
        BLOCKED,
};

typedef struct ResetTransport {
        TSS2_TCTI_CONTEXT_COMMON_V1 common;
        TSS2_TCTI_CONTEXT *device;
        bool submitted;
} ResetTransport;

typedef struct Input {
        TPM2B_AUTH auth;
        uint8_t line[sizeof(TPM2B_AUTH) + 1];
} Input;

static TSS2_RC transmit(TSS2_TCTI_CONTEXT *ctx, size_t n, const uint8_t *data) {
        ResetTransport *t = (ResetTransport*) ctx;
        uint32_t code;

        if (!data || n < 10)
                return TSS2_TCTI_RC_BAD_VALUE;
        memcpy(&code, data + 6, sizeof code);

        /* ESAPI may resubmit a command on a transient TPM error. */
        if (be32toh(code) == TPM2_CC_DictionaryAttackLockReset) {
                if (t->submitted)
                        return TSS2_TCTI_RC_BAD_SEQUENCE;
                t->submitted = true;
        }
        return Tss2_Tcti_Transmit(t->device, n, data);
}

static TSS2_RC receive(TSS2_TCTI_CONTEXT *ctx, size_t *n, uint8_t *data, int32_t timeout) {
        ResetTransport *t = (ResetTransport*) ctx;

        return Tss2_Tcti_Receive(t->device, n, data, timeout);
}

static size_t authorization_limit(ESYS_CONTEXT *ctx) {
        uint32_t hash;

        if (tpm_get_property(ctx, TPM2_PT_CONTEXT_HASH, &hash) < 0)
                return 0;

        switch (hash) {
        case TPM2_ALG_SHA1:
                return 20;
        case TPM2_ALG_SHA256:
        case TPM2_ALG_SHA3_256:
        case TPM2_ALG_SM3_256:
                return 32;
        case TPM2_ALG_SHA384:
        case TPM2_ALG_SHA3_384:
                return 48;
        case TPM2_ALG_SHA512:
        case TPM2_ALG_SHA3_512:
                return 64;
        default:
                return 0;
        }
}

static const char* duration(uint32_t seconds, char buf[static 32]) {
        if (seconds > 0 && seconds % 3600 == 0)
                snprintf(buf, 32, "%u hour%s", seconds / 3600, seconds == 3600 ? "" : "s");
        else if (seconds > 0 && seconds % 60 == 0)
                snprintf(buf, 32, "%u minute%s", seconds / 60, seconds == 60 ? "" : "s");
        else
                snprintf(buf, 32, "%u second%s", seconds, seconds == 1 ? "" : "s");
        return buf;
}

static int warn_user(const TpmPolicy *policy) {
        char recovery[32], interval[32];

        return fprintf(stderr,
                       "Resetting the TPM dictionary attack counter is optional.\n"
                       "platformd-keyd does not need or store the lockout authorization.\n\n"
                       "One incorrect entry blocks even the correct authorization %s%s.\n"
                       "This does not change existing keys or disk encryption.\n"
                       "Do not guess. Another operating system may have set the value.\n"
                       "It may not be recoverable.\n\n"
                       "Do not clear the TPM to remove the authorization. Clearing the TPM\n"
                       "destroys keys bound to it, including keys used for disk encryption.\n\n"
                       "Without a reset, the TPM forgives one failed attempt %s%s.\n\n"
                       "Continue and enter the lockout authorization? [y/n] ",
                       policy->recovery ? "for " : "",
                       policy->recovery ? duration(policy->recovery, recovery) : "until the next TPM startup",
                       policy->interval ? "every " : "",
                       policy->interval ? duration(policy->interval, interval) : "immediately");
}

static int set_terminal(const struct termios *attributes) {
        int r;

        do
                r = tcsetattr(STDIN_FILENO, TCSAFLUSH, attributes);
        while (r < 0 && errno == EINTR);
        return r;
}

static int set_input_mode(const struct termios *original, bool canonical) {
        struct termios mode = *original, current;

        mode.c_lflag |= ISIG;
        mode.c_lflag &= ~(ECHO | ECHONL);
        if (canonical)
                mode.c_lflag |= ICANON;
        else {
                mode.c_lflag &= ~ICANON;
                mode.c_cc[VMIN] = 1;
                mode.c_cc[VTIME] = 0;
        }

        if (set_terminal(&mode) < 0 || tcgetattr(STDIN_FILENO, &current) < 0 ||
            ((current.c_lflag ^ mode.c_lflag) & (ICANON | ECHO | ECHONL)))
                return -1;
        return 0;
}

static ssize_t read_input(int signals, Input *input, size_t size) {
        struct pollfd fds[] = {
                { .fd = signals, .events = POLLIN },
                { .fd = STDIN_FILENO, .events = POLLIN },
        };

        explicit_bzero(input->line, sizeof input->line);
        if (poll(fds, 2, -1) < 0)
                return -1;
        if (fds[0].revents) {
                struct signalfd_siginfo si;

                if (read(signals, &si, sizeof si) != sizeof si)
                        return -1;
                return 0;
        }
        if (fds[1].revents != POLLIN)
                return 0;
        return read(STDIN_FILENO, input->line, size);
}

static int confirm(int signals, Input *input, cc_t eof) {
        bool yes = false;

        /* Kernel echo would also print an authorization pasted after the reply. */
        for (bool first = true; ; first = false) {
                ssize_t n = read_input(signals, input, 1);

                if (n < 0)
                        return EXIT_FAILURE;
                if (n == 0 || input->line[0] == eof)
                        return CANCELLED;
                if (input->line[0] == '\n')
                        return yes ? EXIT_SUCCESS : CANCELLED;

                yes = first && input->line[0] == 'y';
                if (first && (yes || input->line[0] == 'n') &&
                    (fputc(input->line[0], stderr) == EOF || fflush(stderr) < 0))
                        return EXIT_FAILURE;
        }
}

static int ask(const TpmPolicy *policy, size_t limit, Input *input) {
        struct termios original;
        sigset_t mask, previous;
        int signals, r = EXIT_FAILURE;
        ssize_t n;

        if (tcgetattr(STDIN_FILENO, &original) < 0) {
                fputs("A terminal is required on standard input.\n", stderr);
                return EXIT_FAILURE;
        }
        sigfillset(&mask);
        sigdelset(&mask, SIGWINCH);
        if (sigprocmask(SIG_BLOCK, &mask, &previous) < 0)
                return EXIT_FAILURE;
        signals = signalfd(-1, &mask, SFD_CLOEXEC|SFD_NONBLOCK);
        if (signals < 0)
                goto finish;

        if (set_input_mode(&original, false) < 0 || warn_user(policy) < 0 || fflush(stderr) < 0)
                goto restore;
        r = confirm(signals, input, original.c_cc[VEOF]);
        if (r != EXIT_SUCCESS)
                goto restore;

        r = EXIT_FAILURE;
        if (set_input_mode(&original, true) < 0 ||
            fputs("\nLockout authorization: ", stderr) < 0 || fflush(stderr) < 0)
                goto restore;
        n = read_input(signals, input, sizeof input->line);
        if (n < 0)
                goto restore;
        if (n <= 1) {
                r = CANCELLED;
                goto restore;
        }
        if ((size_t) n > limit + 1 || input->line[n-1] != '\n' || memchr(input->line, 0, n-1)) {
                fprintf(stderr, "\nExpected a single line of at most %zu bytes.\n", limit);
                r = CANCELLED;
                goto restore;
        }
        input->auth.size = n - 1;
        memcpy(input->auth.buffer, input->line, n - 1);
        r = EXIT_SUCCESS;

restore:
        explicit_bzero(input->line, sizeof input->line);
        if (set_terminal(&original) < 0) {
                fputs("\nCannot restore terminal settings.\n", stderr);
                r = EXIT_FAILURE;
        }
        fputc('\n', stderr);
        close(signals);
finish:
        if (sigprocmask(SIG_SETMASK, &previous, NULL) < 0)
                return EXIT_FAILURE;
        return r;
}

static int reset(ESYS_CONTEXT *ctx, const TpmPolicy *policy, Input *input) {
        TpmPolicy current = {};
        ESYS_TR session = ESYS_TR_NONE;
        uint32_t flags;
        TSS2_RC rc;
        int r = EXIT_FAILURE;

        if (tpm_read_protection(ctx, &current, &flags) < 0 ||
            !(flags & TPMA_PERMANENT_LOCKOUTAUTHSET) || current.maximum != policy->maximum ||
            current.interval != policy->interval || current.recovery != policy->recovery ||
            tpm_start_salted_session(ctx, &policy->parent, &session) < 0)
                return EXIT_FAILURE;

        if (Esys_TR_SetAuth(ctx, ESYS_TR_RH_LOCKOUT, &input->auth) != TSS2_RC_SUCCESS)
                goto finish;
        explicit_bzero(&input->auth, sizeof input->auth);
        rc = Esys_DictionaryAttackLockReset(ctx, ESYS_TR_RH_LOCKOUT, session, ESYS_TR_NONE, ESYS_TR_NONE);
        if (rc == TSS2_RC_SUCCESS)
                r = EXIT_SUCCESS;
        else if (rc == (TPM2_RC_AUTH_FAIL | TPM2_RC_S | TPM2_RC_1))
                r = INCORRECT;
        else if (rc == TPM2_RC_LOCKOUT)
                r = BLOCKED;

finish:
        (void) Esys_TR_SetAuth(ctx, ESYS_TR_RH_LOCKOUT, &(TPM2B_AUTH) {});
        (void) Esys_FlushContext(ctx, session);
        return r;
}

int setup_reset_lockout(void) {
        ResetTransport transport = {
                .common = {
                        .magic = UINT64_C(0x706c6174666f726d),
                        .version = 1,
                        .transmit = transmit,
                        .receive = receive,
                },
        };
        ESYS_CONTEXT *ctx = NULL;
        TpmPolicy policy = {};
        Input *input = MAP_FAILED;
        uint32_t flags;
        char recovery[32];
        int r = EXIT_FAILURE;
        size_t limit;

        if (setenv("TSS2_LOG", "all+none", 1) < 0 || setup_open(&transport.device) < 0 ||
            Esys_Initialize(&ctx, (TSS2_TCTI_CONTEXT*) &transport, NULL) != TSS2_RC_SUCCESS ||
            tpm_read_protection(ctx, &policy, &flags) < 0)
                goto finish;
        if (!(flags & TPMA_PERMANENT_LOCKOUTAUTHSET)) {
                r = NO_AUTHORIZATION;
                goto finish;
        }
        if (tpm_read_parent(ctx, &policy.parent) < 0) {
                fputs("Missing or unsupported storage parent. See platformd-keyd-setup(8).\n", stderr);
                goto finish;
        }
        limit = authorization_limit(ctx);
        if (!limit || limit > sizeof input->auth.buffer)
                goto finish;

        /* ESAPI copies the authorization into the session state. */
        input = mmap(NULL, sizeof *input, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (input == MAP_FAILED || madvise(input, sizeof *input, MADV_DONTDUMP) < 0 ||
            mlock(input, sizeof *input) < 0 || mlockall(MCL_CURRENT|MCL_FUTURE) < 0) {
                fputs("Cannot lock memory for the authorization.\n", stderr);
                goto finish;
        }
        r = ask(&policy, limit, input);
        if (r == EXIT_SUCCESS)
                r = reset(ctx, &policy, input);
finish:
        if (input != MAP_FAILED) {
                explicit_bzero(input, sizeof *input);
                munmap(input, sizeof *input);
        }
        Esys_Finalize(&ctx);
        if (transport.device) {
                Tss2_Tcti_Finalize(transport.device);
                free(transport.device);
        }

        switch (r) {
        case EXIT_SUCCESS:
                puts("TPM dictionary attack counter reset.");
                break;
        case NO_AUTHORIZATION:
                fputs("No lockout authorization set. See \"Lockout authorization\" in platformd-keyd-setup(8).\n", stderr);
                break;
        case CANCELLED:
                fputs("Cancelled. Nothing was changed.\n", stderr);
                break;
        case INCORRECT:
                if (policy.recovery)
                        fprintf(stderr, "Incorrect lockout authorization. Blocked for %s.\n",
                                duration(policy.recovery, recovery));
                else
                        fputs("Incorrect lockout authorization. Blocked until the next TPM startup.\n", stderr);
                break;
        case BLOCKED:
                fputs("Lockout authorization already blocked by an earlier failure.\n", stderr);
                break;
        default:
                fputs("Failed to reset the TPM dictionary attack counter.\n", stderr);
        }
        return r;
}
