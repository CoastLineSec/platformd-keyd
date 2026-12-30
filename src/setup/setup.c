/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"
#include "../key/tpm.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#define LINE_SIZE 128
#define MAN "platformd-keyd-setup(8)"

static bool check(bool ok, const char *item, const char *section) {
        if (ok)
                printf("%s: OK\n", item);
        else
                printf("%s: failed. See \"%s\" in " MAN ".\n", item, section);
        return ok;
}

static bool inspect_tpm(char line[LINE_SIZE], bool report) {
        TSS2_TCTI_CONTEXT *tcti = NULL;
        ESYS_CONTEXT *ctx = NULL;
        TpmPolicy policy = {};
        char name[69];
        uint32_t flags = 0;
        int parent, protection;
        bool ok;

        ok = setup_open(&tcti) >= 0 && Esys_Initialize(&ctx, tcti, NULL) == TSS2_RC_SUCCESS;
        parent = ok ? tpm_read_parent(ctx, &policy.parent) : -EIO;
        protection = ok ? tpm_read_protection(ctx, &policy, &flags) : -EIO;
        Esys_Finalize(&ctx);
        Tss2_Tcti_Finalize(tcti);
        free(tcti);

        if (parent >= 0) {
                for (size_t i = 0; i < 34; i++)
                        snprintf(name + 2*i, 3, "%02x", policy.parent.name[i]);
                if (report)
                        printf("Storage parent Name: %s\n", name);
        }

        if (report) {
                check(ok, "TPM resource manager", "Storage parent");
                check(parent >= 0, "Storage parent at 0x81000001", "Storage parent");
                check(protection >= 0 && (flags & TPMA_PERMANENT_LOCKOUTAUTHSET),
                      "Lockout authorization", "Lockout authorization");
                check(protection >= 0 && !(flags & TPMA_PERMANENT_INLOCKOUT),
                      "TPM outside lockout", "Dictionary attack protection");
                if (protection >= 0)
                        printf("Maximum attempts: %u\nRecovery interval: %u s\nLockout recovery interval: %u s\n",
                               policy.maximum, policy.interval, policy.recovery);
                check(protection >= 0 && tpm_parameters_valid(&policy),
                      "Dictionary attack parameters", "Dictionary attack protection");
        }
        if (parent < 0 || protection < 0 || tpm_check_protection(&policy, flags) < 0)
                return false;
        snprintf(line, LINE_SIZE, "%s %u %u %u\n", name, policy.maximum, policy.interval, policy.recovery);
        return true;
}

static bool absent(int dir, const char *name) {
        struct stat st;

        return fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT;
}

static bool regular(int fd, mode_t mode) {
        struct stat st;

        return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
               (st.st_mode & 07777) == mode && st.st_nlink == 1;
}

static bool configured(int config, const char *expected) {
        bool admitted = false, valid = false;
        char line[LINE_SIZE];
        struct stat st;
        int dir, fd;

        dir = openat(config, DIRECTORY, O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
        if (dir >= 0 && fstat(dir, &st) == 0 && st.st_uid == 0 && (st.st_mode & 07777) == 0755) {
                fd = openat(dir, ADMISSION, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
                if (fd >= 0) {
                        admitted = *expected && regular(fd, 0644) &&
                                   read(fd, line, sizeof line) == (ssize_t) strlen(expected) &&
                                   memcmp(line, expected, strlen(expected)) == 0;
                        close(fd);
                }
                fd = openat(dir, CREDENTIAL, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
                if (fd >= 0) {
                        valid = admitted && regular(fd, 0600) && setup_credential(fd, false) >= 0;
                        close(fd);
                }
        }
        if (dir >= 0)
                close(dir);
        if (!*expected)
                puts("Admission record: not checked. See \"Configuration\" in " MAN ".");
        else
                check(admitted, "Admission record", "Configuration");
        if (!admitted)
                puts("Encrypted storage credential: not checked. See \"Configuration\" in " MAN ".");
        else
                check(valid, "Encrypted storage credential", "Configuration");
        return admitted && valid;
}

static int discard_stage(int config) {
        DIR *entries;
        struct stat st;
        int dir, r = -EPERM;

        dir = openat(config, STAGE, O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
        if (dir < 0)
                return errno == ENOENT ? 0 : -errno;
        entries = fdopendir(dir);
        if (!entries) {
                close(dir);
                return -EIO;
        }
        if (fstat(dir, &st) < 0 || st.st_uid != 0 || (st.st_mode & 0022))
                goto finish;
        for (;;) {
                struct dirent *d;

                errno = 0;
                d = readdir(entries);
                if (!d) {
                        if (errno)
                                goto finish;
                        break;
                }
                if (strcmp(d->d_name, ".") == 0 || strcmp(d->d_name, "..") == 0)
                        continue;
                if ((strcmp(d->d_name, ADMISSION) != 0 && strcmp(d->d_name, CREDENTIAL) != 0) ||
                    fstatat(dir, d->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0 || !S_ISREG(st.st_mode) ||
                    st.st_uid != 0 || st.st_nlink != 1)
                        goto finish;
        }
        if ((unlinkat(dir, ADMISSION, 0) < 0 && errno != ENOENT) ||
            (unlinkat(dir, CREDENTIAL, 0) < 0 && errno != ENOENT))
                goto finish;
        r = unlinkat(config, STAGE, AT_REMOVEDIR) < 0 ? -errno : 0;
finish:
        closedir(entries);
        return r;
}

static bool empty_installation(int config) {
        return absent(config, DIRECTORY) && absent(config, LEGACY) && absent(AT_FDCWD, STATE);
}

static int publish(int config, const char *line) {
        char verified[LINE_SIZE];
        int dir = -1, fd = -1, r = -EIO;

        if (!empty_installation(config) || discard_stage(config) < 0)
                return -EEXIST;
        if (mkdirat(config, STAGE, 0700) < 0)
                return -errno;
        dir = openat(config, STAGE, O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
        if (dir < 0)
                goto finish;

        fd = openat(dir, ADMISSION, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
        if (fd < 0 || write(fd, line, strlen(line)) != (ssize_t) strlen(line) ||
            fchmod(fd, 0644) < 0 || fsync(fd) < 0)
                goto finish;
        close(fd);
        fd = openat(dir, CREDENTIAL, O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC, 0600);
        if (fd < 0 || setup_credential(fd, true) < 0 || fchmod(dir, 0755) < 0 || fsync(dir) < 0)
                goto finish;

        if (!inspect_tpm(verified, false) || strcmp(line, verified) != 0 ||
            !empty_installation(config) || renameat2(config, STAGE, config, DIRECTORY, RENAME_NOREPLACE) < 0)
                goto finish;
        r = fsync(config) < 0 ? -EUCLEAN : 0;
finish:
        if (fd >= 0)
                close(fd);
        if (dir >= 0)
                close(dir);
        if (r < 0 && r != -EUCLEAN)
                (void) discard_stage(config);
        return r;
}

static bool confirm(void) {
        char reply[16];

        printf("Do you hold the TPM lockout authorization? [yes/no] ");
        fflush(stdout);
        return isatty(STDIN_FILENO) && fgets(reply, sizeof reply, stdin) && strcmp(reply, "yes\n") == 0;
}

static int setup(int dir, bool check_only, bool confirmed) {
        char line[LINE_SIZE] = {};
        bool ready, unused;
        int r;

        if (flock(dir, (check_only ? LOCK_SH : LOCK_EX)|LOCK_NB) < 0) {
                fputs("Cannot lock configuration directory. See \"Configuration\" in " MAN ".\n", stderr);
                return EXIT_FAILURE;
        }

        ready = inspect_tpm(line, true);
        unused = empty_installation(dir);
        if (check_only || !unused) {
                bool ok = configured(dir, line);
                bool legacy = check(absent(dir, LEGACY), "No separate storage credential", "Configuration");
                bool state = check(absent(AT_FDCWD, STATE) || ok, "No state without configuration", "Configuration");

                if (!ok || !ready || !legacy || !state)
                        return 2;
                return check_only || fsync(dir) >= 0 ? 0 : EXIT_FAILURE;
        }
        if (!ready)
                return 2;
        if (!confirmed && !confirm()) {
                fputs("Custody not confirmed. See \"Lockout authorization\" in " MAN ".\n", stderr);
                return 2;
        }
        r = publish(dir, line);
        if (r == -EUCLEAN)
                fputs("Cannot confirm publication. Repeat setup. See \"Configuration\" in " MAN ".\n", stderr);
        else if (r < 0)
                fputs("Cannot provision storage. See \"Configuration\" in " MAN ".\n", stderr);
        else
                puts("Storage credential and admission record installed.");
        return r < 0 ? EXIT_FAILURE : EXIT_SUCCESS;
}

int main(int argc, char **argv) {
        bool check_only = argc == 2 && strcmp(argv[1], "--check") == 0;
        bool confirmed = argc == 2 && strcmp(argv[1], "--confirm-lockout") == 0;
        int dir, r;

        if (argc == 2 && strcmp(argv[1], "--help") == 0) {
                puts("platformd-keyd-setup [OPTIONS...]\n\n"
                     "Set up TPM2 application signing keys.\n\n"
                     "  --check            Check the configuration without changing it\n"
                     "  --confirm-lockout  Confirm custody of the lockout authorization\n"
                     "  --version          Show package version\n"
                     "  --help             Show this help");
                return EXIT_SUCCESS;
        }
        if (argc == 2 && strcmp(argv[1], "--version") == 0) {
                puts("platformd-keyd " PROGRAM_VERSION);
                return EXIT_SUCCESS;
        }
        if (argc > 1 && !check_only && !confirmed) {
                fputs("Invalid arguments.\n", stderr);
                return EXIT_FAILURE;
        }
        if (geteuid() != 0 || getuid() != 0) {
                fputs("Root privileges are required.\n", stderr);
                return EXIT_FAILURE;
        }
        umask(0077);
        if (prctl(PR_SET_DUMPABLE, 0) < 0 || setrlimit(RLIMIT_CORE, &(struct rlimit) {}) < 0 ||
            signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
                fputs("Cannot prepare setup process. See \"Configuration\" in " MAN ".\n", stderr);
                return EXIT_FAILURE;
        }
        dir = open(CONFIG, O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
        if (dir < 0) {
                fputs("Cannot open configuration directory. See \"Configuration\" in " MAN ".\n", stderr);
                return EXIT_FAILURE;
        }
        r = setup(dir, check_only, confirmed);
        close(dir);
        return r;
}
