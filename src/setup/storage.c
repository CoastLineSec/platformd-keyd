/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>

#define KEY_SIZE 32U

static int credential(int fd, bool encrypt, uint8_t key[KEY_SIZE + 1]) {
        pid_t pid, parent = getpid();
        int p[2], status, r = -EIO;

        if (pipe2(p, O_CLOEXEC) < 0)
                return -errno;
        pid = fork();
        if (pid == 0) {
                if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent ||
                    dup2(encrypt ? p[0] : fd, STDIN_FILENO) < 0 ||
                    dup2(encrypt ? fd : p[1], STDOUT_FILENO) < 0 ||
                    close_range(3, ~0U, 0) < 0)
                        _exit(EXIT_FAILURE);
#ifndef TEST_SETUP
                if (clearenv() < 0 || setenv("PATH", "/usr/bin", 1) < 0)
                        _exit(EXIT_FAILURE);
#endif
                execl("/usr/bin/systemd-creds", "systemd-creds", encrypt ? "encrypt" : "decrypt",
                      "--name=" CREDENTIAL, "--tpm2-device=" TRANSPORT ":", "--with-key=tpm2",
                      "--tpm2-pcrs=", "--tpm2-public-key-pcrs=", "--refuse-null", "--no-ask-password",
                      "--newline=no", "-", "-", (char*) NULL);
                _exit(EXIT_FAILURE);
        }
        if (pid < 0) {
                r = -errno;
                close(p[0]);
                close(p[1]);
                return r;
        }
        close(p[encrypt ? 0 : 1]);
        if (encrypt) {
                if (write(p[1], key, KEY_SIZE) == KEY_SIZE)
                        r = 0;
                close(p[1]);
        } else {
                size_t offset = 0;

                while (offset < KEY_SIZE + 1) {
                        ssize_t n = read(p[0], key + offset, KEY_SIZE + 1 - offset);
                        if (n <= 0) {
                                if (n == 0 && offset == KEY_SIZE)
                                        r = 0;
                                break;
                        }
                        offset += n;
                }
                close(p[0]);
        }

        while (waitpid(pid, &status, 0) < 0)
                if (errno != EINTR)
                        return -errno;
        return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? r : -EIO;
}

int setup_credential(int fd, bool create) {
        uint8_t (*data)[KEY_SIZE + 1];
        int r = -EIO;

        data = mmap(NULL, 2 * sizeof *data, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_PRIVATE, -1, 0);
        if (data == MAP_FAILED)
                return -errno;
        if (mlock(data, 2 * sizeof *data) < 0 || madvise(data, 2 * sizeof *data, MADV_DONTFORK) < 0 ||
            madvise(data, 2 * sizeof *data, MADV_DONTDUMP) < 0)
                goto finish;
        if (create &&
            (getrandom(data[0], KEY_SIZE, 0) != KEY_SIZE || credential(fd, true, data[0]) < 0 ||
             fsync(fd) < 0 || lseek(fd, 0, SEEK_SET) != 0))
                goto finish;
        if (credential(fd, false, data[1]) >= 0 && (!create || memcmp(data[0], data[1], KEY_SIZE) == 0))
                r = 0;
finish:
        explicit_bzero(data, 2 * sizeof *data);
        munmap(data, 2 * sizeof *data);
        return r;
}
