/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "test-tpm.h"
#include "pin.h"

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define TEST_ASAN 1
#endif
#endif
#if defined(TEST_ASAN) || defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#endif

static bool contains(unsigned long start, unsigned long end, const void *secret, size_t size, bool exclude) {
        void *match = memmem((void*) start, end - start, secret, size);

        if (!match || !exclude || match != secret)
                return match != NULL;
        start = (unsigned long) match + 1;
        return memmem((void*) start, end - start, secret, size) != NULL;
}

static bool contains_secret(const void *secret, size_t length, bool exclude, bool main_only) {
        char line[4096];
        FILE *maps;
        bool found = false;

        maps = fopen("/proc/self/maps", "re");
        assert(maps);
        while (fgets(line, sizeof line, maps)) {
                unsigned long start, end;
                char mode[5];

                assert(sscanf(line, "%lx-%lx %4s", &start, &end, mode) == 3);
                if (mode[0] != 'r' || mode[1] != 'w')
                        continue;
                /* GTK worker threads may unmap their buffers during the check. */
                if (main_only && !strstr(line, "[heap]") && !strstr(line, "[stack]"))
                        continue;
#if defined(TEST_ASAN) || defined(__SANITIZE_ADDRESS__)
                char name[64];
                void *base;
                size_t size;
                const char *area = __asan_locate_address((void*) (start + (end - start) / 2),
                                                        name, sizeof name, &base, &size);

                if (strstr(area, "shadow"))
                        continue;
                /* ASan red zones are not application memory. */
                while (start < end) {
                        void *poisoned = __asan_region_is_poisoned((void*) start, end - start);
                        unsigned long limit = poisoned ? (unsigned long) poisoned : end;

                        if (limit - start >= length && contains(start, limit, secret, length, exclude)) {
                                found = true;
                                break;
                        }
                        start = limit;
                        while (start < end && __asan_address_is_poisoned((void*) start))
                                start = (start & ~7UL) + 8;
                }
                if (found)
                        break;
#else
                if (contains(start, end, secret, length, exclude)) {
                        found = true;
                        break;
                }
#endif
        }
        assert(!ferror(maps));
        fclose(maps);
        return found;
}

void test_pin_erased(const char *pin) {
        assert(pin_valid(pin));
        assert(!contains_secret(pin, strlen(pin), true, false));
}

void test_prompt_pin_erased(const char *pin) {
        assert(pin_valid(pin));
        assert(!contains_secret(pin, strlen(pin), true, true));
}

void test_auth_erased(const TpmKey *key, const char *pin, bool wrong) {
        uint8_t *auth;
        pid_t pid;
        int status;

        /* Derive the reference outside the service and exclude its page from the second check. */
        auth = mmap(NULL, 32, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        assert(auth != MAP_FAILED && mlock(auth, 32) == 0);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                char input[33];

                assert(strlen(pin) < sizeof input);
                strcpy(input, pin);
                if (wrong)
                        input[0] = input[0] == '0' ? '1' : '0';
                assert(PKCS5_PBKDF2_HMAC(input, strlen(input), key->salt, sizeof key->salt,
                                         key->iterations, EVP_sha256(), 32, auth) == 1);
                explicit_bzero(input, sizeof input);
                _exit(EXIT_SUCCESS);
        }
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
        assert(contains_secret(auth, 32, false, false));
        assert(mprotect(auth, 32, PROT_READ) == 0);
        assert(!contains_secret(auth, 32, false, false));
        assert(mprotect(auth, 32, PROT_READ | PROT_WRITE) == 0);
        explicit_bzero(auth, 32);
        assert(munmap(auth, 32) == 0);
}
