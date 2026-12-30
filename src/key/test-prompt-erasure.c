/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "prompt.h"
#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <sys/mman.h>

#define PIN_AREA_SIZE (3 * (PIN_MAX + 1))

int __real_prompt_result(int fd, const PromptRequest *request);
int __real_prompt_run(int fd, const PromptRequest *request);
int __real_mlock(const void *addr, size_t length);
int __real_munlock(const void *addr, size_t length);
int __real_madvise(void *addr, size_t length, int advice);
int __real_munmap(void *addr, size_t length);

static const void *pins, *decision;
static bool released, sent, dontdump, dontfork;

int __wrap_madvise(void *addr, size_t length, int advice) {
        int r = __real_madvise(addr, length, advice);

        if (addr == pins && length == PIN_AREA_SIZE && r == 0) {
                dontdump |= advice == MADV_DONTDUMP;
                dontfork |= advice == MADV_DONTFORK;
        }
        return r;
}

int __wrap_mlock(const void *addr, size_t length) {
        int r = __real_mlock(addr, length);

        if (r >= 0) {
                if (length == PIN_AREA_SIZE)
                        pins = addr;
                else if (length == sizeof(PromptDecision))
                        decision = addr;
        }
        return r;
}

int __wrap_munlock(const void *addr, size_t length) {
        if (addr == decision) {
                assert(length == sizeof(PromptDecision));
                assert(memcmp(addr, (uint8_t[sizeof(PromptDecision)]) {}, length) == 0);
                decision = NULL;
                sent = true;
        }
        return __real_munlock(addr, length);
}

int __wrap_munmap(void *addr, size_t length) {
        if (addr == pins) {
                assert(length == PIN_AREA_SIZE);
                assert(memcmp(addr, (uint8_t[PIN_AREA_SIZE]) {}, length) == 0);
                pins = NULL;
                released = true;
        }
        return __real_munmap(addr, length);
}

int __wrap_prompt_result(int fd, const PromptRequest *request) {
        assert(!decision && sent);
        assert(pins && memcmp(pins, (uint8_t[PIN_AREA_SIZE]) {}, PIN_AREA_SIZE) == 0);
        return __real_prompt_result(fd, request);
}

int __wrap_prompt_run(int fd, const PromptRequest *request) {
        int r = __real_prompt_run(fd, request);

        assert(!pins && !decision);
        assert(r < 0 || (released && dontdump && dontfork));
        test_prompt_pin_erased("17394628");
        test_prompt_pin_erased("20854716");
        return r;
}
