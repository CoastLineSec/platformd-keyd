/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>
#include <string.h>

#define PIN_MIN 8
#define PIN_MAX 32

static inline bool pin_valid(const char *pin) {
        size_t n;

        if (!pin)
                return false;
        n = strnlen(pin, PIN_MAX + 1);
        return n >= PIN_MIN && n <= PIN_MAX && strspn(pin, "0123456789") == n;
}
