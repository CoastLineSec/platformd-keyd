/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <utf8proc.h>

static inline bool label_is_valid(const char *label) {
        if (!label || !*label || strlen(label) > 96)
                return false;

        while (*label) {
                const utf8proc_property_t *p;
                utf8proc_int32_t c;
                utf8proc_ssize_t n;

                n = utf8proc_iterate((const uint8_t*) label, -1, &c);
                if (n < 0)
                        return false;
                p = utf8proc_get_property(c);
                if (p->ignorable || p->category == UTF8PROC_CATEGORY_CC || p->category == UTF8PROC_CATEGORY_CF ||
                    p->category == UTF8PROC_CATEGORY_ZL || p->category == UTF8PROC_CATEGORY_ZP)
                        return false;
                label += n;
        }
        return true;
}
