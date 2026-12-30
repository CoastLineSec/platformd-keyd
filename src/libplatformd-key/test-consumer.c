/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <platformd/key.h>

#include <stdlib.h>
#include <string.h>

int main(void) {
        const uint8_t id[PD_KEY_ID_SIZE] = {};
        size_t size;
        void *bytes;
        int r;

        r = pd_key_signed_data(id, "abc", 3, &bytes, &size);
        if (r < 0)
                return EXIT_FAILURE;
        r = size == 64 && memcmp((const uint8_t*) bytes + 57, "\0\0\0\3abc", 7) == 0;
        free(bytes);
        return r ? EXIT_SUCCESS : EXIT_FAILURE;
}
