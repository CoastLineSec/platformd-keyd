/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <systemd/sd-event.h>
#include <systemd/sd-varlink.h>

typedef struct KeyClient {
        sd_varlink *link;
        bool issued, create, done;
        char error[128];
        uint8_t id[32], der[128], signature[80];
        size_t der_size, signature_size;
} KeyClient;

int key_client_open(KeyClient *c, sd_event *event, int fd);
int key_client_create(KeyClient *c, const char *label);
int key_client_sign(KeyClient *c, const uint8_t id[32], const void *data, size_t size);
void key_client_close(KeyClient *c);
