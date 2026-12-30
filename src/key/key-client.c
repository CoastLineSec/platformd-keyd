/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "key-client.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static bool field_matches(sd_json_variant *v, const char *name, const char *expected) {
        sd_json_variant *field = sd_json_variant_by_key(v, name);

        return sd_json_variant_is_string(field) && strcmp(sd_json_variant_string(field), expected) == 0;
}

static bool decode_field(sd_json_variant *v, const char *name, uint8_t *out, size_t limit, size_t *ret_size) {
        sd_json_variant *field = sd_json_variant_by_key(v, name), *encoded = NULL;
        void *p = NULL;
        size_t n;
        bool valid;

        if (!sd_json_variant_is_string(field) ||
            strlen(sd_json_variant_string(field)) > ((limit + 2) / 3) * 4 ||
            sd_json_variant_unbase64(field, &p, &n) < 0)
                return false;

        valid = n > 0 && n <= limit && (ret_size || n == limit) &&
                sd_json_variant_new_base64(&encoded, p, n) >= 0 && sd_json_variant_equal(field, encoded);
        if (valid) {
                memcpy(out, p, n);
                if (ret_size)
                        *ret_size = n;
        }
        sd_json_variant_unref(encoded);
        free(p);
        return valid;
}

static int on_reply(sd_varlink *link, sd_json_variant *parameters, const char *error_id,
                    sd_varlink_reply_flags_t flags, void *userdata) {
        KeyClient *c = userdata;
        bool valid;

        if (c->done)
                return 0;
        c->done = true;

        if (error_id && *error_id && strlen(error_id) < sizeof(c->error) &&
            !(flags & SD_VARLINK_REPLY_CONTINUES) && sd_json_variant_is_blank_object(parameters)) {
                strcpy(c->error, error_id);
                return 0;
        }

        if (error_id || flags != 0 || !sd_json_variant_is_object(parameters))
                valid = false;
        else if (c->create)
                valid = sd_json_variant_elements(parameters) == 8 &&
                        field_matches(parameters, "algorithm", "ES256") &&
                        field_matches(parameters, "protection", "tpm-pin") &&
                        decode_field(parameters, "keyId", c->id, sizeof(c->id), NULL) &&
                        decode_field(parameters, "publicKey", c->der, sizeof(c->der), &c->der_size);
        else
                valid = sd_json_variant_elements(parameters) == 2 &&
                        decode_field(parameters, "signature", c->signature, sizeof(c->signature), &c->signature_size);
        if (!valid)
                strcpy(c->error, SD_VARLINK_ERROR_PROTOCOL);
        return 0;
}

int key_client_open(KeyClient *c, sd_event *event, int fd) {
        int copy, r;
        uid_t peer;

        *c = (KeyClient) {};
        copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        if (copy < 0)
                return -errno;
        r = sd_varlink_connect_fd(&c->link, copy);
        if (r < 0) {
                close(copy);
                return r;
        }

        sd_varlink_set_userdata(c->link, c);
        r = sd_varlink_get_peer_uid(c->link, &peer);
        if (r >= 0 && peer != geteuid())
                r = -EACCES;
        if (r >= 0)
                r = sd_varlink_bind_reply(c->link, on_reply);
        if (r >= 0)
                r = sd_varlink_attach_event(c->link, event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0) {
                key_client_close(c);
                return r;
        }
        close(fd);
        return 0;
}

int key_client_create(KeyClient *c, const char *label) {
        if (c->issued)
                return -EBUSY;
        if (!label || !*label || strlen(label) > 96)
                return -EINVAL;

        c->issued = c->create = true;
        return sd_varlink_invokebo(c->link, "io.platformd.Key.CreateKey",
                                  SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                  SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"),
                                  SD_JSON_BUILD_PAIR_STRING("label", label));
}

int key_client_sign(KeyClient *c, const uint8_t id[32], const void *data, size_t size) {
        if (c->issued)
                return -EBUSY;
        if (!id || (!data && size > 0) || size > 64 * 1024)
                return -EINVAL;

        c->issued = true;
        return sd_varlink_invokebo(c->link, "io.platformd.Key.Sign",
                                  SD_JSON_BUILD_PAIR_BASE64("keyId", id, 32),
                                  SD_JSON_BUILD_PAIR_BASE64("data", data, size));
}

void key_client_close(KeyClient *c) {
        c->link = sd_varlink_close_unref(c->link);
}
