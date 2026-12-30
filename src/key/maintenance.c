/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "maintenance.h"
#include "key-label.h"

#include <errno.h>
#include <string.h>

#include <openssl/evp.h>

static int account_snapshot(Account *a, Operation *o) {
        size_t n;
        int r;

        if (!a || a->uid != o->uid || !a->generation || !a->root)
                return -EACCES;

        o->account = a->generation;
        o->next_generation = o->action == ACTION_RESET ? a->next_generation : 0;
        o->n_keys = UINT64_MAX;
        r = store_account_stat(a->root, a->uid, o->digest);
        if (r == -ENOENT && !a->store) {
                o->state = ACCOUNT_ABSENT;
                return 0;
        }
        if (r < 0)
                return r;

        if (a->managed && a->empty) {
                o->state = ACCOUNT_ABSENT;
                return 0;
        }
        o->state = ACCOUNT_DAMAGED;
        if (!a->store)
                return 0;
        if (!store_matches(a->store, o->uid, o->account))
                return -EACCES;

        uint8_t digest[32];

        r = store_snapshot(a->store, digest, &n);
        if (r == -ESTALE || r == -EBADMSG || r == -ENOENT)
                return 0;
        if (r < 0)
                return r;
        o->state = ACCOUNT_ENROLLED;
        o->n_keys = n;
        memcpy(o->digest, digest, sizeof digest);
        return 0;
}

int maintenance_prepare(Account *a, Operation *o) {
        int r;

        r = account_snapshot(a, o);
        if (r < 0)
                return r;
        if (o->action == ACTION_STATE)
                return 0;
        if (o->action == ACTION_ENROLL)
                return o->state == ACCOUNT_ABSENT ? 0 : -EEXIST;
        if (o->state == ACCOUNT_ABSENT)
                return -ENODATA;
        if (o->action == ACTION_RESET)
                return o->next_generation && o->next_generation != o->account ? 0 : -EACCES;
        if (o->state != ACCOUNT_ENROLLED)
                return -EBADMSG;
        if (o->action == ACTION_REMOVE) {
                TpmKey key = {};

                r = store_get_entry(a->store, o->id, &key, o->label);
                o->name = key.name;
                if (r >= 0 && EVP_Digest(key.der, key.der_size, o->fingerprint, NULL, EVP_sha256(), NULL) != 1)
                        r = -EIO;
                explicit_bzero(&key, sizeof key);
                if (r < 0 && r != -ENOKEY)
                        return r == -ENXIO ? -ENOKEY : r;
                if (r == -ENOKEY || !label_is_valid(o->label)) {
                        o->damaged = true;
                        o->name = (TPM2B_NAME) {};
                        memset(o->fingerprint, 0, sizeof o->fingerprint);
                        explicit_bzero(o->label, sizeof o->label);
                }
        }
        return 0;
}

int maintenance_verify(Account *a, const Operation *o) {
        Operation current = { .uid = o->uid, .action = o->action };
        int r;

        memcpy(current.id, o->id, sizeof current.id);
        r = maintenance_prepare(a, &current);
        if (r < 0)
                return r;
        if (current.account != o->account || current.next_generation != o->next_generation ||
            current.state != o->state || current.n_keys != o->n_keys || current.damaged != o->damaged ||
            memcmp(current.digest, o->digest, sizeof o->digest) != 0 ||
            memcmp(current.fingerprint, o->fingerprint, sizeof o->fingerprint) != 0 ||
            current.name.size != o->name.size ||
            memcmp(current.name.name, o->name.name, o->name.size) != 0 ||
            strcmp(current.label, o->label) != 0)
                return -EACCES;
        return 0;
}

static int list_keys(sd_varlink *link, Store *store, size_t n) {
        sd_json_variant *entries[256] = {};
        TpmKey key = {};
        int r = 0;

        if (n > sizeof entries / sizeof entries[0])
                return -E2BIG;
        for (size_t i = 0; i < n; i++) {
                uint8_t id[32], fingerprint[32];
                char label[97];

                r = store_entry(store, i, id, &key, label);
                if (r == -ENOKEY || (r >= 0 && !label_is_valid(label))) {
                        r = sd_json_buildo(entries + i,
                                           SD_JSON_BUILD_PAIR_BASE64("keyId", id, sizeof id),
                                           SD_JSON_BUILD_PAIR_BOOLEAN("damaged", true));
                        if (r < 0)
                                break;
                        continue;
                }
                if (r < 0)
                        break;
                if (EVP_Digest(key.der, key.der_size, fingerprint, NULL, EVP_sha256(), NULL) != 1) {
                        r = -EIO;
                        break;
                }
                r = sd_json_buildo(entries + i,
                                   SD_JSON_BUILD_PAIR_BASE64("keyId", id, sizeof id),
                                   SD_JSON_BUILD_PAIR_BOOLEAN("damaged", false),
                                   SD_JSON_BUILD_PAIR_STRING("label", label),
                                   SD_JSON_BUILD_PAIR_HEX("fingerprint", fingerprint, sizeof fingerprint));
                if (r < 0)
                        break;
        }

        explicit_bzero(&key, sizeof key);
        if (r >= 0)
                r = sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_VARIANT_ARRAY("keys", entries, n));
        for (size_t i = 0; i < n; i++)
                sd_json_variant_unref(entries[i]);
        return r;
}

int maintenance_reply(sd_varlink *link, Account *a, const Operation *o) {
        int r;

        switch (o->action) {
        case ACTION_STATE:
                if (o->state == ACCOUNT_ENROLLED)
                        return sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_STRING("state", "enrolled"),
                                                  SD_JSON_BUILD_PAIR_UNSIGNED("nKeys", o->n_keys));
                return sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_STRING("state",
                                          o->state == ACCOUNT_ABSENT ? "absent" : "damaged"));

        case ACTION_LIST:
                return list_keys(link, a->store, o->n_keys);

        case ACTION_REMOVE:
                r = store_remove(a->store, o->id);
                if (r < 0)
                        return r;
                break;

        case ACTION_RESET:
                r = a->managed ? a->reset(a) : store_reset(a->root, o->uid);
                if (r < 0)
                        return r;
                store_free(a->store);
                a->store = NULL;
                a->generation = a->next_generation;
                a->next_generation = 0;
                break;

        default:
                return -EINVAL;
        }

        return sd_varlink_reply(link, NULL);
}
