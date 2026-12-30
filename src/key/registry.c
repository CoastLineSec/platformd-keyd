/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "registry.h"

#include <errno.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>

#define HOME "org.freedesktop.home1"

typedef struct Registration {
        Account account;
        StoreIdentity identity;
        bool present;
} Registration;

static int user_name(uid_t uid, char *ret, size_t size) {
        struct passwd pw, *result;
        char buf[16384];
        int r;

        r = getpwuid_r(uid, &pw, buf, sizeof buf, &result);
        if (r != 0)
                return -r;
        if (!result || result->pw_uid != uid || !result->pw_name || !*result->pw_name)
                return -ESRCH;
        if (strlen(result->pw_name) >= size)
                return -ENAMETOOLONG;
        strcpy(ret, result->pw_name);
        return 0;
}

static int home_record(sd_bus *bus, uid_t uid, sd_json_variant **ret) {
        sd_bus_message *m = NULL, *reply = NULL;
        sd_bus_error error = SD_BUS_ERROR_NULL;
        const char *record;
        int r;

        if (!bus)
                return -ENOTCONN;
        r = sd_bus_message_new_method_call(bus, &m, HOME, "/org/freedesktop/home1",
                                           HOME ".Manager", "GetUserRecordByUID");
        if (r < 0)
                return r;
        r = sd_bus_message_set_auto_start(m, false);
        if (r >= 0)
                r = sd_bus_message_append(m, "u", (uint32_t) uid);
        if (r >= 0)
                r = sd_bus_call(bus, m, 50000, &error, &reply);
        sd_bus_message_unref(m);
        if (r < 0) {
                if (sd_bus_error_has_name(&error, HOME ".NoSuchHome") ||
                    sd_bus_error_has_name(&error, SD_BUS_ERROR_NAME_HAS_NO_OWNER) ||
                    sd_bus_error_has_name(&error, SD_BUS_ERROR_SERVICE_UNKNOWN))
                        r = 0;
                sd_bus_error_free(&error);
                return r;
        }

        if (sd_bus_message_has_signature(reply, "sbo") <= 0 ||
            sd_bus_message_read(reply, "sbo", &record, NULL, NULL) <= 0 ||
            sd_json_parse(record, 0, ret, NULL, NULL) < 0)
                r = -EBADMSG;
        else
                r = 1;
        sd_bus_message_unref(reply);
        return r;
}

static int home_check_name(sd_json_variant *record, uid_t uid, const char *name) {
        sd_json_variant *v, *binding;

        v = sd_json_variant_by_key(record, "userName");
        if (!sd_json_variant_is_string(v) || strcmp(sd_json_variant_string(v), name) != 0)
                return -EACCES;

        v = sd_json_variant_by_key(record, "uid");
        binding = sd_json_variant_by_key(record, "binding");
        if (binding) {
                sd_json_variant *local, *id;
                sd_id128_t machine;
                int r;

                if (!sd_json_variant_is_object(binding))
                        return -EBADMSG;
                r = sd_id128_get_machine(&machine);
                if (r < 0)
                        return r;
                local = sd_json_variant_by_key(binding, SD_ID128_TO_STRING(machine));
                if (local) {
                        if (!sd_json_variant_is_object(local))
                                return -EBADMSG;
                        id = sd_json_variant_by_key(local, "uid");
                        if (id)
                                v = id;
                }
        }

        if (!sd_json_variant_is_unsigned(v) || sd_json_variant_type(v) == SD_JSON_VARIANT_REAL ||
            sd_json_variant_unsigned(v) != uid)
                return -EACCES;
        return 0;
}

static int owner_lookup(sd_bus *bus, uid_t uid, const uint8_t *registered, uint8_t ret[32]) {
        sd_json_variant *record = NULL, *uuid;
        char owner[258];
        uint64_t queued;
        int r;

        r = home_record(bus, uid, &record);
        if (r < 0)
                return r;
        /* Do not pass a session change queued during the home lookup. */
        if (sd_bus_get_n_queued_read(bus, &queued) < 0 || queued) {
                r = -EAGAIN;
                goto finish;
        }

        uuid = record ? sd_json_variant_by_key(record, "uuid") : NULL;
        if (uuid) {
                sd_id128_t id;

                if (!sd_json_variant_is_string(uuid) ||
                    sd_id128_from_string(sd_json_variant_string(uuid), &id) < 0 || sd_id128_is_null(id)) {
                        r = -EACCES;
                        goto finish;
                }
                owner[0] = 'H';
                memcpy(owner + 1, id.bytes, sizeof id.bytes);
                if (EVP_Digest(owner, 1 + sizeof id.bytes, ret, NULL, EVP_sha256(), NULL) != 1) {
                        r = -EIO;
                        goto finish;
                }
                /* A UUID added after enrollment does not replace a name binding. */
                if (!registered || memcmp(registered, ret, 32) == 0) {
                        r = 0;
                        goto finish;
                }
        }

        owner[0] = record ? 'N' : 'U';
        r = user_name(uid, owner + 1, sizeof owner - 1);
        if (r < 0)
                goto finish;
        if (record) {
                r = home_check_name(record, uid, owner + 1);
                if (r < 0)
                        goto finish;
        }
        r = EVP_Digest(owner, strlen(owner), ret, NULL, EVP_sha256(), NULL) == 1 ? 0 : -EIO;
finish:
        sd_json_variant_unref(record);
        return r;
}

static int new_generation(uint64_t previous, uint64_t *ret) {
        do {
                if (getentropy(ret, sizeof *ret) < 0)
                        return -errno;
        } while (!*ret || *ret == previous);
        return 0;
}

static int enroll(Account *a, const TpmKey *check) {
        Registration *entry = (Registration*) a;
        int r;

        if (!a->empty || a->store)
                return -EEXIST;
        r = store_identity_enroll(a->root, a->uid, &entry->identity, entry->present, check, &a->store);
        if (r < 0)
                return r;
        entry->present = true;
        entry->identity.empty = a->empty = false;
        return 0;
}

static int reset(Account *a) {
        Registration *entry = (Registration*) a;
        int r;

        r = store_identity_reset(a->root, a->uid, &entry->identity, a->next_generation);
        if (r < 0)
                return r;
        entry->identity.empty = a->empty = true;
        entry->identity.generation = a->next_generation;
        return 0;
}

void registry_release(Account *account) {
        if (!account)
                return;
        store_free(account->store);
        free(account);
}

int registry_acquire(StoreRoot *root, sd_bus *bus, uid_t uid, bool passive, Account **ret) {
        uint8_t owner[32];
        Registration *entry;
        int r;

        if (uid == (uid_t) -1)
                return -EINVAL;
        entry = calloc(1, sizeof *entry);
        if (!entry)
                return -ENOMEM;
        Account *a = &entry->account;
        *a = (Account) {
                .uid = uid, .root = root, .managed = true,
                .enroll = passive ? NULL : enroll, .reset = passive ? NULL : reset,
        };

        r = store_identity_read(root, uid, &entry->identity);
        if (r < 0 && r != -ENODATA)
                goto fail;
        entry->present = r >= 0;
        r = owner_lookup(bus, uid, entry->present ? entry->identity.owner : NULL, owner);
        if (r < 0)
                goto fail;
        if (!entry->present) {
                memcpy(entry->identity.owner, owner, sizeof owner);
                entry->identity.empty = true;
                r = new_generation(0, &entry->identity.generation);
                if (r < 0)
                        goto fail;
        } else if (memcmp(owner, entry->identity.owner, sizeof owner)) {
                r = -EACCES;
                goto fail;
        }

        a->generation = entry->identity.generation;
        a->empty = entry->identity.empty;
        if (!a->empty) {
                if (!passive) {
                        r = new_generation(a->generation, &a->next_generation);
                        if (r < 0)
                                goto fail;
                }
                r = store_identity_open(root, uid, &entry->identity, passive, &a->store);
                if (r < 0 && r != -ENOENT && r != -EBADMSG && r != -ENOKEY)
                        goto fail;
        }
        *ret = a;
        return 0;
fail:
        registry_release(a);
        return r;
}

int registry_verify(sd_bus *bus, Account *account) {
        Registration *entry = (Registration*) account;
        StoreIdentity current;
        uint8_t owner[32];
        int r;

        r = owner_lookup(bus, account->uid, entry->present ? entry->identity.owner : NULL, owner);
        if (r < 0)
                return r;
        if (memcmp(owner, entry->identity.owner, sizeof owner))
                return -EACCES;
        r = store_identity_read(account->root, account->uid, &current);
        if (!entry->present)
                return r == -ENODATA ? 0 : r < 0 ? r : -ESTALE;
        if (r < 0)
                return r;
        if (current.generation != account->generation || current.empty != account->empty ||
            memcmp(owner, current.owner, sizeof owner))
                return -ESTALE;
        return 0;
}

int registry_retire(int dir_fd, uid_t uid) {
        return store_identity_retire(dir_fd, uid);
}
