/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

#include <stdbool.h>

typedef struct Store Store;
typedef struct StoreRoot StoreRoot;
typedef struct StoreChange StoreChange;

typedef struct StoreIdentity {
        uint64_t generation;
        uint8_t owner[32];
        bool empty;
} StoreIdentity;

int store_identity_read(StoreRoot *root, uid_t uid, StoreIdentity *ret);
int store_identity_open(StoreRoot *root, uid_t uid, const StoreIdentity *identity, bool passive, Store **ret);
int store_identity_enroll(StoreRoot *root, uid_t uid, const StoreIdentity *identity, bool replace_empty,
                          const TpmKey *check, Store **ret);
int store_identity_reset(StoreRoot *root, uid_t uid, const StoreIdentity *identity, uint64_t next_generation);
int store_identity_retire(int dir_fd, uid_t uid);

int store_root_open(int dir_fd, int credential_fd, StoreRoot **ret);
void store_root_unref(StoreRoot *root);
int store_account_stat(StoreRoot *root, uid_t uid, uint8_t ret_digest[32]);
int store_account_open(StoreRoot *root, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret);
int store_reset(StoreRoot *root, uid_t uid);

int store_open(int dir_fd, int credential_fd, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret);
int store_open_account(Store *store, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret);
void store_free(Store *store);

bool store_matches(Store *store, uid_t uid, uint64_t account);
int store_current(Store *store);
const TpmKey *store_check(Store *store);
int store_get(Store *store, const uint8_t id[32], TpmKey *ret, char label[97]);
/* Distinguish an unlisted ID (-ENXIO) from a damaged record (-ENOKEY). */
int store_get_entry(Store *store, const uint8_t id[32], TpmKey *ret, char label[97]);
int store_can_create(Store *store);
int store_put(Store *store, const uint8_t id[32], const TpmKey *key, const char *label);
int store_snapshot(Store *store, uint8_t ret_digest[32], size_t *ret_n_keys);
/* On -ENOKEY, ret_id still identifies the entry in the manifest. */
int store_entry(Store *store, size_t index, uint8_t ret_id[32], TpmKey *ret, char label[97]);
int store_remove(Store *store, const uint8_t id[32]);

/* Keep the account open until store_change_free(). Supply the check object first,
 * then one replacement per signing key in manifest order. */
int store_change_begin(Store *store, StoreChange **ret);
int store_change_add(StoreChange *change, const TpmKey *key);
int store_change_prepare(StoreChange *change);
int store_change_commit(StoreChange *change);
void store_change_free(StoreChange *change);
