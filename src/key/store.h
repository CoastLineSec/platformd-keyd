/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

#include <stdbool.h>

typedef struct Store Store;

int store_open(int dir_fd, int credential_fd, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret);
int store_open_account(Store *store, uid_t uid, uint64_t account, const TpmKey *initial_check, Store **ret);
void store_free(Store *store);

bool store_matches(Store *store, uid_t uid, uint64_t account);
int store_current(Store *store);
const TpmKey *store_check(Store *store);
int store_get(Store *store, const uint8_t id[32], TpmKey *ret, char label[97]);
int store_can_create(Store *store);
int store_put(Store *store, const uint8_t id[32], const TpmKey *key, const char *label);
