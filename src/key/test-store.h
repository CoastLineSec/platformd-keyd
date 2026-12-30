/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

void test_coerce_wrong_class(void);
void test_store_uncertain_rename(void);
int test_credential_new(void);
void test_store(const TpmKey *check, const TpmKey *key, const char *pin, const char *test_root);
