/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

#include <systemd/sd-bus.h>

#define TEST_STORE_CHANGE_STEPS 18U

void test_store_interrupt_change(size_t step);
void test_store_interrupt_registry(size_t step, bool reset, bool replace);
void test_coerce_wrong_class(void);
void test_store_uncertain_rename(void);
int test_credential_new(void);
sd_bus *test_registry_bus(int *peer);
void test_registry_user(const char *name);
void test_registry(const TpmKey *check, const TpmKey *key, const char *test_root);
void test_store(const TpmKey *check, const TpmKey *key, const char *pin, const char *test_root);
