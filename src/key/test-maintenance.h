/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "test-tpm.h"

void test_fail_record_read(int error);

void test_maintenance(TestTpm *tpm, const char *pin, const char *test_root, bool large);
