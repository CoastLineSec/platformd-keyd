/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

void test_permissions(TpmDevice *device, const TpmKey *check, const TpmKey *key, const char *pin, const char *test_root);
