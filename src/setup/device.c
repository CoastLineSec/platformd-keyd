/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "setup.h"
#include "../key/tpm-device.h"

int setup_open(TSS2_TCTI_CONTEXT **ret) {
        return tpm_device_open(ret);
}
