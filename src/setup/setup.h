/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>
#include <tss2/tss2_tcti.h>

#define DIRECTORY "platformd-keyd"
#define STAGE ".platformd-keyd-setup"
#define ADMISSION "admission"
#define CREDENTIAL "storage-key"
#define LEGACY "credstore.encrypted/platformd-keyd.storage-key"
#ifdef TEST_SETUP
#define STATE "state"
#define CONFIG "."
#define TRANSPORT "test-platformd-keyd"
#else
#define STATE "/var/lib/platformd-keyd"
#define CONFIG "/etc"
#define TRANSPORT "platformd-keyd"
#endif

int setup_open(TSS2_TCTI_CONTEXT **ret);
int setup_reset_lockout(void);
int setup_credential(int fd, bool create);
