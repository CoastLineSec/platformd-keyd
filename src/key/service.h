/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "keyd.h"

#define KEYD_USER "platformd-keyd"
#define KEYD_SOCKET "/run/platformd-keyd/io.platformd.Key"
#define KEYD_MAINTENANCE_SOCKET KEYD_SOCKET ".Maintenance"

int device_open(TpmDevice *device, TSS2_TCTI_CONTEXT **ret);
int policy_read(int fd, TpmPolicy *ret);
int service_store_open(int state_fd, const char *credentials, StoreRoot **ret);
int service_listen(Manager *manager, int application, int maintenance);
int service_run(Manager *manager);
int service_retire(const char *value);
