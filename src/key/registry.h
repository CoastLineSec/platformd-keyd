/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "keyd.h"

#include <systemd/sd-bus.h>

int registry_acquire(StoreRoot *root, sd_bus *bus, uid_t uid, bool passive, Account **ret);
int registry_verify(sd_bus *bus, Account *account);
void registry_release(Account *account);
int registry_retire(int dir_fd, uid_t uid);
