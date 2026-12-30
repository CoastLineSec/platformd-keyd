/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "keyd.h"

#include <systemd/sd-bus.h>

typedef struct SessionMonitor SessionMonitor;

int session_monitor_new(sd_event *event, Manager *manager, SessionMonitor **ret);
void session_monitor_free(SessionMonitor *monitor);
sd_bus *session_bus(SessionMonitor *monitor);
int session_lookup(SessionMonitor *monitor, pid_t pid, Session *ret);
int session_enumerate(SessionMonitor *monitor, uid_t uid, const Session **ret, size_t *ret_n);
