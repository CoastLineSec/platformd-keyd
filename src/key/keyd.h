/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "tpm.h"

#include <stdbool.h>
#include <sys/types.h>

#include <systemd/sd-event.h>
#include <systemd/sd-varlink.h>

typedef struct Session {
        uid_t uid;
        uint64_t id, generation;
        bool local, active, unlocked, user;
} Session;

typedef struct Operation {
        uid_t uid;
        pid_t pid;
        uint64_t account, session, generation, deadline;
        uint8_t nonce[32], connection[32], id[32], digest[32];
        TPM2B_NAME name;
        char label[97];
        bool create;
} Operation;

typedef struct Decision {
        uint8_t commitment[32];
        uint8_t approve;
        char pin[33];
} Decision;

typedef struct Request Request;

typedef struct Manager {
        sd_varlink_server *server;
        TpmDevice *device;
        uid_t uid;
        uint64_t account, timeout_usec;
        TpmKey check, key;
        uint8_t id[32];
        char label[97];
        Request *pending, *active;
        TpmWorker *worker;

        int (*lookup)(pid_t pid, Session *ret, void *userdata);
        int (*enumerate)(uid_t uid, const Session **ret, size_t *ret_n, void *userdata);
        int (*present)(const Operation *operation, void *userdata);
        void *userdata;
} Manager;

int operation_hash(const Operation *operation, uint8_t ret[32]);
int manager_start(Manager *m, sd_event *event);
void manager_invalidate(Manager *m);
/* On -EINPROGRESS keep the manager and device alive and dispatch the event loop
 * until manager_stop() returns 0. Exit the process if the stop deadline expires. */
__attribute__((warn_unused_result)) int manager_stop(Manager *m);
