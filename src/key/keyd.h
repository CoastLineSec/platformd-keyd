/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "store.h"
#include "tpm.h"

#include <stdbool.h>
#include <sys/types.h>

#include <systemd/sd-event.h>
#include <systemd/sd-varlink.h>
#include <systemd/sd-varlink-idl.h>

typedef struct Session {
        uid_t uid;
        uint64_t id, generation;
        bool local, active, unlocked, user;
} Session;

typedef enum Action {
        ACTION_SIGN,
        ACTION_CREATE,
        ACTION_STATE,
        ACTION_ENROLL,
        ACTION_CHANGE,
        ACTION_LIST,
        ACTION_REMOVE,
        ACTION_RESET,
} Action;

typedef enum AccountState {
        ACCOUNT_ABSENT,
        ACCOUNT_ENROLLED,
        ACCOUNT_DAMAGED,
} AccountState;

typedef struct Account {
        uid_t uid;
        uint64_t generation, next_generation;
        StoreRoot *root;
        Store *store;
        bool managed, empty;
        int (*enroll)(struct Account *account, const TpmKey *check);
        int (*reset)(struct Account *account);
} Account;

typedef struct Operation {
        uint64_t size;
        char user_name[97];
        uint8_t data_hash[32], fingerprint[32];
        uid_t uid;
        pid_t pid;
        uint64_t account, session, generation, deadline;
        uint8_t nonce[32], connection[32], id[32], digest[32];
        TPM2B_NAME name;
        char label[97];
        Action action;
        AccountState state;
        bool damaged;
        uint64_t n_keys, next_generation;
} Operation;

typedef struct Decision {
        uint8_t commitment[32];
        uint8_t approve;
        char pin[33], new_pin[33];
} Decision;

typedef struct Request Request;
typedef struct Broker Broker;

typedef struct Manager {
        Broker *broker;
        sd_varlink_interface *interface;
        sd_varlink_server *server, *maintenance;
        TpmDevice *device;
        uint64_t timeout_usec;
        Request *pending, *active;
        TpmWorker *worker;
        TpmKey *changing;

        Account *(*manage)(uid_t uid, void *userdata);
        int (*acquire)(uid_t uid, bool passive, Account **ret, void *userdata);
        int (*verify)(Account *account, void *userdata);
        void (*release)(Account *account);
        Store *(*account)(uid_t uid, uint64_t *ret_generation, void *userdata);
        int (*lookup)(pid_t pid, Session *ret, void *userdata);
        int (*enumerate)(uid_t uid, const Session **ret, size_t *ret_n, void *userdata);
        int (*present)(const Operation *operation, void *userdata);
        bool (*available)(const Session *session, void *userdata);
        uint64_t probe_until[32];
        void *userdata;
} Manager;

int operation_hash(const Operation *operation, uint8_t ret[32]);
int manager_select_session(Manager *m, pid_t pid, uid_t uid, Session *ret);
int manager_start(Manager *m, sd_event *event);
void manager_invalidate(Manager *m);
void manager_cancel_session(Manager *m, uint64_t id);
void manager_invalidate_session(Manager *m, uint64_t id);
/* On -EINPROGRESS keep the manager and device alive and dispatch the event loop
 * until manager_stop() returns 0. Exit the process if the stop deadline expires. */
__attribute__((warn_unused_result)) int manager_stop(Manager *m);
