/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "keyd.h"
#include "key-interface.h"
#include "broker.h"
#include "key-label.h"
#include "maintenance.h"

#include <stdio.h>

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>

#define KEY_ERROR(x) "io.platformd.Key." x
#define MAINTENANCE "io.platformd.Key.Maintenance."
#define USEC_PER_SEC UINT64_C(1000000)
#define INTERACTIONS_MAX 8U

static const char *const methods[] = {
        [ACTION_SIGN]   = "Sign",
        [ACTION_CREATE] = "CreateKey",
        [ACTION_STATE]  = "GetState",
        [ACTION_ENROLL] = "Enroll",
        [ACTION_CHANGE] = "ChangePIN",
        [ACTION_LIST]   = "ListKeys",
        [ACTION_REMOVE] = "RemoveKey",
        [ACTION_RESET]  = "Reset",
};

struct Request {
        Manager *manager;
        Request *next;
        Store *store;
        Account *account, *acquired;
        StoreChange *change;
        TpmKey *keys;
        size_t position;
        bool probe, awaiting_display, awaiting_prompt, approved;
        uint64_t deadline;
        sd_event_source *defer;
        sd_varlink *link;
        sd_event_source *timer, *input, *peer, *hangup;
        int fd;
        Operation operation;
        uint8_t commitment[32];
};

static uint64_t boottime_now(void) {
        struct timespec ts;

        if (clock_gettime(CLOCK_BOOTTIME, &ts) < 0)
                return UINT64_MAX;
        return (uint64_t) ts.tv_sec * USEC_PER_SEC + ts.tv_nsec / 1000;
}

static bool hash_field(EVP_MD_CTX *ctx, const void *p, size_t size) {
        uint32_t n = htobe32(size);

        return EVP_DigestUpdate(ctx, &n, sizeof n) == 1 && EVP_DigestUpdate(ctx, p, size) == 1;
}

static bool hash_integer(EVP_MD_CTX *ctx, uint64_t value) {
        uint64_t n = htobe64(value);

        return hash_field(ctx, &n, sizeof n);
}

int operation_hash(const Operation *o, uint8_t ret[32]) {
        static const char domain[] = "io.platformd.Key.Approval.v4";
        const char *method = methods[o->action];
        EVP_MD_CTX *ctx;
        bool ok;

        ctx = EVP_MD_CTX_new();
        if (!ctx)
                return -ENOMEM;

        ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
             hash_field(ctx, domain, sizeof domain - 1) &&
             hash_field(ctx, method, strlen(method)) &&
             hash_field(ctx, o->nonce, sizeof o->nonce) &&
             hash_integer(ctx, o->account) &&
             hash_integer(ctx, o->next_generation) &&
             hash_integer(ctx, o->state) &&
             hash_integer(ctx, o->damaged) &&
             hash_integer(ctx, o->n_keys) &&
             hash_field(ctx, "native", 6) &&
             hash_field(ctx, o->id, sizeof o->id) &&
             hash_field(ctx, o->name.name, o->name.size) &&
             hash_integer(ctx, o->uid) &&
             hash_field(ctx, o->user_name, strlen(o->user_name)) &&
             hash_integer(ctx, o->pid) &&
             hash_field(ctx, o->connection, sizeof o->connection) &&
             hash_integer(ctx, o->session) &&
             hash_integer(ctx, o->generation) &&
             hash_field(ctx, "ES256", 5) &&
             hash_field(ctx, "tpm-pin", 7) &&
             hash_field(ctx, o->digest, sizeof o->digest) &&
             hash_integer(ctx, o->size) &&
             hash_field(ctx, o->data_hash, sizeof o->data_hash) &&
             hash_field(ctx, o->fingerprint, sizeof o->fingerprint) &&
             hash_field(ctx, o->label, strlen(o->label)) &&
             hash_integer(ctx, o->deadline) &&
             EVP_DigestFinal_ex(ctx, ret, NULL) == 1;
        EVP_MD_CTX_free(ctx);
        return ok ? 0 : -EIO;
}

static bool session_eligible(const Session *s, uid_t uid) {
        return s->uid == uid && s->id != 0 && s->local && s->active && s->unlocked && s->user;
}

int manager_select_session(Manager *m, pid_t pid, uid_t uid, Session *ret) {
        const Session *sessions, *found = NULL;
        size_t n;
        int r;

        r = m->lookup(pid, ret, m->userdata);
        if (r >= 0)
                return session_eligible(ret, uid) ? 0 : -EACCES;
        if (r != -ENODATA)
                return r;

        r = m->enumerate(uid, &sessions, &n, m->userdata);
        if (r < 0)
                return r;
        for (size_t i = 0; i < n; i++)
                if (session_eligible(sessions + i, uid)) {
                        if (found)
                                return -ENOTUNIQ;
                        found = sessions + i;
                }
        if (!found)
                return -ENODATA;
        *ret = *found;
        return 0;
}

static void request_free(Request *q) {
        Manager *m = q->manager;

        for (Request **p = &m->pending; *p; p = &(*p)->next)
                if (*p == q) {
                        *p = q->next;
                        break;
                }
        if (m->active == q) {
                m->active = NULL;
                /* The worker may not have closed its copy of the prompt socket yet. */
                if (m->broker && q->fd >= 0)
                        (void) shutdown(q->fd, SHUT_RDWR);
                tpm_worker_cancel(m->worker);
        }
        sd_event_source_unref(q->defer);
        store_change_free(q->change);
        free(q->keys);
        if (q->acquired)
                m->release(q->acquired);
        sd_event_source_unref(q->timer);
        sd_event_source_unref(q->input);
        sd_event_source_unref(q->peer);
        sd_event_source_unref(q->hangup);
        if (q->fd >= 0)
                close(q->fd);
        sd_varlink_unref(q->link);
        free(q);
}

static int reply_error(sd_varlink *link, const char *error) {
        sd_varlink_server *server = sd_varlink_get_server(link);
        Manager *m = sd_varlink_server_get_userdata(server);

        if (server == m->maintenance) {
                char name[96];

                snprintf(name, sizeof name, MAINTENANCE "%s", error + strlen(KEY_ERROR("")));
                return sd_varlink_error(link, name, NULL);
        }
        return sd_varlink_error(link, error, NULL);
}

static void report_result(Request *q, unsigned result) {
        if (q->manager->broker && q->approved) {
                (void) broker_result(q->fd, &q->operation, q->commitment, result);
                q->approved = false;
        }
}

static int request_fail(Request *q, const char *error) {
        sd_varlink *link = sd_varlink_ref(q->link);
        bool probe = q->probe;
        int r;

        if (strcmp(error, KEY_ERROR("Cancelled")) != 0 && strcmp(error, KEY_ERROR("TimedOut")) != 0)
                report_result(q, PROMPT_FAILED);
        request_free(q);
        if (probe)
                r = sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_STRING("state",
                                       strcmp(error, KEY_ERROR("Cancelled")) == 0 ? "unavailable" : "unknown"));
        else
                r = reply_error(link, error);
        sd_varlink_unref(link);
        return r;
}

static const char *request_live(Request *q) {
        struct pollfd fds[] = {
                { .fd = sd_varlink_get_fd(q->link), .events = POLLRDHUP },
                { .fd = sd_varlink_get_peer_pidfd(q->link), .events = POLLIN },
        };

        if (boottime_now() >= q->deadline)
                return KEY_ERROR("TimedOut");
        if (q->manager->broker && q->approved) {
                struct pollfd p = { .fd = q->fd, .events = POLLIN | POLLRDHUP };

                if (poll(&p, 1, 0) != 0)
                        return KEY_ERROR("Cancelled");
        }
        if (fds[0].fd < 0 || fds[1].fd < 0 || poll(fds, 2, 0) != 0)
                return KEY_ERROR("Cancelled");
        return NULL;
}

static const char *store_error(int r) {
        if (r == -EUCLEAN)
                return KEY_ERROR("StorageUncertain");
        if (r == -EACCES)
                return KEY_ERROR("Denied");
        if (r == -ENOKEY)
                return KEY_ERROR("KeyUnavailable");
        return KEY_ERROR("NotReady");
}

static const char *maintenance_error(int r) {
        if (r == -EEXIST)
                return KEY_ERROR("AlreadyEnrolled");
        if (r == -ENODATA)
                return KEY_ERROR("NotEnrolled");
        return store_error(r);
}

static Store *account_get(Manager *m, uid_t uid, uint64_t *generation) {
        if (m->manage) {
                Account *a = m->manage(uid, m->userdata);

                if (!a || a->uid != uid)
                        return NULL;
                *generation = a->generation;
                return a->store;
        }
        return m->account(uid, generation, m->userdata);
}

static const char *request_check(Request *q, TpmKey *ret_key) {
        Manager *m = q->manager;
        const Operation *o = &q->operation;
        Session session;
        uint64_t generation;
        uint8_t hash[32];
        int r;

        if (operation_hash(o, hash) < 0)
                return KEY_ERROR("NotReady");
        if (memcmp(hash, q->commitment, sizeof hash) != 0)
                return KEY_ERROR("Denied");
        if (q->acquired) {
                r = m->verify(q->acquired, m->userdata);
                if (r < 0)
                        return store_error(r);
        }
        if (manager_select_session(m, o->pid, o->uid, &session) < 0 ||
            session.id != o->session || session.generation != o->generation ||
            (m->broker && !broker_available(m, &session)))
                return KEY_ERROR("Denied");
        if (q->account) {
                if ((!q->acquired && m->manage(o->uid, m->userdata) != q->account) || q->account->store != q->store)
                        return KEY_ERROR("Denied");
                r = maintenance_verify(q->account, o);
                return r < 0 ? maintenance_error(r) : request_live(q);
        }
        if (q->acquired)
                generation = q->acquired->generation;
        else if (account_get(m, o->uid, &generation) != q->store)
                return KEY_ERROR("KeyUnavailable");
        if (generation != o->account || !store_matches(q->store, o->uid, generation))
                return KEY_ERROR("KeyUnavailable");
        if (o->action == ACTION_CREATE) {
                r = store_current(q->store);
                if (r < 0)
                        return store_error(r);
        } else {
                char label[sizeof o->label];

                r = store_get(q->store, o->id, ret_key, label);
                if (r < 0)
                        return store_error(r);
                if (o->name.size != ret_key->name.size ||
                    memcmp(o->name.name, ret_key->name.name, o->name.size) != 0 ||
                    strcmp(label, o->label) != 0)
                        return KEY_ERROR("KeyUnavailable");
        }
        return request_live(q);
}

static int stage_change(sd_event_source *source, void *userdata) {
        Request *q = userdata;
        const char *error;
        int r;

        error = request_check(q, NULL);
        if (error)
                return request_fail(q, error);
        if (q->position <= q->operation.n_keys) {
                r = store_change_add(q->change, q->keys + q->position);
                if (r == -ENOKEY && q->position > 0)
                        return request_fail(q, KEY_ERROR("DamagedKey"));
                if (r >= 0) {
                        q->position++;
                        r = sd_event_source_set_enabled(source, SD_EVENT_ONESHOT);
                }
                if (r >= 0)
                        return 0;
        } else {
                r = store_change_prepare(q->change);
                if (r < 0)
                        return request_fail(q, r == -ENOKEY ? KEY_ERROR("NotReady") : store_error(r));

                /* The request may have expired while synchronizing the new manifest. */
                error = request_check(q, NULL);
                if (error)
                        return request_fail(q, error);
                r = store_change_commit(q->change);
                if (r >= 0) {
                        error = request_live(q);
                        if (error)
                                return request_fail(q, error);
                        report_result(q, PROMPT_SUCCESS);
                        (void) sd_varlink_reply(q->link, NULL);
                        request_free(q);
                        return 0;
                }
        }
        return request_fail(q, store_error(r));
}

static const char *worker_error(Action action, int r) {
        if (r >= 0)
                return NULL;
        if (r == -EACCES)
                return KEY_ERROR("Denied");
        if (action == ACTION_ENROLL || action == ACTION_CHANGE) {
                if (r == -ENXIO || r == -EXDEV)
                        return KEY_ERROR("ParentUnavailable");
                if (r == -ENOLCK)
                        return KEY_ERROR("LockedOut");
                if (r == -EOPNOTSUPP)
                        return KEY_ERROR("UnsuitableTPM");
        }
        if (action == ACTION_SIGN && r == -ENOKEY)
                return KEY_ERROR("KeyUnavailable");
        return KEY_ERROR("NotReady");
}

static void on_worker_done(const TpmResult *result, void *userdata) {
        Manager *m = userdata;
        Request *q = m->active;
        const Operation *o;
        TpmKey key = {};
        const char *error;

        /* A cancelled request releases its slot only after the worker has exited. */
        m->worker = NULL;
        m->active = NULL;
        if (!q) {
                free(m->changing);
                m->changing = NULL;
                return;
        }

        q->keys = m->changing;
        m->changing = NULL;
        o = &q->operation;
        error = request_check(q, &key);
        explicit_bzero(&key, sizeof key);
        if (!error) {
                error = worker_error(o->action, result->error);
                if (result->error == -EACCES)
                        report_result(q, PROMPT_INCORRECT);
                else if (result->error == -ENOLCK)
                        report_result(q, PROMPT_LOCKED);
        }
        if (!error && o->action == ACTION_CHANGE) {
                int r = store_change_begin(q->store, &q->change);

                if (r >= 0)
                        r = sd_event_add_defer(sd_varlink_server_get_event(m->maintenance), &q->defer, stage_change, q);
                if (r >= 0)
                        return;
                error = store_error(r);
        }
        if (!error && o->action == ACTION_ENROLL) {
                Account *a = q->account;
                int r = a->managed ? a->enroll(a, &result->key) :
                                     store_account_open(a->root, o->uid, o->account, &result->key, &a->store);

                error = r < 0 ? maintenance_error(r) : request_live(q);
        }
        if (!error && o->action == ACTION_CREATE) {
                int r = store_put(q->store, o->id, &result->key, o->label);
                if (r < 0)
                        error = store_error(r);
                else
                        error = request_check(q, NULL);
        }
        if (error) {
                (void) request_fail(q, error);
                return;
        }

        report_result(q, PROMPT_SUCCESS);
        if (o->action == ACTION_ENROLL)
                (void) sd_varlink_reply(q->link, NULL);
        else if (o->action == ACTION_CREATE)
                (void) sd_varlink_replybo(q->link,
                                          SD_JSON_BUILD_PAIR_BASE64("keyId", o->id, sizeof o->id),
                                          SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                          SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"),
                                          SD_JSON_BUILD_PAIR_BASE64("publicKey", result->key.der, result->key.der_size));
        else
                (void) sd_varlink_replybo(q->link, SD_JSON_BUILD_PAIR_BASE64("signature", result->signature, result->size));
        request_free(q);
}

static int dispatch(Request *q, const Decision *decision) {
        Manager *m = q->manager;
        const Operation *o = &q->operation;
        sd_event *event = sd_varlink_server_get_event(m->server);
        uint64_t approved = boottime_now();
        TpmKey key = {};
        const char *error;
        int r;

        q->approved = true;
        if (!m->broker) {
                q->input = sd_event_source_unref(q->input);
                close(q->fd);
                q->fd = -1;
        }
        error = request_check(q, &key);
        if (!error && q->account && o->action != ACTION_ENROLL && o->action != ACTION_CHANGE) {
                r = maintenance_reply(q->link, q->account, o);
                if (r < 0)
                        return request_fail(q, maintenance_error(r));
                report_result(q, PROMPT_SUCCESS);
                request_free(q);
                return 1;
        }
        if (!error && m->worker)
                error = KEY_ERROR("Busy");
        if (!error && o->action == ACTION_CHANGE) {
                /* The commitment retains the approval deadline. */
                q->deadline = approved + 600 * USEC_PER_SEC;
                if ((m->broker && broker_result(q->fd, o, q->commitment, PROMPT_PROCESSING) < 0) ||
                    sd_event_source_set_time(q->timer, q->deadline) < 0)
                        error = KEY_ERROR("NotReady");
        }
        if (!error) {
                if (o->action == ACTION_ENROLL)
                        r = tpm_enroll_start(event, m->device, decision->new_pin, on_worker_done, m, &m->worker);
                else if (o->action == ACTION_CHANGE) {
                        r = tpm_change_start(event, m->device, q->keys, o->n_keys + 1, decision->pin,
                                             decision->new_pin, on_worker_done, m, &m->worker);
                        if (r >= 0) {
                                m->changing = q->keys;
                                q->keys = NULL;
                        }
                } else
                        r = tpm_worker_start(event, m->device, o->action == ACTION_CREATE ? store_check(q->store) : &key,
                                             decision->pin, o->action == ACTION_CREATE ? NULL : o->digest,
                                             on_worker_done, m, &m->worker);
                if (r < 0)
                        error = KEY_ERROR("NotReady");
                else
                        m->active = q;
        }

        explicit_bzero(&key, sizeof key);
        return error ? request_fail(q, error) : 1;
}

static bool pin_field_valid(const char pin[33], bool required) {
        size_t n = strnlen(pin, 33);

        return n < 33 && (required ? tpm_pin_valid(pin) : n == 0) &&
               memcmp(pin + n, (char[33]) {}, 33 - n) == 0;
}

static int on_input(sd_event_source *s, int fd, uint32_t events, void *userdata) {
        Request *q = userdata;
        Action action = q->operation.action;
        PromptDecision reply = {};
        Decision *d = &reply.decision;
        int r;

        if (q->awaiting_display) {
                int next = broker_connect(q->manager, &q->operation, fd, q->commitment);

                if (next < 0)
                        return request_fail(q, KEY_ERROR("NotReady"));
                if (sd_event_source_set_io_fd(s, next) < 0) {
                        close(next);
                        return request_fail(q, KEY_ERROR("NotReady"));
                }
                close(fd);
                q->fd = next;
                q->awaiting_display = false;
                q->awaiting_prompt = true;
                return 0;
        }
        if (q->awaiting_prompt) {
                if (!broker_ready(q->manager, fd))
                        return request_fail(q, KEY_ERROR("NotReady"));
                q->awaiting_prompt = false;
                return 0;
        }
        if (q->approved || !(events & EPOLLIN) || mlock(&reply, sizeof reply) < 0) {
                (void) request_fail(q, KEY_ERROR("Cancelled"));
                return 0;
        }

        if (q->manager->broker)
                r = broker_receive(q->manager, fd, &q->operation, q->commitment, &reply);
        else
                r = recv(fd, d, sizeof *d, MSG_TRUNC | MSG_DONTWAIT) == sizeof *d ? 0 : -EBADMSG;
        if (r < 0 || d->approve != 1 || memcmp(d->commitment, q->commitment, sizeof d->commitment) != 0 ||
            !pin_field_valid(d->pin, action == ACTION_CREATE || action == ACTION_SIGN || action == ACTION_CHANGE) ||
            !pin_field_valid(d->new_pin, action == ACTION_ENROLL || action == ACTION_CHANGE))
                r = request_fail(q, KEY_ERROR("Cancelled"));
        else
                r = dispatch(q, d);

        explicit_bzero(&reply, sizeof reply);
        munlock(&reply, sizeof reply);
        return r < 0 ? 0 : r;
}

static int on_timeout(sd_event_source *s, uint64_t usec, void *userdata) {
        (void) request_fail(userdata, KEY_ERROR("TimedOut"));
        return 0;
}

static int on_exit_peer(sd_event_source *s, int fd, uint32_t events, void *userdata) {
        (void) request_fail(userdata, KEY_ERROR("Cancelled"));
        return 0;
}

static void on_disconnect(sd_varlink_server *server, sd_varlink *link, void *userdata) {
        Manager *m = sd_varlink_server_get_userdata(server);

        for (Request *q = m->pending; q; q = q->next)
                if (q->link == link) {
                        request_free(q);
                        break;
                }
}

static int request_present(Request *q) {
        Manager *m = q->manager;
        sd_event *event = sd_varlink_server_get_event(m->server);
        int r;

        q->awaiting_display = m->broker != NULL;
        q->fd = m->broker ? broker_request(m, &q->operation) : m->present(&q->operation, m->userdata);
        if (q->fd < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        r = sd_event_add_io(event, &q->input, q->fd, EPOLLIN | EPOLLRDHUP, on_input, q);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        return 1;
}

static void on_checked(const TpmResult *result, void *userdata) {
        Manager *m = userdata;
        Request *q = m->active;
        const char *error;

        m->worker = NULL;
        m->active = NULL;
        if (!q)
                return;

        error = request_check(q, NULL);
        if (!error)
                error = worker_error(q->operation.action, result->error);
        if (error)
                (void) request_fail(q, error);
        else
                (void) request_present(q);
}

static int check_protection(Request *q) {
        Manager *m = q->manager;
        int r;

        if (m->worker)
                return request_fail(q, KEY_ERROR("Busy"));
        r = tpm_check_start(sd_varlink_server_get_event(m->maintenance), m->device, on_checked, m, &m->worker);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        m->active = q;
        return 1;
}

static int prepare_change(sd_event_source *source, void *userdata) {
        Request *q = userdata;
        const char *error;
        uint8_t id[32];
        char label[97];
        int r;

        error = request_check(q, NULL);
        if (error)
                return request_fail(q, error);
        if (q->position == q->operation.n_keys) {
                q->defer = sd_event_source_unref(q->defer);
                q->position = 0;
                return check_protection(q);
        }

        r = store_entry(q->store, q->position, id, q->keys + q->position + 1, label);
        if (r == -ENOKEY || (r >= 0 && !label_is_valid(label)))
                return request_fail(q, KEY_ERROR("DamagedKey"));
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));

        q->position++;
        r = sd_event_source_set_enabled(source, SD_EVENT_ONESHOT);
        return r < 0 ? request_fail(q, KEY_ERROR("NotReady")) : 0;
}

static const char *resolve_account(Request *q, Operation *o) {
        Manager *m = q->manager;
        Account *account = NULL, *acquired = NULL;
        Store *store;
        int r;

        if (m->acquire) {
                r = m->acquire(o->uid, false, &acquired, m->userdata);
                if (r < 0)
                        return store_error(r);
                q->acquired = acquired;
        }
        if (o->action >= ACTION_STATE) {
                account = acquired ?: m->manage(o->uid, m->userdata);
                r = maintenance_prepare(account, o);
                if (r < 0)
                        return maintenance_error(r);
                store = account->store;
        } else {
                if (acquired) {
                        o->account = acquired->generation;
                        store = acquired->store;
                } else
                        store = account_get(m, o->uid, &o->account);
                if (!store_matches(store, o->uid, o->account))
                        return o->action == ACTION_CREATE ? KEY_ERROR("NotReady") : KEY_ERROR("KeyUnavailable");
                if (o->action == ACTION_CREATE) {
                        r = store_can_create(store);
                        if (r < 0)
                                return store_error(r);
                } else {
                        TpmKey key = {};

                        r = store_get(store, o->id, &key, o->label);
                        o->name = key.name;
                        if (r >= 0 && EVP_Digest(key.der, key.der_size, o->fingerprint, NULL, EVP_sha256(), NULL) != 1)
                                r = -EIO;
                        explicit_bzero(&key, sizeof key);
                        if (r < 0)
                                return store_error(r);
                        if (!label_is_valid(o->label))
                                return KEY_ERROR("KeyUnavailable");
                }
        }

        q->store = store;
        q->account = account;
        return NULL;
}

static bool presenter_available(Manager *m, const Session *s) {
        if (m->broker)
                return broker_available(m, s);
        return m->present && (!m->available || m->available(s, m->userdata));
}

static int request_start(Manager *m, sd_varlink *link, Operation *o) {
        sd_event *event = sd_varlink_server_get_event(m->server);
        uint64_t now = boottime_now();
        Session session;
        Request *q;
        const char *error;
        unsigned n = 0;
        int pidfd, fd, r;

        pidfd = sd_varlink_get_peer_pidfd(link);
        if (pidfd < 0 || sd_varlink_get_peer_pid(link, &o->pid) < 0 ||
            sd_varlink_get_peer_uid(link, &o->uid) < 0 ||
            manager_select_session(m, o->pid, o->uid, &session) < 0)
                return reply_error(link, KEY_ERROR("Denied"));

        for (Request *p = m->pending; p; p = p->next) {
                if (p->operation.uid == o->uid)
                        return reply_error(link, KEY_ERROR("Busy"));
                n++;
        }
        if (n >= INTERACTIONS_MAX || m->worker)
                return reply_error(link, KEY_ERROR("Busy"));
        if (!m->device && (o->action == ACTION_CREATE || o->action == ACTION_SIGN ||
                           o->action == ACTION_ENROLL || o->action == ACTION_CHANGE))
                return reply_error(link, KEY_ERROR("NotReady"));

        if (!presenter_available(m, &session))
                return reply_error(link, KEY_ERROR("NotReady"));

        if (now == UINT64_MAX ||
            getrandom(o->nonce, sizeof o->nonce, 0) != sizeof o->nonce ||
            getrandom(o->connection, sizeof o->connection, 0) != sizeof o->connection)
                return reply_error(link, KEY_ERROR("NotReady"));

        o->session = session.id;
        o->generation = session.generation;
        o->deadline = now + m->timeout_usec;

        q = calloc(1, sizeof *q);
        if (!q)
                return reply_error(link, KEY_ERROR("NotReady"));
        *q = (Request) {
                .manager = m,
                .link = sd_varlink_ref(link),
                .fd = -1,
                .operation = *o,
                .deadline = o->deadline,
                .next = m->pending,
        };
        m->pending = q;
        error = resolve_account(q, &q->operation);
        if (error)
                return request_fail(q, error);
        o = &q->operation;
        if (m->broker) {
                struct passwd *pw = getpwuid(o->uid);

                if (!pw || pw->pw_uid != o->uid || !label_is_valid(pw->pw_name))
                        return request_fail(q, KEY_ERROR("NotReady"));
                strcpy(o->user_name, pw->pw_name);
        }
        if (operation_hash(o, q->commitment) < 0)
                return request_fail(q, KEY_ERROR("NotReady"));

        r = sd_event_add_io(event, &q->peer, pidfd, EPOLLIN, on_exit_peer, q);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        r = sd_event_add_time(event, &q->timer, CLOCK_BOOTTIME, o->deadline, 1, on_timeout, q);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        fd = fcntl(sd_varlink_get_fd(link), F_DUPFD_CLOEXEC, 3);
        if (fd < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        r = sd_event_add_io(event, &q->hangup, fd, EPOLLRDHUP, on_exit_peer, q);
        if (r < 0 || sd_event_source_set_io_fd_own(q->hangup, true) < 0) {
                close(fd);
                return request_fail(q, KEY_ERROR("NotReady"));
        }

        error = request_live(q);
        if (error)
                return request_fail(q, error);
        if (o->action == ACTION_ENROLL)
                return check_protection(q);
        if (o->action != ACTION_CHANGE)
                return request_present(q);

        q->keys = calloc(o->n_keys + 1, sizeof(TpmKey));
        if (!q->keys)
                return request_fail(q, KEY_ERROR("NotReady"));
        q->keys[0] = *store_check(q->store);
        r = sd_event_add_defer(event, &q->defer, prepare_change, q);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        return 1;
}

static const char *string_field(sd_json_variant *v, const char *name) {
        sd_json_variant *value = sd_json_variant_by_key(v, name);

        return sd_json_variant_is_string(value) ? sd_json_variant_string(value) : NULL;
}

static int reply_state(sd_varlink *link, const char *state) {
        return sd_varlink_replybo(link, SD_JSON_BUILD_PAIR_STRING("state", state));
}

static const char *probe_account(Request *q, const TpmResult *result) {
        Manager *m = q->manager;
        Operation *o = &q->operation;
        Session session;
        Store *store;
        const TpmKey *check;
        uint64_t generation;
        int r;

        if (manager_select_session(m, o->pid, o->uid, &session) < 0 || session.id != o->session ||
            session.generation != o->generation || !presenter_available(m, &session))
                return "unavailable";
        if (result->error == -ENOLCK)
                return "unavailable";
        if (result->error == -EOPNOTSUPP || result->error == -EXDEV || result->error == -ENXIO)
                return "setupRequired";
        if (result->error < 0)
                return "unknown";

        if (m->acquire) {
                r = m->acquire(o->uid, true, &q->acquired, m->userdata);
                if (r < 0)
                        return r == -EACCES ? "unavailable" : "unknown";
                store = q->acquired->store;
                generation = q->acquired->generation;
        } else
                store = account_get(m, o->uid, &generation);
        if (!store)
                return "setupRequired";
        if (!store_matches(store, o->uid, generation))
                return "unavailable";
        check = store_check(store);
        if (m->device->policy && (result->key.parent.size != 34 || check->parent.size != 34 ||
                                  memcmp(result->key.parent.name, check->parent.name, 34) != 0))
                return "setupRequired";
        r = o->action == ACTION_CREATE ? store_can_create(store) : store_current(store);
        return r >= 0 ? "ready" : r == -EDQUOT || r == -EBUSY ? "unavailable" : "unknown";
}

static void on_probe(const TpmResult *result, void *userdata) {
        Manager *m = userdata;
        Request *q = m->active;
        const char *state;

        m->active = NULL;
        m->worker = NULL;
        if (!q)
                return;

        state = request_live(q) ? "unknown" : probe_account(q, result);
        (void) reply_state(q->link, request_live(q) ? "unknown" : state);
        request_free(q);
}

static int method_availability(sd_varlink *link, sd_json_variant *v, sd_varlink_method_flags_t flags, void *userdata) {
        Manager *m = sd_varlink_server_get_userdata(sd_varlink_get_server(link));
        const char *op = string_field(v, "operation"), *algorithm = string_field(v, "algorithm"),
                   *protection = string_field(v, "protection");
        uint64_t now = boottime_now(), *until;
        sd_event *event = sd_varlink_server_get_event(m->server);
        Operation o = {};
        Session session;
        unsigned n = 0;
        Request *q;
        int r;

        if (flags || sd_json_variant_elements(v) != 6 || !op || !algorithm || !protection)
                return sd_varlink_error(link, KEY_ERROR("Unsupported"), NULL);
        if ((strcmp(op, "sign") != 0 && strcmp(op, "create") != 0) ||
            strcmp(algorithm, "ES256") != 0 || strcmp(protection, "tpm-pin") != 0 ||
            sd_varlink_get_peer_pidfd(link) < 0 || sd_varlink_get_peer_pid(link, &o.pid) < 0 ||
            sd_varlink_get_peer_uid(link, &o.uid) < 0 || !m->device || m->worker)
                return reply_state(link, "unavailable");
        for (Request *p = m->pending; p; p = p->next) {
                if (p->operation.uid == o.uid)
                        return reply_state(link, "unavailable");
                n++;
        }
        if (n >= INTERACTIONS_MAX)
                return reply_state(link, "unavailable");

        until = m->probe_until + o.uid % 32;
        if (now == UINT64_MAX || now < *until)
                return reply_state(link, "unknown");
        *until = now + 100000;
        if (manager_select_session(m, o.pid, o.uid, &session) < 0 || !presenter_available(m, &session))
                return reply_state(link, "unavailable");
        if (boottime_now() >= now + 250000)
                return reply_state(link, "unknown");

        o.action = strcmp(op, "create") == 0 ? ACTION_CREATE : ACTION_SIGN;
        o.session = session.id;
        o.generation = session.generation;
        q = calloc(1, sizeof *q);
        if (!q)
                return reply_state(link, "unknown");
        *q = (Request) {
                .manager = m, .operation = o, .probe = true, .link = sd_varlink_ref(link),
                .deadline = now + 250000, .fd = -1, .next = m->pending,
        };
        m->pending = q;
        r = sd_event_add_time(event, &q->timer, CLOCK_BOOTTIME, q->deadline, 1, on_timeout, q);
        if (r >= 0)
                r = tpm_check_start(event, m->device, on_probe, m, &m->worker);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        m->active = q;
        return 1;
}

static int method_create(sd_varlink *link, sd_json_variant *v, sd_varlink_method_flags_t flags, void *userdata) {
        const char *algorithm = string_field(v, "algorithm"), *protection = string_field(v, "protection"),
                   *label = string_field(v, "label");
        Operation o = { .action = ACTION_CREATE };

        if (flags || sd_json_variant_elements(v) != 6 || !algorithm || !protection ||
            !label_is_valid(label) ||
            strcmp(algorithm, "ES256") != 0 || strcmp(protection, "tpm-pin") != 0)
                return sd_varlink_error(link, KEY_ERROR("Unsupported"), NULL);

        if (getrandom(o.id, sizeof o.id, 0) != sizeof o.id)
                return sd_varlink_error(link, KEY_ERROR("NotReady"), NULL);
        strcpy(o.label, label);
        return request_start(sd_varlink_server_get_userdata(sd_varlink_get_server(link)), link, &o);
}

static bool decode(sd_json_variant *v, size_t max, void **ret, size_t *ret_size) {
        sd_json_variant *encoded = NULL;
        bool valid;

        if (!sd_json_variant_is_string(v) || strlen(sd_json_variant_string(v)) > (max + 2) / 3 * 4 ||
            sd_json_variant_unbase64(v, ret, ret_size) < 0)
                return false;

        valid = *ret_size <= max && sd_json_variant_new_base64(&encoded, *ret, *ret_size) >= 0 &&
                sd_json_variant_equal(v, encoded);
        sd_json_variant_unref(encoded);
        return valid;
}

static int method_sign(sd_varlink *link, sd_json_variant *v, sd_varlink_method_flags_t flags, void *userdata) {
        static const char domain[] = "io.platformd.Key.Sign.v1";
        Operation o = {};
        void *id = NULL, *data = NULL;
        size_t n, size;
        bool valid;

        valid = !flags && sd_json_variant_elements(v) == 4 &&
                decode(sd_json_variant_by_key(v, "keyId"), sizeof o.id, &id, &n) && n == sizeof o.id &&
                decode(sd_json_variant_by_key(v, "data"), 64 * 1024, &data, &size);
        if (valid) {
                EVP_MD_CTX *ctx = EVP_MD_CTX_new();

                memcpy(o.id, id, sizeof o.id);
                o.size = size;
                valid = EVP_Digest(data, size, o.data_hash, NULL, EVP_sha256(), NULL) == 1 &&
                        ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
                        EVP_DigestUpdate(ctx, domain, sizeof domain) == 1 &&
                        EVP_DigestUpdate(ctx, o.id, sizeof o.id) == 1 &&
                        hash_field(ctx, data, size) &&
                        EVP_DigestFinal_ex(ctx, o.digest, NULL) == 1;
                EVP_MD_CTX_free(ctx);
        }
        free(id);
        free(data);
        if (!valid)
                return sd_varlink_error(link, KEY_ERROR("Unsupported"), NULL);
        return request_start(sd_varlink_server_get_userdata(sd_varlink_get_server(link)), link, &o);
}

static int method_maintenance(sd_varlink *link, sd_json_variant *v, sd_varlink_method_flags_t flags, void *userdata) {
        const char *method;
        Operation o = {};

        if (flags || sd_varlink_get_current_method(link, &method) < 0)
                return reply_error(link, KEY_ERROR("Unsupported"));

        for (Action a = ACTION_STATE; a <= ACTION_RESET; a++)
                if (strcmp(method + strlen(MAINTENANCE), methods[a]) == 0) {
                        o.action = a;
                        break;
                }

        if (o.action == ACTION_REMOVE) {
                void *id = NULL;
                size_t n;

                if (sd_json_variant_elements(v) != 2 ||
                    !decode(sd_json_variant_by_key(v, "keyId"), sizeof o.id, &id, &n) || n != sizeof o.id) {
                        free(id);
                        return reply_error(link, KEY_ERROR("Unsupported"));
                }
                memcpy(o.id, id, sizeof o.id);
                free(id);
        } else if (o.action < ACTION_STATE || sd_json_variant_elements(v) > 0)
                return reply_error(link, KEY_ERROR("Unsupported"));

        return request_start(sd_varlink_server_get_userdata(sd_varlink_get_server(link)), link, &o);
}

static int server_start(Manager *m, sd_event *event, sd_varlink_server **ret) {
        sd_varlink_server *server;
        int r;

        r = sd_varlink_server_new(&server, SD_VARLINK_SERVER_ACCOUNT_UID | SD_VARLINK_SERVER_FD_PASSING_INPUT_STRICT);
        if (r < 0)
                return r;
        sd_varlink_server_set_userdata(server, m);
        r = sd_varlink_server_bind_disconnect(server, on_disconnect);
        if (r >= 0)
                r = sd_varlink_server_set_connections_max(server, 64);
        if (r >= 0)
                r = sd_varlink_server_set_connections_per_uid_max(server, 4);
        if (r >= 0)
                r = sd_varlink_server_attach_event(server, event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0) {
                sd_varlink_server_unref(server);
                return r;
        }
        *ret = server;
        return 0;
}

int manager_start(Manager *m, sd_event *event) {
        int r;

        if (m->server || m->maintenance || m->worker)
                return -EBUSY;
        if ((m->device && !m->device->open) || !m->lookup || !m->enumerate ||
            (!!m->account + !!m->manage + !!m->acquire != 1) ||
            (m->acquire && (!m->verify || !m->release)) ||
            m->timeout_usec == 0 || m->timeout_usec > 60 * USEC_PER_SEC)
                return -EINVAL;

        r = server_start(m, event, &m->server);
        if (r < 0)
                return r;
        r = sd_varlink_server_set_info(m->server, "platformd", "platformd-keyd", PROGRAM_VERSION,
                                       "https://github.com/CoastLineSec/platformd-keyd");
        if (r >= 0)
                r = sd_varlink_idl_parse(KEY_INTERFACE, NULL, NULL, &m->interface);
        if (r >= 0)
                r = sd_varlink_server_add_interface(m->server, m->interface);
        if (r < 0)
                return r;
        r = sd_varlink_server_bind_method_many(m->server,
                                               "io.platformd.Key.GetAvailability", method_availability,
                                               "io.platformd.Key.CreateKey", method_create,
                                               "io.platformd.Key.Sign", method_sign);
        if (r < 0 || !(m->manage || m->acquire))
                return r;

        r = server_start(m, event, &m->maintenance);
        if (r < 0)
                return r;
        return sd_varlink_server_bind_method_many(m->maintenance,
                                                  MAINTENANCE "GetState", method_maintenance,
                                                  MAINTENANCE "Enroll", method_maintenance,
                                                  MAINTENANCE "ChangePIN", method_maintenance,
                                                  MAINTENANCE "ListKeys", method_maintenance,
                                                  MAINTENANCE "RemoveKey", method_maintenance,
                                                  MAINTENANCE "Reset", method_maintenance);
}

void manager_cancel_session(Manager *m, uint64_t id) {
        for (Request *q = m->pending, *next; q; q = next) {
                next = q->next;
                if (!id || q->operation.session == id)
                        (void) request_fail(q, KEY_ERROR("Cancelled"));
        }
}

void manager_invalidate_session(Manager *m, uint64_t id) {
        broker_forget(m, id);
        manager_cancel_session(m, id);
}

void manager_invalidate(Manager *m) {
        manager_invalidate_session(m, 0);
}

int manager_stop(Manager *m) {
        if (m->server) {
                manager_invalidate(m);
                broker_stop(m);
                sd_varlink_server_shutdown(m->server);
                m->server = sd_varlink_server_unref(m->server);
                m->interface = sd_varlink_interface_free(m->interface);
        }

        if (m->maintenance) {
                sd_varlink_server_shutdown(m->maintenance);
                m->maintenance = sd_varlink_server_unref(m->maintenance);
        }
        return m->worker ? -EINPROGRESS : 0;
}
