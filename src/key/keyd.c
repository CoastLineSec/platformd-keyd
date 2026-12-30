/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "keyd.h"

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <utf8proc.h>

#define KEY_ERROR(x) "io.platformd.Key." x
#define USEC_PER_SEC UINT64_C(1000000)
#define INTERACTIONS_MAX 8U

static bool label_is_valid(const char *label);

struct Request {
        Manager *manager;
        Request *next;
        Store *store;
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
        static const char domain[] = "io.platformd.Key.Approval.v1";
        const char *method = o->create ? "CreateKey" : "Sign";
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
             hash_field(ctx, "native", 6) &&
             hash_field(ctx, o->id, sizeof o->id) &&
             hash_field(ctx, o->name.name, o->name.size) &&
             hash_integer(ctx, o->uid) &&
             hash_integer(ctx, o->pid) &&
             hash_field(ctx, o->connection, sizeof o->connection) &&
             hash_integer(ctx, o->session) &&
             hash_integer(ctx, o->generation) &&
             hash_field(ctx, "ES256", 5) &&
             hash_field(ctx, "tpm-pin", 7) &&
             hash_field(ctx, o->digest, sizeof o->digest) &&
             hash_field(ctx, o->label, strlen(o->label)) &&
             hash_integer(ctx, o->deadline) &&
             EVP_DigestFinal_ex(ctx, ret, NULL) == 1;
        EVP_MD_CTX_free(ctx);
        return ok ? 0 : -EIO;
}

static bool session_eligible(const Session *s, uid_t uid) {
        return s->uid == uid && s->id != 0 && s->local && s->active && s->unlocked && s->user;
}

static int select_session(Manager *m, pid_t pid, uid_t uid, Session *ret) {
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
                tpm_worker_cancel(m->worker);
        }
        sd_event_source_unref(q->timer);
        sd_event_source_unref(q->input);
        sd_event_source_unref(q->peer);
        sd_event_source_unref(q->hangup);
        if (q->fd >= 0)
                close(q->fd);
        sd_varlink_unref(q->link);
        free(q);
}

static int request_fail(Request *q, const char *error) {
        sd_varlink *link = sd_varlink_ref(q->link);
        int r;

        request_free(q);
        r = sd_varlink_error(link, error, NULL);
        sd_varlink_unref(link);
        return r;
}

static const char *request_live(Request *q) {
        struct pollfd fds[] = {
                { .fd = sd_varlink_get_fd(q->link), .events = POLLRDHUP },
                { .fd = sd_varlink_get_peer_pidfd(q->link), .events = POLLIN },
        };

        if (boottime_now() >= q->operation.deadline)
                return KEY_ERROR("TimedOut");
        if (fds[0].fd < 0 || fds[1].fd < 0 || poll(fds, 2, 0) != 0)
                return KEY_ERROR("Cancelled");
        return NULL;
}

static const char *store_error(int r) {
        if (r == -EUCLEAN)
                return KEY_ERROR("StorageUncertain");
        if (r == -ENOKEY)
                return KEY_ERROR("KeyUnavailable");
        return KEY_ERROR("NotReady");
}

static const char *request_check(Request *q, TpmKey *ret_key) {
        Manager *m = q->manager;
        const Operation *o = &q->operation;
        Session session;
        uint64_t generation;
        uint8_t hash[32];
        int r;

        if (select_session(m, o->pid, o->uid, &session) < 0 ||
            session.id != o->session || session.generation != o->generation)
                return KEY_ERROR("Denied");
        if (operation_hash(o, hash) < 0)
                return KEY_ERROR("NotReady");
        if (memcmp(hash, q->commitment, sizeof hash) != 0)
                return KEY_ERROR("Denied");
        if (m->account(o->uid, &generation, m->userdata) != q->store ||
            generation != o->account || !store_matches(q->store, o->uid, generation))
                return KEY_ERROR("KeyUnavailable");
        if (o->create) {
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

static void on_worker_done(const TpmResult *result, void *userdata) {
        Manager *m = userdata;
        Request *q = m->active;
        const Operation *o;
        TpmKey key = {};
        const char *error;

        /* A cancelled request releases its slot only after the worker has exited. */
        m->worker = NULL;
        m->active = NULL;
        if (!q)
                return;

        o = &q->operation;
        error = request_check(q, &key);
        explicit_bzero(&key, sizeof key);
        if (!error && result->error < 0)
                error = result->error == -ENOKEY || result->error == -EBADMSG || result->error == -EXDEV ?
                        KEY_ERROR("KeyUnavailable") : KEY_ERROR("Denied");
        if (!error && o->create) {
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

        if (o->create)
                (void) sd_varlink_replybo(q->link,
                                          SD_JSON_BUILD_PAIR_BASE64("keyId", o->id, sizeof o->id),
                                          SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                          SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"),
                                          SD_JSON_BUILD_PAIR_BASE64("publicKey", result->key.der, result->key.der_size));
        else
                (void) sd_varlink_replybo(q->link, SD_JSON_BUILD_PAIR_BASE64("signature", result->signature, result->size));
        request_free(q);
}

static int dispatch(Request *q, const char *pin) {
        Manager *m = q->manager;
        const Operation *o = &q->operation;
        TpmKey key = {};
        const char *error;
        int r;

        q->input = sd_event_source_unref(q->input);
        close(q->fd);
        q->fd = -1;
        error = request_check(q, &key);
        if (!error && m->worker)
                error = KEY_ERROR("Busy");
        if (!error) {
                r = tpm_worker_start(sd_varlink_server_get_event(m->server), m->device,
                                     o->create ? store_check(q->store) : &key, pin, o->create ? NULL : o->digest,
                                     on_worker_done, m, &m->worker);
                if (r < 0)
                        error = KEY_ERROR("Denied");
                else
                        m->active = q;
        }

        explicit_bzero(&key, sizeof key);
        return error ? request_fail(q, error) : 1;
}

static int on_input(sd_event_source *s, int fd, uint32_t events, void *userdata) {
        Request *q = userdata;
        Decision d = {};
        int r;

        if (!(events & EPOLLIN) || mlock(&d, sizeof d) < 0) {
                (void) request_fail(q, KEY_ERROR("Cancelled"));
                return 0;
        }

        if (recv(fd, &d, sizeof d, MSG_TRUNC | MSG_DONTWAIT) != sizeof d ||
            d.approve != 1 || memcmp(d.commitment, q->commitment, sizeof d.commitment) != 0 ||
            !memchr(d.pin, 0, sizeof d.pin))
                r = request_fail(q, KEY_ERROR("Cancelled"));
        else
                r = dispatch(q, d.pin);

        explicit_bzero(&d, sizeof d);
        munlock(&d, sizeof d);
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

static int request_start(Manager *m, sd_varlink *link, Operation *o) {
        sd_event *event = sd_varlink_server_get_event(m->server);
        uint64_t now = boottime_now();
        Session session;
        Store *store;
        Request *q;
        const char *error;
        unsigned n = 0;
        int pidfd, fd, r;

        pidfd = sd_varlink_get_peer_pidfd(link);
        if (pidfd < 0 || sd_varlink_get_peer_pid(link, &o->pid) < 0 ||
            sd_varlink_get_peer_uid(link, &o->uid) < 0 ||
            select_session(m, o->pid, o->uid, &session) < 0)
                return sd_varlink_error(link, KEY_ERROR("Denied"), NULL);

        for (Request *p = m->pending; p; p = p->next) {
                if (p->operation.uid == o->uid)
                        return sd_varlink_error(link, KEY_ERROR("Busy"), NULL);
                n++;
        }
        if (n >= INTERACTIONS_MAX || m->worker)
                return sd_varlink_error(link, KEY_ERROR("Busy"), NULL);

        store = m->account(o->uid, &o->account, m->userdata);
        if (!store_matches(store, o->uid, o->account))
                return sd_varlink_error(link, o->create ? KEY_ERROR("NotReady") : KEY_ERROR("KeyUnavailable"), NULL);
        if (o->create) {
                r = store_can_create(store);
                if (r < 0)
                        return sd_varlink_error(link, store_error(r), NULL);
        } else {
                TpmKey key = {};

                r = store_get(store, o->id, &key, o->label);
                o->name = key.name;
                explicit_bzero(&key, sizeof key);
                if (r < 0)
                        return sd_varlink_error(link, store_error(r), NULL);
                if (!label_is_valid(o->label))
                        return sd_varlink_error(link, KEY_ERROR("KeyUnavailable"), NULL);
        }
        if (now == UINT64_MAX ||
            getrandom(o->nonce, sizeof o->nonce, 0) != sizeof o->nonce ||
            getrandom(o->connection, sizeof o->connection, 0) != sizeof o->connection)
                return sd_varlink_error(link, KEY_ERROR("NotReady"), NULL);

        o->session = session.id;
        o->generation = session.generation;
        o->deadline = now + m->timeout_usec;

        q = calloc(1, sizeof *q);
        if (!q)
                return sd_varlink_error(link, KEY_ERROR("NotReady"), NULL);
        *q = (Request) {
                .manager = m,
                .store = store,
                .link = sd_varlink_ref(link),
                .fd = -1,
                .operation = *o,
                .next = m->pending,
        };
        m->pending = q;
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
        q->fd = m->present(o, m->userdata);
        if (q->fd < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        r = sd_event_add_io(event, &q->input, q->fd, EPOLLIN | EPOLLRDHUP, on_input, q);
        if (r < 0)
                return request_fail(q, KEY_ERROR("NotReady"));
        return 1;
}

static const char *string_field(sd_json_variant *v, const char *name) {
        sd_json_variant *value = sd_json_variant_by_key(v, name);

        return sd_json_variant_is_string(value) ? sd_json_variant_string(value) : NULL;
}

static bool label_is_valid(const char *label) {
        while (*label) {
                const utf8proc_property_t *p;
                utf8proc_int32_t c;
                utf8proc_ssize_t n;

                n = utf8proc_iterate((const uint8_t*) label, -1, &c);
                if (n < 0)
                        return false;
                p = utf8proc_get_property(c);
                if (p->ignorable || p->category == UTF8PROC_CATEGORY_CC || p->category == UTF8PROC_CATEGORY_CF ||
                    p->category == UTF8PROC_CATEGORY_ZL || p->category == UTF8PROC_CATEGORY_ZP)
                        return false;
                label += n;
        }
        return true;
}

static int method_create(sd_varlink *link, sd_json_variant *v, sd_varlink_method_flags_t flags, void *userdata) {
        const char *algorithm = string_field(v, "algorithm"), *protection = string_field(v, "protection"),
                   *label = string_field(v, "label");
        Operation o = { .create = true };

        if (flags || sd_json_variant_elements(v) != 6 || !algorithm || !protection ||
            !label || !*label || strlen(label) >= sizeof o.label || !label_is_valid(label) ||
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
                valid = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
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

int manager_start(Manager *m, sd_event *event) {
        int r;

        if (m->server || m->worker)
                return -EBUSY;
        if (!m->device || !m->device->open || !m->lookup || !m->enumerate || !m->present || !m->account ||
            m->timeout_usec == 0 || m->timeout_usec > 60 * USEC_PER_SEC)
                return -EINVAL;

        r = sd_varlink_server_new(&m->server, SD_VARLINK_SERVER_ACCOUNT_UID);
        if (r < 0)
                return r;
        sd_varlink_server_set_userdata(m->server, m);

        r = sd_varlink_server_bind_method_many(m->server,
                                               "io.platformd.Key.CreateKey", method_create,
                                               "io.platformd.Key.Sign", method_sign);
        if (r < 0)
                return r;
        r = sd_varlink_server_bind_disconnect(m->server, on_disconnect);
        if (r < 0)
                return r;
        r = sd_varlink_server_set_connections_max(m->server, 64);
        if (r < 0)
                return r;
        r = sd_varlink_server_set_connections_per_uid_max(m->server, 4);
        if (r < 0)
                return r;
        return sd_varlink_server_attach_event(m->server, event, SD_EVENT_PRIORITY_NORMAL);
}

void manager_invalidate(Manager *m) {
        while (m->pending)
                (void) request_fail(m->pending, KEY_ERROR("Cancelled"));
}

int manager_stop(Manager *m) {
        if (m->server) {
                manager_invalidate(m);
                sd_varlink_server_shutdown(m->server);
                m->server = sd_varlink_server_unref(m->server);
        }

        return m->worker ? -EINPROGRESS : 0;
}
