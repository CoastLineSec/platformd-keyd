/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "platformd/key.h"
#include "../key/client-peer.h"

#include <arpa/inet.h>
#include <poll.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdlib.h>

#define KEY_METHOD "io.platformd.Key."
#define USEC_PER_SEC UINT64_C(1000000)

typedef enum Operation {
        AVAILABILITY,
        CREATE,
        SIGN,
} Operation;

struct pd_key_request {
        sd_varlink *link;
        sd_event_source *input, *timeout;
        sd_json_variant *parameters;
        pd_key_callback_t callback;
        void *userdata;
        Operation operation;
        uid_t uid;
        bool verified;
        int status;
        pd_key_result result;
        void *id, *data;
};

static void disconnect_request(pd_key_request *q) {
        q->timeout = sd_event_source_disable_unref(q->timeout);
        q->input = sd_event_source_disable_unref(q->input);
        q->link = sd_varlink_close_unref(q->link);
        q->parameters = sd_json_variant_unref(q->parameters);
}

pd_key_request* pd_key_request_unref(pd_key_request *q) {
        if (!q)
                return NULL;

        disconnect_request(q);
        free(q->id);
        free(q->data);
        free(q);
        return NULL;
}

static void complete(pd_key_request *q, int status) {
        disconnect_request(q);
        q->status = status;
        if (q->callback)
                q->callback(q, status, status < 0 ? NULL : &q->result, q->userdata);
}

int pd_key_request_cancel(pd_key_request *q) {
        if (!q)
                return -EINVAL;
        if (!q->link)
                return 0;

        complete(q, -ECANCELED);
        return 1;
}

static int service_error(const char *error) {
        static const struct {
                const char *name;
                int code;
        } errors[] = {
                { KEY_METHOD "Denied",           EACCES       },
                { KEY_METHOD "Cancelled",        ECANCELED    },
                { KEY_METHOD "NotReady",         EAGAIN       },
                { KEY_METHOD "KeyUnavailable",   ENOKEY       },
                { KEY_METHOD "StorageUncertain", EUCLEAN      },
                { KEY_METHOD "Unsupported",      EOPNOTSUPP   },
                { KEY_METHOD "Busy",             EBUSY        },
                { KEY_METHOD "TimedOut",         ETIMEDOUT    },
                { SD_VARLINK_ERROR_TIMEOUT,      ETIMEDOUT    },
                { SD_VARLINK_ERROR_DISCONNECTED, ECONNRESET   },
                { SD_VARLINK_ERROR_PROTOCOL,     EBADMSG      },
        };

        for (size_t i = 0; i < sizeof errors / sizeof errors[0]; i++)
                if (strcmp(error, errors[i].name) == 0)
                        return -errors[i].code;
        return -EREMOTEIO;
}

static bool field_is(sd_json_variant *v, const char *field, const char *value) {
        sd_json_variant *f = sd_json_variant_by_key(v, field);

        return sd_json_variant_is_string(f) && strcmp(sd_json_variant_string(f), value) == 0;
}

static int decode(sd_json_variant *v, const char *field, size_t min, size_t max, void **ret, size_t *ret_size) {
        sd_json_variant *f = sd_json_variant_by_key(v, field), *canonical = NULL;
        size_t size;
        int r;

        if (!sd_json_variant_is_string(f) || strlen(sd_json_variant_string(f)) > (max + 2) / 3 * 4)
                return -EBADMSG;
        r = sd_json_variant_unbase64(f, ret, &size);
        if (r < 0)
                return r == -ENOMEM ? r : -EBADMSG;
        if (size < min || size > max)
                return -EBADMSG;
        r = sd_json_variant_new_base64(&canonical, *ret, size);
        if (r < 0)
                return r;
        r = sd_json_variant_equal(f, canonical);
        sd_json_variant_unref(canonical);
        if (!r)
                return -EBADMSG;
        if (ret_size)
                *ret_size = size;
        return 0;
}

static int parse_reply(pd_key_request *q, sd_json_variant *v) {
        int r;

        if (!sd_json_variant_is_object(v))
                return -EBADMSG;
        switch (q->operation) {
        case AVAILABILITY:
                if (field_is(v, "state", "ready"))
                        q->result.availability = PD_KEY_READY;
                else if (field_is(v, "state", "unavailable"))
                        q->result.availability = PD_KEY_UNAVAILABLE;
                else if (field_is(v, "state", "setupRequired"))
                        q->result.availability = PD_KEY_SETUP_REQUIRED;
                else if (!field_is(v, "state", "unknown"))
                        return -EBADMSG;
                return 0;
        case CREATE:
                if (!field_is(v, "algorithm", "ES256") || !field_is(v, "protection", "tpm-pin"))
                        return -EBADMSG;
                r = decode(v, "keyId", PD_KEY_ID_SIZE, PD_KEY_ID_SIZE, &q->id, NULL);
                if (r < 0)
                        return r;
                q->result.key_id = q->id;
                r = decode(v, "publicKey", 91, 91, &q->data, &q->result.size);
                break;
        case SIGN:
                r = decode(v, "signature", 8, 72, &q->data, &q->result.size);
                break;
        default:
                return -EINVAL;
        }
        if (r < 0)
                return r;
        q->result.data = q->data;
        return 0;
}

static int on_reply(sd_varlink *link, sd_json_variant *parameters, const char *error,
                    sd_varlink_reply_flags_t flags, void *userdata) {
        pd_key_request *q = userdata;
        int r;

        if (flags & SD_VARLINK_REPLY_CONTINUES)
                r = -EBADMSG;
        else if (error)
                r = service_error(error);
        else
                r = flags == 0 ? parse_reply(q, parameters) : -EBADMSG;
        complete(q, r);
        return 0;
}

static int on_timeout(sd_event_source *source, uint64_t usec, void *userdata) {
        complete(userdata, -ETIMEDOUT);
        return 0;
}

static int on_handshake(sd_event_source *s, int fd, uint32_t revents, void *userdata) {
        static const char *const methods[] = {
                [AVAILABILITY] = KEY_METHOD "GetAvailability",
                [CREATE] = KEY_METHOD "CreateKey",
                [SIGN] = KEY_METHOD "Sign",
        };
        pd_key_request *q = userdata;
        sd_event *event = sd_event_source_get_event(s);
        int r;

        if (!q->verified) {
                r = client_peer_verify(q->link, q->uid);
                if (r < 0)
                        goto fail;
                q->verified = true;
        }

        while (sd_varlink_is_idle(q->link) == 0) {
                r = sd_varlink_process(q->link);
                if (r < 0)
                        goto fail;
                if (r == 0)
                        return 0;
        }

        q->input = sd_event_source_disable_unref(q->input);
        r = sd_varlink_set_relative_timeout(q->link, 90 * USEC_PER_SEC);
        if (r < 0)
                goto fail;
        r = sd_varlink_bind_reply(q->link, on_reply);
        if (r < 0)
                goto fail;
        sd_varlink_set_userdata(q->link, q);
        r = sd_varlink_attach_event(q->link, event, SD_EVENT_PRIORITY_NORMAL);
        if (r < 0)
                goto fail;
        r = sd_varlink_invoke(q->link, methods[q->operation], q->parameters);
        if (r < 0)
                goto fail;
        q->timeout = sd_event_source_disable_unref(q->timeout);
        return 0;

fail:
        complete(q, r);
        return 0;
}

static int prepare_request(pd_key_request *q, const char *text, const uint8_t *id,
                           const void *data, size_t size) {
        switch (q->operation) {
        case AVAILABILITY:
                if (!text || (strcmp(text, "create") != 0 && strcmp(text, "sign") != 0))
                        return -EINVAL;
                return sd_json_buildo(&q->parameters,
                                      SD_JSON_BUILD_PAIR_STRING("operation", text),
                                      SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                      SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"));
        case CREATE:
                if (!text || !*text || strlen(text) > 96)
                        return -EINVAL;
                return sd_json_buildo(&q->parameters,
                                      SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                      SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"),
                                      SD_JSON_BUILD_PAIR_STRING("label", text));
        case SIGN:
                if (!id || (!data && size > 0) || size > PD_KEY_DATA_MAX)
                        return -EINVAL;
                return sd_json_buildo(&q->parameters,
                                      SD_JSON_BUILD_PAIR_BASE64("keyId", id, PD_KEY_ID_SIZE),
                                      SD_JSON_BUILD_PAIR_BASE64("data", data, size));
        default:
                return -EINVAL;
        }
}

static int connect_request(pd_key_request *q, sd_event *event) {
        struct passwd buffer, *pw;
        char storage[16384];
        int r;

        r = getpwnam_r("platformd-keyd", &buffer, storage, sizeof storage, &pw);
        if (r != 0)
                return -r;
        if (!pw)
                return -ENOENT;
        q->uid = pw->pw_uid;
        r = sd_varlink_connect_address(&q->link, "/run/platformd-keyd/io.platformd.Key");
        if (r < 0)
                return r;
        r = client_peer_start(q->link, q->uid);
        if (r < 0)
                return r;

        /* Only GetInfo may be sent before the service account is verified. */
        r = sd_varlink_process(q->link);
        if (r < 0)
                return r;
        r = sd_varlink_get_events(q->link);
        if (r < 0)
                return r;
        if (r & POLLOUT)
                return -EAGAIN;
        r = sd_event_add_io(event, &q->input, sd_varlink_get_fd(q->link), EPOLLIN, on_handshake, q);
        if (r < 0)
                return r;
        return sd_event_add_time_relative(event, &q->timeout, CLOCK_BOOTTIME,
                                          30 * USEC_PER_SEC, 1, on_timeout, q);
}

static int start(sd_event *event, pd_key_request **ret, Operation operation, const char *text,
                 const uint8_t *id, const void *data, size_t size, pd_key_callback_t callback, void *userdata) {
        pd_key_request *q;
        int r;

        if (!event || !ret || !callback)
                return -EINVAL;
        q = calloc(1, sizeof *q);
        if (!q)
                return -ENOMEM;
        q->operation = operation;
        q->callback = callback;
        q->userdata = userdata;
        r = prepare_request(q, text, id, data, size);
        if (r >= 0)
                r = connect_request(q, event);
        if (r < 0) {
                pd_key_request_unref(q);
                return r;
        }

        *ret = q;
        return 0;
}

int pd_key_get_availability_async(sd_event *event, pd_key_request **ret, const char *operation,
                                  pd_key_callback_t callback, void *userdata) {
        return start(event, ret, AVAILABILITY, operation, NULL, NULL, 0, callback, userdata);
}

int pd_key_create_async(sd_event *event, pd_key_request **ret, const char *label,
                        pd_key_callback_t callback, void *userdata) {
        return start(event, ret, CREATE, label, NULL, NULL, 0, callback, userdata);
}

int pd_key_sign_async(sd_event *event, pd_key_request **ret, const uint8_t id[PD_KEY_ID_SIZE],
                      const void *data, size_t size, pd_key_callback_t callback, void *userdata) {
        return start(event, ret, SIGN, NULL, id, data, size, callback, userdata);
}

static void sync_callback(pd_key_request *request, int status, const pd_key_result *result, void *userdata) {
}

static int call(Operation operation, const char *text, const uint8_t *id, const void *data, size_t size,
                pd_key_availability *state, uint8_t *ret_id, void **ret_data, size_t *ret_size) {
        pd_key_request *q = NULL;
        sd_event *event;
        int r;

        if (operation == AVAILABILITY ? !state : !ret_data || !ret_size || (operation == CREATE && !ret_id))
                return -EINVAL;
        r = sd_event_new(&event);
        if (r < 0)
                return r;
        r = start(event, &q, operation, text, id, data, size, sync_callback, NULL);
        if (r < 0)
                goto finish;
        while (q->link) {
                r = sd_event_run(event, UINT64_MAX);
                if (r < 0)
                        goto finish;
        }
        r = q->status;
        if (r < 0)
                goto finish;
        if (state)
                *state = q->result.availability;
        if (ret_id)
                memcpy(ret_id, q->id, PD_KEY_ID_SIZE);
        if (ret_data) {
                *ret_data = q->data;
                *ret_size = q->result.size;
                q->data = NULL;
        }
finish:
        pd_key_request_unref(q);
        sd_event_unref(event);
        return r;
}

int pd_key_get_availability(const char *operation, pd_key_availability *ret) {
        return call(AVAILABILITY, operation, NULL, NULL, 0, ret, NULL, NULL, NULL);
}

int pd_key_create(const char *label, uint8_t ret_id[PD_KEY_ID_SIZE], void **ret_public, size_t *ret_size) {
        return call(CREATE, label, NULL, NULL, 0, NULL, ret_id, ret_public, ret_size);
}

int pd_key_sign(const uint8_t id[PD_KEY_ID_SIZE], const void *data, size_t size, void **ret_signature, size_t *ret_size) {
        return call(SIGN, NULL, id, data, size, NULL, NULL, ret_signature, ret_size);
}

int pd_key_signed_data(const uint8_t id[PD_KEY_ID_SIZE], const void *data, size_t size, void **ret_data, size_t *ret_size) {
        static const char domain[] = KEY_METHOD "Sign.v1";
        const size_t prefix = sizeof domain + PD_KEY_ID_SIZE + sizeof(uint32_t);
        uint32_t length;
        uint8_t *p;

        if (!id || (!data && size > 0) || size > PD_KEY_DATA_MAX || !ret_data || !ret_size)
                return -EINVAL;
        p = malloc(prefix + size);
        if (!p)
                return -ENOMEM;
        memcpy(p, domain, sizeof domain);
        memcpy(p + sizeof domain, id, PD_KEY_ID_SIZE);
        length = htonl(size);
        memcpy(p + prefix - sizeof length, &length, sizeof length);
        if (size > 0)
                memcpy(p + prefix, data, size);
        *ret_data = p;
        *ret_size = prefix + size;
        return 0;
}
