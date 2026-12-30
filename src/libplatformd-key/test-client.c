/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <platformd/key.h>

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const uint8_t id[PD_KEY_ID_SIZE] = { 1, 2, 3, 4 };

static void test_encoding(void) {
        static const uint8_t expected[] = "io.platformd.Key.Sign.v1\0"
                                          "\1\2\3\4\0\0\0\0\0\0\0\0\0\0\0\0"
                                          "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
                                          "\0\0\0\3a\0b";
        uint8_t max[PD_KEY_DATA_MAX] = { 7 };
        size_t size;
        void *p;

        assert(pd_key_signed_data(id, "a\0b", 3, &p, &size) == 0);
        assert(size == sizeof expected - 1 && memcmp(p, expected, size) == 0);
        free(p);
        assert(pd_key_signed_data(id, NULL, 0, &p, &size) == 0);
        assert(size == 61 && ((uint8_t*) p)[60] == 0);
        free(p);
        assert(pd_key_signed_data(id, max, sizeof max, &p, &size) == 0);
        assert(size == 61 + sizeof max && memcmp((uint8_t*) p + 57, "\0\1\0\0", 4) == 0);
        assert(memcmp((uint8_t*) p + 61, max, sizeof max) == 0);
        free(p);
        assert(pd_key_signed_data(id, max, sizeof max + 1, &p, &size) == -EINVAL);
        assert(pd_key_signed_data(id, NULL, 1, &p, &size) == -EINVAL);
        assert(pd_key_signed_data(NULL, NULL, 0, &p, &size) == -EINVAL);
        assert(pd_key_signed_data(id, NULL, 0, NULL, &size) == -EINVAL);
        assert(pd_key_signed_data(id, NULL, 0, &p, NULL) == -EINVAL);
}

static void test_methods(void) {
        static const int errors[] = {
                EACCES, ECANCELED, EAGAIN, EUCLEAN, ENOKEY, EBUSY, ETIMEDOUT, EOPNOTSUPP, EREMOTEIO,
                EBADMSG, EBADMSG, EBADMSG, EBADMSG, EBADMSG, EBADMSG, ECONNRESET,
        };
        pd_key_availability state;
        uint8_t key_id[PD_KEY_ID_SIZE], max[PD_KEY_DATA_MAX] = {};
        size_t size;
        void *p;

        assert(pd_key_get_availability("bad", &state) == -EINVAL);
        assert(pd_key_get_availability("create", NULL) == -EINVAL);
        assert(pd_key_create("", key_id, &p, &size) == -EINVAL);
        assert(pd_key_create(NULL, key_id, &p, &size) == -EINVAL);
        assert(pd_key_create("a", NULL, &p, &size) == -EINVAL);
        assert(pd_key_sign(NULL, NULL, 0, &p, &size) == -EINVAL);
        assert(pd_key_sign(id, NULL, 1, &p, &size) == -EINVAL);
        assert(pd_key_sign(id, max, sizeof max + 1, &p, &size) == -EINVAL);

        assert(pd_key_get_availability("create", &state) == 0 && state == PD_KEY_READY);
        assert(pd_key_get_availability("sign", &state) == 0 && state == PD_KEY_UNKNOWN);
        assert(pd_key_get_availability("create", &state) == 0 && state == PD_KEY_UNAVAILABLE);
        assert(pd_key_get_availability("create", &state) == 0 && state == PD_KEY_SETUP_REQUIRED);
        assert(pd_key_get_availability("sign", &state) == -EBADMSG);
        assert(pd_key_get_availability("sign", &state) == -EBADMSG);

        assert(pd_key_create("Signing key", key_id, &p, &size) == 0);
        assert(memcmp(key_id, id, sizeof id) == 0 && size == 91 && ((uint8_t*) p)[90] == 90);
        free(p);
        p = NULL;
        size = 0;
        for (unsigned i = 0; i < 6; i++) {
                assert(pd_key_create("Signing key", key_id, &p, &size) == -EBADMSG);
                assert(!p && size == 0);
        }

        assert(pd_key_sign(key_id, max, sizeof max, &p, &size) == 0);
        assert(size == 72 && ((uint8_t*) p)[71] == 71);
        free(p);
        p = NULL;
        size = 0;
        for (size_t i = 0; i < sizeof errors / sizeof errors[0]; i++) {
                assert(pd_key_sign(id, NULL, 0, &p, &size) == -errors[i]);
                assert(!p && size == 0);
        }
}

typedef struct Test {
        pd_key_request *request;
        int status;
        unsigned replies;
} Test;

static void callback(pd_key_request *q, int status, const pd_key_result *result, void *userdata) {
        Test *t = userdata;

        assert(q == t->request && t->status == status && ++t->replies == 1);
        assert(pd_key_request_cancel(q) == 0);
        if (status < 0)
                assert(!result);
        else
                assert(result && result->size == 72 && ((uint8_t*) result->data)[71] == 71);
}

static void on_create(pd_key_request *q, int status, const pd_key_result *result, void *userdata) {
        Test *t = userdata;

        assert(status == 0 && result && result->size == 91 && memcmp(result->key_id, id, sizeof id) == 0);
        assert(++t->replies == 1 && t->request == q);
        t->request = pd_key_request_unref(q);
}

static void test_async(void) {
        sd_event *event;
        char data[] = "test";
        Test t = {};

        assert(sd_event_new(&event) >= 0);
        assert(pd_key_get_availability_async(event, &t.request, "sign", NULL, NULL) == -EINVAL);
        assert(pd_key_sign_async(NULL, &t.request, id, NULL, 0, callback, &t) == -EINVAL);
        assert(pd_key_create_async(event, &t.request, "Signing key", on_create, &t) == 0);
        while (!t.replies)
                assert(sd_event_run(event, 5000000) > 0);
        assert(!t.request);

        t = (Test) {};
        assert(pd_key_sign_async(event, &t.request, id, data, 4, callback, &t) == 0);
        memset(data, 0, sizeof data);
        while (!t.replies)
                assert(sd_event_run(event, 5000000) > 0);
        assert(pd_key_request_cancel(t.request) == 0);
        pd_key_request_unref(t.request);

        t = (Test) { .status = -ECANCELED };
        assert(pd_key_get_availability_async(event, &t.request, "create", callback, &t) == 0);
        assert(pd_key_request_cancel(t.request) == 1);
        assert(pd_key_request_cancel(t.request) == 0 && t.replies == 1);
        pd_key_request_unref(t.request);

        t = (Test) { .status = -ECANCELED };
        assert(pd_key_sign_async(event, &t.request, id, NULL, 0, callback, &t) == 0);
        char byte = 0;
        assert(fcntl(STDIN_FILENO, F_SETFL, O_NONBLOCK) >= 0);
        while (read(STDIN_FILENO, &byte, 1) < 0) {
                assert(errno == EAGAIN);
                assert(sd_event_run(event, 100000) >= 0);
        }
        assert(byte == 'x' && !t.replies);
        assert(pd_key_request_cancel(t.request) == 1 && t.replies == 1);
        pd_key_request_unref(t.request);

        t = (Test) {};
        assert(pd_key_sign_async(event, &t.request, id, NULL, 0, callback, &t) == 0);
        assert(!pd_key_request_unref(t.request) && !t.replies);
        assert(setenv("PD_KEY_TEST_TIMEOUT", "1", 1) == 0);
        t = (Test) { .status = -ETIMEDOUT };
        assert(pd_key_create_async(event, &t.request, "Signing key", callback, &t) == 0);
        assert(unsetenv("PD_KEY_TEST_TIMEOUT") == 0);
        while (!t.replies)
                assert(sd_event_run(event, 1000000) > 0);
        pd_key_request_unref(t.request);
        sd_event_unref(event);
}

static void test_peer(void) {
        pd_key_availability state;

        assert(setenv("PD_KEY_TEST_MANAGER", "1", 1) == 0);
        assert(pd_key_get_availability("sign", &state) == 0 && state == PD_KEY_READY);
        assert(setenv("PD_KEY_TEST_FOREIGN", "1", 1) == 0);
        assert(pd_key_get_availability("sign", &state) == -EPERM);
        assert(unsetenv("PD_KEY_TEST_MANAGER") == 0);
        assert(pd_key_get_availability("sign", &state) == -EPERM);
        assert(unsetenv("PD_KEY_TEST_SOCKET") == 0);
        assert(pd_key_get_availability("sign", &state) == -ENOENT);
}

int main(void) {
        test_encoding();
        test_methods();
        test_async();
        test_peer();
        return 0;
}
