/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "keyd.h"
#include "registry.h"
#include "test-maintenance.h"
#include "test-store.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define APP "io.platformd.Key."
#define ADMIN APP "Maintenance."

static uint64_t processing_deadline;
static struct stat unreadable;

ssize_t __real_read(int fd, void *buf, size_t size);

ssize_t __wrap_read(int fd, void *buf, size_t size) {
        struct stat st;

        if (unreadable.st_ino && fstat(fd, &st) >= 0 &&
            st.st_dev == unreadable.st_dev && st.st_ino == unreadable.st_ino) {
                unreadable.st_ino = 0;
                errno = EIO;
                return -1;
        }
        return __real_read(fd, buf, size);
}

int __real_sd_event_source_set_time(sd_event_source *source, uint64_t usec);

int __wrap_sd_event_source_set_time(sd_event_source *source, uint64_t usec) {
        int r = __real_sd_event_source_set_time(source, usec);

        if (r >= 0)
                assert(sd_event_source_get_time(source, &processing_deadline) >= 0);
        return r;
}

typedef struct Fixture {
        sd_event *event;
        sd_bus *bus;
        StoreRoot *root;
        Manager manager;
        TestTpm *tpm;
        Account accounts[2];
        Session session;
        Operation shown;
        int channel, directory;
        bool lock_on_manifest;
        uint8_t id[32];
        const char *pin, *next;
} Fixture;

typedef struct Call {
        sd_varlink *link;
        sd_json_variant *reply;
        char error[96];
        bool done;
} Call;

static Account* manage(uid_t uid, void *userdata) {
        Fixture *f = userdata;

        for (size_t i = 0; i < 2; i++)
                if (f->accounts[i].uid == uid)
                        return f->accounts + i;
        return NULL;
}

static int lookup(pid_t pid, Session *ret, void *userdata) {
        Fixture *f = userdata;

        if (f->lock_on_manifest) {
                char name[64];

                snprintf(name, sizeof name, ".change-%u/manifest", f->session.uid);
                if (faccessat(f->directory, name, F_OK, 0) == 0)
                        f->session.unlocked = false;
        }
        *ret = f->session;
        return 0;
}

static int enumerate(uid_t uid, const Session **ret, size_t *ret_n, void *userdata) {
        abort();
}

static int present(const Operation *o, void *userdata) {
        Fixture *f = userdata;
        int pair[2];

        assert(f->channel < 0);
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        if (o->action == ACTION_REMOVE && o->damaged) {
                sd_json_variant *id;

                assert(!o->label[0] && sd_json_variant_new_base64(&id, o->id, sizeof o->id) >= 0);
                printf("Remove damaged key %s? The label is unknown.\n", sd_json_variant_string(id));
                sd_json_variant_unref(id);
        }
        f->shown = *o;
        f->channel = pair[0];
        return pair[1];
}

static void step(Fixture *f) {
        /* The Varlink call has a single deadline, including all worker events. */
        assert(sd_event_run(f->event, UINT64_MAX) > 0);
}

static int on_reply(sd_varlink *link, sd_json_variant *parameters, const char *error,
                    sd_varlink_reply_flags_t flags, void *userdata) {
        Call *c = userdata;

        assert(!c->done);
        if (error) {
                assert(strlen(error) < sizeof c->error);
                strcpy(c->error, error);
        }
        c->reply = sd_json_variant_ref(parameters);
        c->done = true;
        return 1;
}

static void connect_to(Fixture *f, Call *c, bool maintenance) {
        struct ucred cred = { .uid = f->session.uid, .gid = getgid(), .pid = getpid() };
        sd_varlink_server *s = maintenance ? f->manager.maintenance : f->manager.server;
        int pair[2];

        *c = (Call) {};
        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
        assert(sd_varlink_server_add_connection_pair(s, pair[0], pair[0], &cred, NULL) >= 0);
        assert(sd_varlink_connect_fd(&c->link, pair[1]) >= 0);
        sd_varlink_set_userdata(c->link, c);
        assert(sd_varlink_bind_reply(c->link, on_reply) >= 0);
        assert(sd_varlink_attach_event(c->link, f->event, SD_EVENT_PRIORITY_NORMAL) >= 0);
}

static void start(Fixture *f, Call *c, const char *method) {
        int r;

        connect_to(f, c, strncmp(method, ADMIN, strlen(ADMIN)) == 0);
        assert(sd_varlink_set_relative_timeout(c->link, strcmp(method, ADMIN "ChangePIN") == 0 ?
                                               900000000 : 90000000) >= 0);
        if (strcmp(method, APP "CreateKey") == 0)
                r = sd_varlink_invokebo(c->link, method,
                                        SD_JSON_BUILD_PAIR_STRING("label", "Signing key"),
                                        SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                        SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"));
        else if (strcmp(method, APP "Sign") == 0)
                r = sd_varlink_invokebo(c->link, method,
                                        SD_JSON_BUILD_PAIR_BASE64("keyId", f->id, sizeof f->id),
                                        SD_JSON_BUILD_PAIR_BASE64("data", "message", 7));
        else if (strcmp(method, ADMIN "RemoveKey") == 0)
                r = sd_varlink_invokebo(c->link, method, SD_JSON_BUILD_PAIR_BASE64("keyId", f->id, sizeof f->id));
        else
                r = sd_varlink_invoke(c->link, method, NULL);
        assert(r >= 0);
}

static void prompt(Fixture *f, Call *c, const char *method) {
        start(f, c, method);
        while (f->channel < 0 && !c->done)
                step(f);
        assert(f->channel >= 0 && !c->done);
        assert(f->shown.uid == f->session.uid);
}

static void decide(Fixture *f, const char *pin, const char *next, const char *repeat) {
        Decision d = { .approve = 1 };

        assert(mlock(&d, sizeof d) == 0);
        assert(operation_hash(&f->shown, d.commitment) == 0);
        if (next && (!tpm_pin_valid(next) || !repeat || strcmp(next, repeat) != 0))
                d.approve = 0;
        else {
                if (pin)
                        strcpy(d.pin, pin);
                if (next)
                        strcpy(d.new_pin, next);
        }

        assert(send(f->channel, &d, sizeof d, MSG_NOSIGNAL) == sizeof d);
        explicit_bzero(&d, sizeof d);
        munlock(&d, sizeof d);
        close(f->channel);
        f->channel = -1;
}

static void wait_reply(Fixture *f, Call *c, const char *error) {
        while (!c->done) {
                assert(f->channel < 0);
                step(f);
        }
        if (strcmp(c->error, error) != 0)
                fprintf(stderr, "Expected %s, got %s.\n", *error ? error : "success", *c->error ? c->error : "success");
        assert(strcmp(c->error, error) == 0);
        if (c->reply) {
                char *json;

                assert(sd_json_variant_format(c->reply, 0, &json) >= 0);
                assert(!strstr(json, f->pin) && !strstr(json, f->next));
                free(json);
        }
        c->link = sd_varlink_close_unref(c->link);
}

static void finish(Fixture *f, Call *c, const char *error) {
        wait_reply(f, c, error);
        sd_json_variant_unref(c->reply);
}

static void perform(Fixture *f, const char *method, const char *pin, const char *next, const char *error) {
        Call c;

        prompt(f, &c, method);
        decide(f, pin, next, next);
        wait_reply(f, &c, error);
        if (!*error && strcmp(method, APP "CreateKey") == 0) {
                void *p;
                size_t size;

                assert(sd_json_variant_unbase64(sd_json_variant_by_key(c.reply, "keyId"), &p, &size) >= 0);
                assert(size == sizeof f->id);
                memcpy(f->id, p, size);
                free(p);
        }
        if (!*error && strcmp(method, APP "Sign") == 0)
                assert(sd_json_variant_is_string(sd_json_variant_by_key(c.reply, "signature")));
        sd_json_variant_unref(c.reply);
}

static void refuse(Fixture *f, const char *method, const char *error) {
        Call c;

        start(f, &c, method);
        finish(f, &c, error);
}

static void test_state(Fixture *f, const char *expected, uint64_t count) {
        Call c;
        sd_json_variant *n;

        prompt(f, &c, ADMIN "GetState");
        assert(f->shown.action == ACTION_STATE && f->shown.n_keys == count);
        decide(f, NULL, NULL, NULL);
        wait_reply(f, &c, "");
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(c.reply, "state")), expected) == 0);
        n = sd_json_variant_by_key(c.reply, "nKeys");
        assert(count == UINT64_MAX ? !n : n && sd_json_variant_unsigned(n) == count);
        sd_json_variant_unref(c.reply);
}

static sd_json_variant* list(Fixture *f, size_t n) {
        Call c;

        prompt(f, &c, ADMIN "ListKeys");
        assert(f->shown.action == ACTION_LIST);
        decide(f, NULL, NULL, NULL);
        wait_reply(f, &c, "");
        assert(sd_json_variant_elements(sd_json_variant_by_key(c.reply, "keys")) == n);
        return c.reply;
}

static uint64_t boottime_usec(void) {
        struct timespec now;

        assert(clock_gettime(CLOCK_BOOTTIME, &now) == 0);
        return (uint64_t) now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

static void test_rotation(Fixture *f, size_t n) {
        Store *store = f->accounts[0].store;
        sd_json_variant *before, *after;
        uint64_t start_usec, now, approval;
        Call c;

        for (size_t i = 1; i < n; i++) {
                TpmKey key;
                uint8_t id[32];

                assert(getentropy(id, sizeof id) == 0);
                assert(tpm_create(f->manager.device, store_check(store), f->pin, &key) == 0);
                assert(store_put(store, id, &key, "Additional key") == 0);
        }
        before = list(f, n);
        start_usec = boottime_usec();
        prompt(f, &c, ADMIN "ChangePIN");
        assert(f->shown.action == ACTION_CHANGE && f->shown.n_keys == n);
        approval = boottime_usec();
        assert(f->shown.deadline > approval && f->shown.deadline <= approval + f->manager.timeout_usec);
        processing_deadline = 0;
        decide(f, f->pin, f->next, f->next);
        while (!f->manager.worker && !c.done)
                step(f);
        assert(f->manager.worker);
        now = boottime_usec();
        assert(processing_deadline >= approval + 600000000 && processing_deadline <= now + 600000000);
        refuse(f, APP "CreateKey", APP "Busy");
        refuse(f, APP "Sign", APP "Busy");
        assert(f->manager.worker);
        finish(f, &c, "");
        printf("Changed PIN for %zu keys in %.3f s.\n", n, (boottime_usec() - start_usec) / 1e6);
        test_pin_erased(f->pin);
        test_pin_erased(f->next);
        after = list(f, n);
        assert(sd_json_variant_equal(before, after));
        sd_json_variant_unref(before);
        sd_json_variant_unref(after);
        perform(f, APP "Sign", f->next, NULL, "");
}

static TpmPolicy policy;
static bool delay_probe;

static int policy_get(TpmPolicy *ret) {
        if (delay_probe)
                for (;;)
                        pause();
        *ret = policy;
        return 0;
}

static void probe(Fixture *f, const char *operation, const char *expected) {
        Call c;

        connect_to(f, &c, false);
        assert(sd_varlink_invokebo(c.link, APP "GetAvailability",
                                   SD_JSON_BUILD_PAIR_STRING("operation", operation),
                                   SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                   SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin")) >= 0);
        wait_reply(f, &c, "");
        assert(sd_json_variant_elements(c.reply) == 2);
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(c.reply, "state")), expected) == 0);
        sd_json_variant_unref(c.reply);
        assert(f->channel < 0);
        assert(test_tpm_failures(f->tpm, 0) == 0);
        memset(f->manager.probe_until, 0, sizeof f->manager.probe_until);
}

static void test_availability(Fixture *f) {
        TestTpm *tpm = f->tpm;
        unsigned before = tpm->n_workers;
        Call c;

        connect_to(f, &c, false);
        assert(sd_varlink_invokebo(c.link, APP "GetAvailability",
                                   SD_JSON_BUILD_PAIR_STRING("operation", "sign"),
                                   SD_JSON_BUILD_PAIR_STRING("algorithm", "ES256"),
                                   SD_JSON_BUILD_PAIR_STRING("protection", "tpm-pin"),
                                   SD_JSON_BUILD_PAIR_UNSIGNED("uid", f->session.uid + 1)) >= 0);
        wait_reply(f, &c, SD_VARLINK_ERROR_INVALID_PARAMETER);
        assert(strcmp(sd_json_variant_string(sd_json_variant_by_key(c.reply, "parameter")), "uid") == 0);
        sd_json_variant_unref(c.reply);
        f->manager.present = NULL;
        probe(f, "create", "unavailable");
        refuse(f, APP "CreateKey", APP "NotReady");
        refuse(f, ADMIN "GetState", ADMIN "NotReady");
        f->manager.present = present;
        f->session.local = false;
        probe(f, "sign", "unavailable");
        f->session.local = true;
        probe(f, "enroll", "unavailable");
        f->manager.probe_until[f->session.uid % 32] = UINT64_MAX;
        probe(f, "sign", "unknown");
        assert(before == tpm->n_workers);

        tpm->expect_properties = 4;
        probe(f, "sign", "ready");
        tpm->expect_properties = 0;
        policy = (TpmPolicy) {
                .parent = store_check(f->accounts[0].store)->parent,
                .maximum = 8, .interval = 300, .recovery = 300,
        };
        tpm->device.policy = policy_get;
        delay_probe = true;
        uint64_t start_usec = boottime_usec();
        probe(f, "create", "unknown");
        assert(boottime_usec() - start_usec >= 250000 && boottime_usec() - start_usec < 2000000);
        delay_probe = false;
        while (f->manager.worker)
                step(f);
        probe(f, "create", "ready");
        f->session.uid++;
        probe(f, "sign", "setupRequired");
        f->session.uid--;
        probe(f, "sign", "ready");

        policy.parent.name[4] ^= 1;
        probe(f, "sign", "setupRequired");
        refuse(f, ADMIN "ChangePIN", ADMIN "ParentUnavailable");
        policy.parent.name[4] ^= 1;
        policy.maximum--;
        probe(f, "create", "setupRequired");
        policy.maximum++;
        policy.interval++;
        probe(f, "sign", "setupRequired");
        policy.interval--;
        policy.recovery++;
        probe(f, "sign", "setupRequired");
        policy.recovery--;

        tpm->property = TPM2_PT_PERMANENT;
        tpm->value = TPMA_PERMANENT_INLOCKOUT | TPMA_PERMANENT_LOCKOUTAUTHSET;
        probe(f, "sign", "unavailable");
        tpm->value = 0;
        probe(f, "sign", "setupRequired");
        tpm->property = 0;
        tpm->fail_command = TPM2_CC_ReadPublic;
        tpm->fail_at = 1;
        probe(f, "sign", "unknown");
        tpm->fail_command = 0;
        perform(f, APP "Sign", f->pin, NULL, "");
        prompt(f, &c, APP "Sign");
        policy.maximum--;
        decide(f, f->pin, NULL, NULL);
        finish(f, &c, APP "NotReady");
        tpm->device.policy = NULL;
}

static int acquire(uid_t uid, bool passive, Account **ret, void *userdata) {
        Fixture *f = userdata;

        return registry_acquire(f->root, f->bus, uid, passive, ret);
}

static int verify(Account *a, void *userdata) {
        Fixture *f = userdata;

        return registry_verify(f->bus, a);
}

static void test_managed(Fixture *f) {
        int fd, cred, peer;
        uid_t uid = f->session.uid;
        Call c;

        assert(mkdirat(f->directory, "registered", 0700) == 0);
        fd = openat(f->directory, "registered", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        cred = test_credential_new();
        assert(fd >= 0 && store_root_open(fd, cred, &f->root) == 0);
        f->bus = test_registry_bus(&peer);
        f->manager.manage = NULL;
        f->manager.acquire = acquire;
        f->manager.verify = verify;
        f->manager.release = registry_release;
        f->session.uid = 1000;
        test_state(f, "absent", UINT64_MAX);
        probe(f, "sign", "setupRequired");
        perform(f, ADMIN "Enroll", NULL, f->pin, "");
        perform(f, APP "CreateKey", f->pin, NULL, "");
        probe(f, "sign", "ready");
        prompt(f, &c, APP "Sign");
        test_registry_user("replacement");
        decide(f, f->pin, NULL, NULL);
        finish(f, &c, APP "Denied");
        refuse(f, ADMIN "Reset", ADMIN "Denied");
        probe(f, "sign", "unavailable");
        test_registry_user("local");
        perform(f, ADMIN "ChangePIN", f->pin, f->next, "");
        perform(f, APP "Sign", f->next, NULL, "");
        prompt(f, &c, ADMIN "Reset");
        manager_invalidate_session(&f->manager, f->shown.session + 1);
        assert(f->manager.pending);
        manager_invalidate_session(&f->manager, f->shown.session);
        assert(!f->manager.pending);
        close(f->channel);
        f->channel = -1;
        finish(f, &c, ADMIN "Cancelled");
        test_state(f, "enrolled", 1);
        uint64_t generation = f->shown.account;
        perform(f, ADMIN "Reset", NULL, NULL, "");
        uint64_t replacement = f->shown.next_generation;
        assert(replacement && replacement != generation);
        test_state(f, "absent", UINT64_MAX);
        assert(f->shown.account == replacement);
        perform(f, ADMIN "Enroll", NULL, f->pin, "");
        test_state(f, "enrolled", 0);
        assert(f->shown.account == replacement);
        f->manager.manage = manage;
        f->manager.acquire = NULL;
        f->manager.verify = NULL;
        f->manager.release = NULL;
        f->session.uid = uid;
        f->bus = sd_bus_close_unref(f->bus);
        close(peer);
        store_root_unref(f->root);
        close(cred);
        close(fd);
}

static void test_protection(Fixture *f, bool enrolled) {
        const char *method = enrolled ? ADMIN "ChangePIN" : ADMIN "Enroll";
        const char *pin = enrolled ? f->pin : NULL;
        TestTpm *tpm = f->tpm;
        Call c;

        tpm->property = TPM2_PT_PERMANENT;
        tpm->value = 0;
        refuse(f, method, ADMIN "UnsuitableTPM");
        tpm->value = TPMA_PERMANENT_INLOCKOUT | TPMA_PERMANENT_LOCKOUTAUTHSET;
        refuse(f, method, ADMIN "LockedOut");
        tpm->property = TPM2_PT_MAX_AUTH_FAIL;
        tpm->value = 33;
        refuse(f, method, ADMIN "UnsuitableTPM");
        tpm->property = 0;

        tpm->fail_command = TPM2_CC_GetCapability;
        tpm->fail_at = 1;
        refuse(f, method, ADMIN "NotReady");
        tpm->fail_command = 0;
        test_tpm_fail_worker(tpm, AFTER_RESULT, true);
        refuse(f, method, ADMIN "NotReady");

        prompt(f, &c, method);
        tpm->property = TPM2_PT_PERMANENT;
        tpm->value = 0;
        decide(f, pin, f->next, f->next);
        finish(f, &c, ADMIN "UnsuitableTPM");
        tpm->property = 0;

        prompt(f, &c, method);
        tpm->property = TPM2_PT_PERMANENT;
        tpm->value = TPMA_PERMANENT_INLOCKOUT | TPMA_PERMANENT_LOCKOUTAUTHSET;
        decide(f, pin, f->next, f->next);
        finish(f, &c, ADMIN "LockedOut");
        tpm->property = 0;

        prompt(f, &c, method);
        test_tpm_fail_worker(tpm, AFTER_RESULT, true);
        decide(f, pin, f->next, f->next);
        finish(f, &c, ADMIN "NotReady");
        assert(test_tpm_failures(tpm, 0) == 0);
        test_state(f, enrolled ? "enrolled" : "absent", enrolled ? 1 : UINT64_MAX);
}

static void test_approval(Fixture *f) {
        Call c;

        connect_to(f, &c, false);
        assert(sd_varlink_invoke(c.link, ADMIN "GetState", NULL) >= 0);
        finish(f, &c, "org.varlink.service.MethodNotFound");
        connect_to(f, &c, true);
        assert(sd_varlink_invoke(c.link, APP "CreateKey", NULL) >= 0);
        finish(f, &c, "org.varlink.service.MethodNotFound");

        connect_to(f, &c, true);
        assert(sd_varlink_invokebo(c.link, ADMIN "Enroll", SD_JSON_BUILD_PAIR_BOOLEAN("pin", true)) >= 0);
        finish(f, &c, ADMIN "Unsupported");
        connect_to(f, &c, true);
        assert(sd_varlink_invoke(c.link, ADMIN "RemoveKey", NULL) >= 0);
        finish(f, &c, ADMIN "Unsupported");
        f->session.local = false;
        refuse(f, ADMIN "Enroll", ADMIN "Denied");
        f->session.local = true;

        prompt(f, &c, ADMIN "Enroll");
        decide(f, NULL, f->pin, f->next);
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "Enroll");
        decide(f, NULL, f->pin + 9, f->pin + 9);
        finish(f, &c, ADMIN "Cancelled");
        perform(f, ADMIN "GetState", f->pin, NULL, ADMIN "Cancelled");

        prompt(f, &c, ADMIN "Enroll");
        f->session.unlocked = false;
        decide(f, NULL, f->pin, f->pin);
        finish(f, &c, ADMIN "Denied");
        f->session.unlocked = true;
        prompt(f, &c, ADMIN "Enroll");
        f->session.generation++;
        decide(f, NULL, f->pin, f->pin);
        finish(f, &c, ADMIN "Denied");

        f->manager.timeout_usec = 200000;
        prompt(f, &c, ADMIN "Enroll");
        close(f->channel);
        f->channel = -1;
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "Enroll");
        while (!c.done)
                step(f);
        close(f->channel);
        f->channel = -1;
        finish(f, &c, ADMIN "TimedOut");
        f->manager.timeout_usec = 60000000;
        test_state(f, "absent", UINT64_MAX);
        refuse(f, ADMIN "ChangePIN", ADMIN "NotEnrolled");
}

static void test_cancel(Fixture *f) {
        uint64_t next = f->accounts[0].next_generation;
        int channel;
        Call c;

        f->accounts[0].next_generation = 0;
        refuse(f, ADMIN "Reset", ADMIN "Denied");
        f->accounts[0].next_generation = f->accounts[0].generation;
        refuse(f, ADMIN "Reset", ADMIN "Denied");
        f->accounts[0].next_generation = next;
        f->manager.timeout_usec = 1000000;
        prompt(f, &c, ADMIN "ChangePIN");
        assert(f->shown.deadline <= boottime_usec() + f->manager.timeout_usec);
        while (!c.done)
                step(f);
        close(f->channel);
        f->channel = -1;
        finish(f, &c, ADMIN "TimedOut");
        f->manager.timeout_usec = 60000000;
        prompt(f, &c, ADMIN "ChangePIN");
        channel = f->channel;
        f->channel = -1;
        refuse(f, APP "CreateKey", APP "Busy");
        refuse(f, APP "Sign", APP "Busy");
        f->channel = channel;
        decide(f, f->pin, f->next, NULL);
        finish(f, &c, ADMIN "Cancelled");

        for (unsigned i = 0; i < 6; i++) {
                prompt(f, &c, ADMIN "Reset");
                switch (i) {
                case 0: f->shown.nonce[0] ^= 1; break;
                case 1: f->shown.connection[0] ^= 1; break;
                case 2: f->shown.digest[0] ^= 1; break;
                case 3: f->shown.next_generation++; break;
                case 4: f->shown.state = ACCOUNT_DAMAGED; break;
                case 5: f->shown.deadline++; break;
                }
                decide(f, NULL, NULL, NULL);
                finish(f, &c, ADMIN "Cancelled");
        }

        prompt(f, &c, ADMIN "ChangePIN");
        decide(f, f->pin, f->next, f->pin);
        finish(f, &c, ADMIN "Cancelled");
        perform(f, ADMIN "ChangePIN", NULL, f->next, ADMIN "Cancelled");
        perform(f, ADMIN "ChangePIN", f->pin, NULL, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "ChangePIN");
        f->shown.n_keys++;
        decide(f, f->pin, f->next, f->next);
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "Reset");
        f->shown.action = ACTION_STATE;
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "Reset");
        f->shown.n_keys++;
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "Reset");
        f->shown.account++;
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "Reset");
        f->accounts[0].next_generation++;
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Denied");
        prompt(f, &c, ADMIN "RemoveKey");
        assert(strcmp(f->shown.label, "Signing key") == 0);
        f->shown.label[0] = 'X';
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Cancelled");
        prompt(f, &c, ADMIN "RemoveKey");
        f->shown.id[0] ^= 1;
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Cancelled");

        for (unsigned i = 0; i < 2; i++) {
                prompt(f, &c, ADMIN "ChangePIN");
                test_tpm_hang_worker(f->tpm, true);
                decide(f, f->pin, f->next, f->next);
                while (!f->tpm->stalled && !c.done)
                        step(f);
                assert(f->manager.worker);
                if (i == 0)
                        c.link = sd_varlink_close_unref(c.link);
                else {
                        manager_invalidate(&f->manager);
                        finish(f, &c, ADMIN "Cancelled");
                }
                while (f->manager.worker)
                        step(f);
                assert(!f->manager.pending && !f->manager.changing);
                assert(test_tpm_idle(f->tpm) == 0);
        }

        /* The worker has finished but the replacement is not yet published. */
        prompt(f, &c, ADMIN "ChangePIN");
        decide(f, f->pin, f->next, f->next);
        while (!f->manager.worker && !c.done)
                step(f);
        assert(f->manager.worker);
        while (f->manager.worker)
                step(f);
        assert(!c.done && f->manager.pending);
        f->session.generation++;
        finish(f, &c, ADMIN "Denied");
        f->lock_on_manifest = true;
        perform(f, ADMIN "ChangePIN", f->pin, f->next, ADMIN "Denied");
        assert(!f->session.unlocked);
        f->lock_on_manifest = false;
        f->session.unlocked = true;
        perform(f, APP "Sign", f->pin, NULL, "");
        assert(test_tpm_failures(f->tpm, 0) == 0);
}

static void test_isolation(Fixture *f) {
        f->session.uid = f->accounts[1].uid;
        test_state(f, "absent", UINT64_MAX);
        perform(f, ADMIN "Enroll", NULL, f->pin, "");
        refuse(f, ADMIN "RemoveKey", ADMIN "KeyUnavailable");
        refuse(f, APP "Sign", APP "KeyUnavailable");
        sd_json_variant_unref(list(f, 0));
        f->session.uid = f->accounts[0].uid;
        test_state(f, "enrolled", 1);
}

static void test_lockout(Fixture *f) {
        Account *a = f->accounts;
        Call c;

        for (unsigned i = 1; i <= 8; i++) {
                perform(f, ADMIN "ChangePIN", f->pin, f->next, ADMIN "Denied");
                assert(test_tpm_failures(f->tpm, i) == 0);
                if (i == 1)
                        perform(f, APP "Sign", f->next, NULL, "");
        }
        refuse(f, ADMIN "ChangePIN", ADMIN "LockedOut");
        perform(f, APP "Sign", f->next, NULL, APP "NotReady");
        perform(f, APP "CreateKey", f->next, NULL, APP "NotReady");
        assert(test_tpm_failures(f->tpm, 8) == 0);
        test_pin_erased(f->pin);
        test_pin_erased(f->next);

        while (sd_varlink_server_current_connections(f->manager.server) ||
               sd_varlink_server_current_connections(f->manager.maintenance))
                step(f);
        assert(manager_stop(&f->manager) == 0);
        f->manager.device = NULL;
        assert(manager_start(&f->manager, f->event) == 0);
        refuse(f, APP "CreateKey", APP "NotReady");
        refuse(f, APP "Sign", APP "NotReady");
        refuse(f, ADMIN "ChangePIN", ADMIN "NotReady");
        perform(f, ADMIN "RemoveKey", NULL, NULL, "");
        refuse(f, ADMIN "RemoveKey", ADMIN "KeyUnavailable");
        test_state(f, "enrolled", 1);
        prompt(f, &c, ADMIN "Reset");
        assert(f->shown.action == ACTION_RESET && f->shown.n_keys == 1 && f->shown.account == a->generation);
        decide(f, NULL, NULL, NULL);
        finish(f, &c, "");
        assert(!a->store && !a->next_generation);
        test_state(f, "absent", UINT64_MAX);
        f->session.uid = f->accounts[1].uid;
        test_state(f, "enrolled", 0);
        f->session.uid = a->uid;
        f->manager.device = &f->tpm->device;
        refuse(f, ADMIN "Enroll", ADMIN "LockedOut");
        assert(test_tpm_failures(f->tpm, 8) == 0);
}

static void test_damaged_entry(Fixture *f) {
        sd_json_variant *reply, *keys, *id;
        uint8_t ids[3][32];
        char path[128], hex[65];
        Call c;
        int fd;

        memcpy(ids[0], f->id, 32);
        for (size_t i = 1; i < 3; i++) {
                perform(f, APP "CreateKey", f->pin, NULL, "");
                memcpy(ids[i], f->id, 32);
        }

        memcpy(f->id, ids[1], 32);
        test_fail_record_read(EIO);
        perform(f, ADMIN "ListKeys", NULL, NULL, ADMIN "NotReady");
        test_fail_record_read(EACCES);
        refuse(f, ADMIN "RemoveKey", ADMIN "NotReady");
        test_fail_record_read(EIO);
        refuse(f, ADMIN "ChangePIN", ADMIN "NotReady");

        for (size_t i = 0; i < sizeof f->id; i++)
                snprintf(hex + i * 2, 3, "%02x", f->id[i]);
        snprintf(path, sizeof path, "uid-%u/%s.key", f->session.uid, hex);
        assert(fstatat(f->directory, path, &unreadable, AT_SYMLINK_NOFOLLOW) == 0);
        perform(f, ADMIN "ListKeys", NULL, NULL, ADMIN "NotReady");
        assert(!unreadable.st_ino);
        reply = list(f, 3);
        keys = sd_json_variant_by_key(reply, "keys");
        for (size_t i = 0; i < 3; i++) {
                sd_json_variant *damaged = sd_json_variant_by_key(sd_json_variant_by_index(keys, i), "damaged");

                assert(sd_json_variant_is_boolean(damaged) && !sd_json_variant_boolean(damaged));
        }
        sd_json_variant_unref(reply);

        assert(renameat(f->directory, path, f->directory, "saved") == 0);
        prompt(f, &c, ADMIN "RemoveKey");
        assert(f->shown.damaged && !f->shown.label[0] && f->shown.name.size == 0);
        assert(memcmp(f->shown.id, ids[1], 32) == 0);
        assert(renameat(f->directory, "saved", f->directory, path) == 0);
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Denied");
        perform(f, APP "Sign", f->pin, NULL, "");

        prompt(f, &c, ADMIN "ChangePIN");
        fd = openat(f->directory, path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
        assert(fd >= 0);
        close(fd);
        decide(f, f->pin, f->next, f->next);
        finish(f, &c, ADMIN "DamagedKey");

        reply = list(f, 3);
        keys = sd_json_variant_by_key(reply, "keys");
        for (size_t i = 0; i < 3; i++) {
                sd_json_variant *entry = sd_json_variant_by_index(keys, i);
                sd_json_variant *damaged = sd_json_variant_by_key(entry, "damaged");

                assert(sd_json_variant_new_base64(&id, ids[i], 32) >= 0);
                assert(sd_json_variant_equal(id, sd_json_variant_by_key(entry, "keyId")));
                sd_json_variant_unref(id);
                assert(sd_json_variant_is_boolean(damaged) && sd_json_variant_boolean(damaged) == (i == 1));
                if (i == 1)
                        assert(sd_json_variant_elements(entry) == 4);
                else {
                        assert(sd_json_variant_is_string(sd_json_variant_by_key(entry, "label")));
                        assert(sd_json_variant_is_string(sd_json_variant_by_key(entry, "fingerprint")));
                }
        }
        sd_json_variant_unref(reply);

        refuse(f, APP "Sign", APP "KeyUnavailable");
        refuse(f, ADMIN "ChangePIN", ADMIN "DamagedKey");
        prompt(f, &c, ADMIN "RemoveKey");
        assert(f->shown.damaged && !f->shown.label[0]);
        f->shown.damaged = false;
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "Cancelled");

        prompt(f, &c, ADMIN "RemoveKey");
        test_fail_record_read(EIO);
        decide(f, NULL, NULL, NULL);
        finish(f, &c, ADMIN "NotReady");
        perform(f, ADMIN "RemoveKey", NULL, NULL, "");
        refuse(f, ADMIN "RemoveKey", ADMIN "KeyUnavailable");
        test_state(f, "enrolled", 2);
        perform(f, ADMIN "ChangePIN", f->pin, f->next, "");
        for (size_t i = 0; i < 3; i += 2) {
                memcpy(f->id, ids[i], 32);
                perform(f, APP "Sign", f->next, NULL, "");
        }
}

static void test_damaged(Fixture *f, int dir, StoreRoot **root) {
        Account *a = f->accounts;
        char path[128];
        int fd;
        Call c;

        snprintf(path, sizeof path, "uid-%u/manifest", a->uid);
        fd = openat(dir, path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
        assert(fd >= 0);
        close(fd);

        for (unsigned i = 0; i < 2; i++) {
                uint64_t generation = a->next_generation;

                if (i > 0) {
                        store_free(a->store);
                        a->store = NULL;
                        store_root_unref(*root);
                        fd = test_credential_new();
                        assert(store_root_open(dir, fd, root) == 0);
                        close(fd);
                        a[0].root = a[1].root = *root;
                        assert(store_account_open(*root, a->uid, a->generation, NULL, &a->store) < 0);
                }
                test_state(f, "damaged", UINT64_MAX);
                if (i == 0) {
                        char name[32];

                        snprintf(name, sizeof name, "uid-%u", a->uid);
                        prompt(f, &c, ADMIN "Reset");
                        assert(renameat(dir, name, dir, "original") == 0);
                        assert(mkdirat(dir, name, 0700) == 0);
                        decide(f, NULL, NULL, NULL);
                        finish(f, &c, ADMIN "Denied");
                        assert(unlinkat(dir, name, AT_REMOVEDIR) == 0);
                        assert(renameat(dir, "original", dir, name) == 0);
                }
                refuse(f, ADMIN "Enroll", ADMIN "AlreadyEnrolled");
                refuse(f, ADMIN "ChangePIN", ADMIN "NotReady");
                prompt(f, &c, ADMIN "Reset");
                assert(f->shown.state == ACCOUNT_DAMAGED && f->shown.n_keys == UINT64_MAX);
                decide(f, NULL, NULL, NULL);
                finish(f, &c, "");
                assert(!a->store && a->generation == generation);
                refuse(f, APP "Sign", APP "KeyUnavailable");
                perform(f, ADMIN "Enroll", NULL, f->pin, "");
                assert(store_matches(a->store, a->uid, generation));
                perform(f, APP "CreateKey", f->pin, NULL, "");
                a->next_generation = generation + 2;
        }
}

static void run_client(Fixture *f, const char *path, const char *verb, const char *id, Action expected,
                       const char *pin, const char *next) {
        const char *client = getenv("TEST_KEY_CLIENT");
        int status;
        pid_t pid;

        assert(client && *client);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                execl(client, client, "--socket", path, verb, id, (char*) NULL);
                _exit(EXIT_FAILURE);
        }

        while (f->channel < 0) {
                assert(waitpid(pid, &status, WNOHANG) == 0);
                assert(sd_event_run(f->event, 5000000) > 0);
        }
        assert(f->shown.pid == pid && f->shown.action == expected);
        decide(f, pin, next, next);
        while (sd_varlink_server_current_connections(f->manager.maintenance))
                step(f);
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_client(Fixture *f, const char *test_root) {
        sd_json_variant *id;
        char path[128];

        assert(snprintf(path, sizeof path, "%s/maintenance", test_root) < (int) sizeof path);
        assert(sd_varlink_server_listen_address(f->manager.maintenance, path, 0600) >= 0);
        run_client(f, path, "status", NULL, ACTION_STATE, NULL, NULL);
        run_client(f, path, "enroll", NULL, ACTION_ENROLL, NULL, f->pin);
        perform(f, APP "CreateKey", f->pin, NULL, "");
        run_client(f, path, "list", NULL, ACTION_LIST, NULL, NULL);
        run_client(f, path, "change-pin", NULL, ACTION_CHANGE, f->pin, f->next);
        assert(sd_json_variant_new_base64(&id, f->id, sizeof f->id) >= 0);
        run_client(f, path, "remove", sd_json_variant_string(id), ACTION_REMOVE, NULL, NULL);
        sd_json_variant_unref(id);
        run_client(f, path, "reset", NULL, ACTION_RESET, NULL, NULL);
        assert(f->accounts[0].generation == 44 && !f->accounts[0].store);
        f->accounts[0].next_generation = 46;
}

void test_maintenance(TestTpm *tpm, const char *pin, const char *test_root, bool large) {
        Fixture f = {
                .manager = {
                        .device = &tpm->device, .timeout_usec = 60000000,
                        .lookup = lookup, .enumerate = enumerate, .manage = manage,
                        .present = present, .userdata = &f,
                },
                .session = {
                        .uid = getuid(), .id = 1, .generation = 1,
                        .local = true, .active = true, .unlocked = true, .user = true,
                },
                .channel = -1, .pin = pin, .tpm = tpm,
        };
        char next[33] = {};
        StoreRoot *root;
        int dir, fd;

        assert(getentropy(next, 32) == 0);
        for (size_t i = 0; i < 32; i++)
                next[i] = '0' + (unsigned char) next[i] % 10;
        f.next = next;
        dir = open(test_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        assert(dir >= 0 && mkdirat(dir, "accounts", 0700) == 0);
        fd = openat(dir, "accounts", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        f.directory = fd;
        close(dir);
        dir = test_credential_new();
        assert(fd >= 0 && store_root_open(fd, dir, &root) == 0);
        close(dir);
        for (size_t i = 0; i < 2; i++)
                f.accounts[i] = (Account) {
                        .uid = getuid() + i, .generation = 42 + i, .next_generation = 44 + i, .root = root,
                };
        assert(sd_event_new(&f.event) >= 0);
        assert(manager_start(&f.manager, f.event) == 0);
        if (!large) {
                test_managed(&f);
                test_client(&f, test_root);
                test_approval(&f);
                test_protection(&f, false);
        }
        perform(&f, ADMIN "Enroll", NULL, pin, "");
        test_pin_erased(pin);
        test_state(&f, "enrolled", 0);
        refuse(&f, ADMIN "Enroll", ADMIN "AlreadyEnrolled");
        perform(&f, APP "CreateKey", pin, NULL, "");
        if (!large) {
                test_availability(&f);
                test_protection(&f, true);
                test_cancel(&f);
                test_damaged_entry(&f);
                test_damaged(&f, fd, &root);
                test_isolation(&f);
        }
        test_rotation(&f, large ? 256 : 2);
        if (!large)
                test_lockout(&f);

        while (sd_varlink_server_current_connections(f.manager.server) ||
               sd_varlink_server_current_connections(f.manager.maintenance))
                step(&f);
        assert(manager_stop(&f.manager) == 0);
        assert(test_tpm_idle(tpm) == 0);
        sd_event_unref(f.event);
        for (size_t i = 0; i < 2; i++)
                store_free(f.accounts[i].store);
        store_root_unref(root);
        close(fd);
        explicit_bzero(next, sizeof next);
}
