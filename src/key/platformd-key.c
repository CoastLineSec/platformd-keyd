/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "key-label.h"

#include <inttypes.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <systemd/sd-json.h>
#include <systemd/sd-varlink.h>

#define MAINTENANCE "io.platformd.Key.Maintenance."
#define MAINTENANCE_SOCKET "/run/platformd-keyd/io.platformd.Key.Maintenance"
#define USEC_PER_SEC UINT64_C(1000000)

static const struct {
        const char *verb, *method;
} verbs[] = {
        { "status",     MAINTENANCE "GetState"  },
        { "enroll",     MAINTENANCE "Enroll"    },
        { "change-pin", MAINTENANCE "ChangePIN" },
        { "list",       MAINTENANCE "ListKeys"  },
        { "remove",     MAINTENANCE "RemoveKey" },
        { "reset",      MAINTENANCE "Reset"     },
};

static const char *error_message(const char *id) {
        static const struct {
                const char *id, *message;
        } errors[] = {
                { MAINTENANCE "AlreadyEnrolled",  "Account already enrolled." },
                { MAINTENANCE "NotEnrolled",      "Account not enrolled." },
                { MAINTENANCE "NotReady",         "Key service not ready." },
                { MAINTENANCE "ParentUnavailable", "TPM storage parent missing or changed." },
                { MAINTENANCE "KeyUnavailable",   "Key unavailable." },
                { MAINTENANCE "DamagedKey",       "Remove the damaged key before changing the PIN." },
                { MAINTENANCE "UnsuitableTPM",    "The administrator must configure TPM lockout authorization "
                                                  "and dictionary attack protection." },
                { MAINTENANCE "LockedOut",        "TPM locked out." },
                { MAINTENANCE "Busy",             "Key service busy." },
                { MAINTENANCE "Cancelled",        "Operation cancelled." },
                { MAINTENANCE "Denied",           "Operation denied." },
                { MAINTENANCE "TimedOut",         "Operation timed out." },
                { MAINTENANCE "Unsupported",      "Operation not supported." },
                { MAINTENANCE "StorageUncertain", "Key store update not confirmed." },
        };

        for (size_t i = 0; i < sizeof errors / sizeof errors[0]; i++)
                if (strcmp(errors[i].id, id) == 0)
                        return errors[i].message;
        return "Key service request failed.";
}

static bool id_is_valid(sd_json_variant *id) {
        sd_json_variant *encoded = NULL;
        void *p = NULL;
        size_t n;
        bool valid;

        if (!sd_json_variant_is_string(id) || strlen(sd_json_variant_string(id)) != 44 ||
            sd_json_variant_unbase64(id, &p, &n) < 0)
                return false;

        valid = n == 32 && sd_json_variant_new_base64(&encoded, p, n) >= 0 && sd_json_variant_equal(id, encoded);
        sd_json_variant_unref(encoded);
        free(p);
        return valid;
}

static const char *string_field(sd_json_variant *v, const char *key) {
        sd_json_variant *s = sd_json_variant_by_key(v, key);
        return sd_json_variant_is_string(s) ? sd_json_variant_string(s) : NULL;
}

static bool show_state(sd_json_variant *reply) {
        const char *state = string_field(reply, "state");
        sd_json_variant *n = sd_json_variant_by_key(reply, "nKeys");

        if (!state)
                return false;
        if (strcmp(state, "enrolled") == 0) {
                if (sd_json_variant_elements(reply) != 4 || !sd_json_variant_is_unsigned(n) ||
                    sd_json_variant_type(n) == SD_JSON_VARIANT_REAL || sd_json_variant_unsigned(n) > 256)
                        return false;
                printf("State: enrolled\nKeys: %" PRIu64 "\n", sd_json_variant_unsigned(n));
        } else {
                if (sd_json_variant_elements(reply) != 2 ||
                    (strcmp(state, "absent") != 0 && strcmp(state, "damaged") != 0))
                        return false;
                printf("State: %s\n", state);
        }
        return true;
}

static bool list_keys(sd_json_variant *reply) {
        sd_json_variant *keys = sd_json_variant_by_key(reply, "keys");

        if (sd_json_variant_elements(reply) != 2 || !sd_json_variant_is_array(keys) ||
            sd_json_variant_elements(keys) > 256)
                return false;

        for (size_t i = 0; i < sd_json_variant_elements(keys); i++) {
                sd_json_variant *key = sd_json_variant_by_index(keys, i);
                sd_json_variant *damaged = sd_json_variant_by_key(key, "damaged");

                if (!sd_json_variant_is_object(key) || !sd_json_variant_is_boolean(damaged) ||
                    !id_is_valid(sd_json_variant_by_key(key, "keyId")))
                        return false;
                if (sd_json_variant_boolean(damaged)) {
                        if (sd_json_variant_elements(key) != 4)
                                return false;
                } else {
                        const char *fingerprint = string_field(key, "fingerprint");

                        if (sd_json_variant_elements(key) != 8 || !label_is_valid(string_field(key, "label")) ||
                            !fingerprint || strlen(fingerprint) != 64 || strspn(fingerprint, "0123456789abcdef") != 64)
                                return false;
                }
                for (size_t j = 0; j < i; j++)
                        if (strcmp(string_field(key, "keyId"), string_field(sd_json_variant_by_index(keys, j), "keyId")) == 0)
                                return false;
        }

        puts("KEY ID\tSTATE\tSHA256\tLABEL");
        for (size_t i = 0; i < sd_json_variant_elements(keys); i++) {
                sd_json_variant *key = sd_json_variant_by_index(keys, i);
                bool damaged = sd_json_variant_boolean(sd_json_variant_by_key(key, "damaged"));

                printf("%s\t%s\t%s\t%s\n", string_field(key, "keyId"), damaged ? "damaged" : "ok",
                       damaged ? "-" : string_field(key, "fingerprint"), damaged ? "-" : string_field(key, "label"));
        }
        return true;
}

static bool verify_peer(sd_varlink *link, uid_t uid) {
        union {
                struct cmsghdr header;
                uint8_t buffer[CMSG_SPACE(sizeof(struct ucred))];
        } control;
        struct ucred listener, sender;
        socklen_t size = sizeof listener;
        int fd = sd_varlink_get_fd(link);
        char byte;
        struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
        struct msghdr msg = {
                .msg_iov = &iov,
                .msg_iovlen = 1,
                .msg_control = control.buffer,
                .msg_controllen = sizeof control.buffer,
        };
        struct cmsghdr *c;

        if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &listener, &size) < 0 || size != sizeof listener ||
            (listener.uid != uid && !(listener.uid == 0 && listener.pid == 1)))
                return false;

        /* With socket activation SO_PEERCRED identifies the manager. Check
         * the sender of the first reply before sending a maintenance request. */
        if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &(int) { 1 }, sizeof(int)) < 0 ||
            sd_varlink_set_relative_timeout(link, 30 * USEC_PER_SEC) < 0 ||
            sd_varlink_invoke(link, "org.varlink.service.GetInfo", NULL) < 0 ||
            sd_varlink_flush(link) < 0 || sd_varlink_wait(link, 30 * USEC_PER_SEC) <= 0 ||
            recvmsg(fd, &msg, MSG_PEEK | MSG_DONTWAIT | MSG_CMSG_CLOEXEC) != 1 || (msg.msg_flags & MSG_CTRUNC))
                return false;
        c = CMSG_FIRSTHDR(&msg);
        if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_CREDENTIALS ||
            c->cmsg_len != CMSG_LEN(sizeof sender))
                return false;
        memcpy(&sender, CMSG_DATA(c), sizeof sender);
        if (sender.uid != uid || sender.pid <= 0 ||
            setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &(int) { 0 }, sizeof(int)) < 0)
                return false;

        while (sd_varlink_is_idle(link) == 0) {
                int r = sd_varlink_process(link);

                if (r < 0 || (r == 0 && sd_varlink_wait(link, 30 * USEC_PER_SEC) <= 0))
                        return false;
        }
        return sd_varlink_is_connected(link) > 0;
}

static int run(const char *path, const char *method, sd_json_variant *parameters) {
        sd_json_variant *reply = NULL;
        sd_varlink *link = NULL;
        const char *error = NULL;
        uint64_t timeout = strcmp(method, MAINTENANCE "ChangePIN") == 0 ? 900 : 90;
        struct passwd *pw = getpwnam("platformd-keyd");
        uid_t uid = pw ? pw->pw_uid : (uid_t) -1;
        bool ok = false;

        if (uid == (uid_t) -1 || sd_varlink_connect_address(&link, path) < 0 || !verify_peer(link, uid))
                fputs("Failed to connect to the key service.\n", stderr);
        else if (sd_varlink_set_relative_timeout(link, timeout * USEC_PER_SEC) < 0 ||
                 sd_varlink_call(link, method, parameters, &reply, &error) < 0)
                fputs("Key service request failed.\n", stderr);
        else if (error)
                fprintf(stderr, "%s\n", error_message(error));
        else {
                if (strcmp(method, MAINTENANCE "GetState") == 0)
                        ok = show_state(reply);
                else if (strcmp(method, MAINTENANCE "ListKeys") == 0)
                        ok = list_keys(reply);
                else
                        ok = sd_json_variant_is_blank_object(reply);
                if (!ok)
                        fputs("Invalid key service reply.\n", stderr);
        }

        sd_varlink_close_unref(link);
        return ok && fflush(stdout) == 0 && !ferror(stdout) ? EXIT_SUCCESS : EXIT_FAILURE;
}

static void help(FILE *f) {
        fputs("platformd-key [--socket PATH] COMMAND\n\n"
              "Manage application signing keys.\n\n"
              "  status       Show account state\n"
              "  enroll       Set the initial PIN\n"
              "  change-pin   Change the PIN\n"
              "  list         List signing keys\n"
              "  remove ID    Remove a signing key\n"
              "  reset        Remove the account and all its keys\n", f);
}

int main(int argc, char **argv) {
        sd_json_variant *parameters = NULL;
        const char *path = MAINTENANCE_SOCKET, *method = NULL;
        int index = 1, r;

        if (argc == 2 && strcmp(argv[1], "--help") == 0) {
                help(stdout);
                return EXIT_SUCCESS;
        }
        if (argc >= 4 && strcmp(argv[1], "--socket") == 0 && argv[2][0] == '/') {
                path = argv[2];
                index = 3;
        }
        if (argc > index)
                for (size_t i = 0; i < sizeof verbs / sizeof verbs[0]; i++)
                        if (strcmp(verbs[i].verb, argv[index]) == 0) {
                                method = verbs[i].method;
                                break;
                        }
        if (!method || argc != index + (strcmp(method, MAINTENANCE "RemoveKey") == 0 ? 2 : 1)) {
                help(stderr);
                return EXIT_FAILURE;
        }

        if (argc == index + 2 &&
            (sd_json_buildo(&parameters, SD_JSON_BUILD_PAIR_STRING("keyId", argv[index + 1])) < 0 ||
             !id_is_valid(sd_json_variant_by_key(parameters, "keyId")))) {
                sd_json_variant_unref(parameters);
                fputs("Invalid key identifier.\n", stderr);
                return EXIT_FAILURE;
        }

        r = run(path, method, parameters);
        sd_json_variant_unref(parameters);
        return r;
}
