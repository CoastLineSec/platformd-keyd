/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "session.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <systemd/sd-login.h>

#define LOGIN "org.freedesktop.login1"
#define LOGIN_PATH "/org/freedesktop/login1"
#define BUS "org.freedesktop.DBus"
#define BUS_PATH "/org/freedesktop/DBus"
#define BUS_TIMEOUT_USEC 50000U
#define SIGNAL(sender, path, interface, member) \
        "type='signal',sender='" sender "',path_namespace='" path "',interface='" interface "',member='" member "'"

struct SessionMonitor {
        Manager *manager;
        sd_event *event;
        sd_bus *bus;
        char *owner;
        bool sleeping, disconnected;
        uint64_t generation;
        Session sessions[16];
};

static bool relevant_change(sd_bus_message *m) {
        const char *name;
        int r;

        if (sd_bus_message_read(m, "s", &name) <= 0 || strcmp(name, LOGIN ".Session") != 0)
                return false;
        if (sd_bus_message_enter_container(m, 'a', "{sv}") <= 0)
                return true;
        while ((r = sd_bus_message_enter_container(m, 'e', "sv")) > 0) {
                if (sd_bus_message_read(m, "s", &name) <= 0 ||
                    strcmp(name, "Active") == 0 || strcmp(name, "State") == 0 ||
                    strcmp(name, "Class") == 0 || strcmp(name, "LockedHint") == 0 ||
                    sd_bus_message_skip(m, "v") < 0 || sd_bus_message_exit_container(m) < 0)
                        return true;
        }
        return r < 0 || sd_bus_message_exit_container(m) < 0 ||
               sd_bus_message_enter_container(m, 'a', "s") <= 0 || sd_bus_message_at_end(m, false) <= 0;
}

static uint64_t session_number(const char *id);

static int on_change(sd_bus_message *message, void *userdata, sd_bus_error *error) {
        SessionMonitor *m = userdata;
        const char *sender = sd_bus_message_get_sender(message);
        uint64_t id = 0;

        if (sd_bus_message_is_signal(message, BUS ".Local", "Disconnected") > 0) {
                if (sd_bus_is_open(m->bus) > 0)
                        return 0;
                m->disconnected = true;
        } else if (sd_bus_message_is_signal(message, BUS, "NameOwnerChanged") > 0) {
                if (!sender || strcmp(sender, BUS) != 0)
                        return 0;
        } else {
                if (!sender || !m->owner || strcmp(sender, m->owner) != 0)
                        return 0;
                if (sd_bus_message_is_signal(message, LOGIN ".Manager", "PrepareForSleep") > 0) {
                        int sleeping;

                        m->sleeping = sd_bus_message_has_signature(message, "b") <= 0 ||
                                      sd_bus_message_read(message, "b", &sleeping) <= 0 || sleeping;
                } else if (sd_bus_message_is_signal(message, LOGIN ".Manager", "SessionRemoved") > 0 ||
                           sd_bus_message_is_signal(message, LOGIN ".Manager", "SessionNew") > 0) {
                        const char *name;

                        if (sd_bus_message_read(message, "so", &name, NULL) > 0)
                                id = session_number(name);
                } else {
                        char *name = NULL;

                        if (sd_bus_message_is_signal(message, BUS ".Properties", "PropertiesChanged") > 0 &&
                            !relevant_change(message))
                                return 0;
                        if (sd_bus_path_decode(sd_bus_message_get_path(message), LOGIN_PATH "/session", &name) > 0) {
                                id = session_number(name);
                                free(name);
                        }
                        if (id) {
                                /* A lock cancels approval, not the registration of the session agent. */
                                manager_cancel_session(m->manager, id);
                                return 0;
                        }
                }
        }
        if (m->disconnected || sd_bus_message_is_signal(message, BUS, "NameOwnerChanged") > 0) {
                free(m->owner);
                m->owner = NULL;
                m->sleeping = false;
        }

        if (!id)
                m->generation++;
        manager_invalidate_session(m->manager, id);
        return 0;
}

static int connect_bus(SessionMonitor *m) {
        static const char *const matches[] = {
                SIGNAL(BUS ".Local", BUS_PATH "/Local", BUS ".Local", "Disconnected"),
                SIGNAL(BUS, BUS_PATH, BUS, "NameOwnerChanged") ",arg0='" LOGIN "'",
                SIGNAL(LOGIN, LOGIN_PATH, LOGIN ".Manager", "PrepareForSleep"),
                SIGNAL(LOGIN, LOGIN_PATH, LOGIN ".Manager", "SessionNew"),
                SIGNAL(LOGIN, LOGIN_PATH, LOGIN ".Manager", "SessionRemoved"),
                SIGNAL(LOGIN, LOGIN_PATH "/session", LOGIN ".Session", "Lock"),
                SIGNAL(LOGIN, LOGIN_PATH "/session", BUS ".Properties", "PropertiesChanged"),
        };
        sd_bus *bus;
        int r;

        r = sd_bus_open_system(&bus);
        if (r < 0)
                return r;
        r = sd_bus_set_method_call_timeout(bus, BUS_TIMEOUT_USEC);
        for (size_t i = 0; r >= 0 && i < sizeof matches / sizeof matches[0]; i++)
                r = sd_bus_add_match(bus, NULL, matches[i], on_change, m);
        if (r >= 0)
                r = sd_bus_attach_event(bus, m->event, SD_EVENT_PRIORITY_IMPORTANT);
        if (r < 0) {
                sd_bus_close_unref(bus);
                return r;
        }
        sd_bus_close_unref(m->bus);
        m->bus = bus;
        m->disconnected = false;
        return 0;
}

int session_monitor_new(sd_event *event, Manager *manager, SessionMonitor **ret) {
        SessionMonitor *m;
        int r;

        m = calloc(1, sizeof *m);
        if (!m)
                return -ENOMEM;
        m->manager = manager;
        m->event = event;
        m->generation = 1;
        r = connect_bus(m);
        if (r < 0) {
                free(m);
                return r;
        }
        *ret = m;
        return 0;
}

void session_monitor_free(SessionMonitor *m) {
        if (!m)
                return;
        sd_bus_close_unref(m->bus);
        free(m->owner);
        free(m);
}

sd_bus* session_bus(SessionMonitor *m) {
        if (m->disconnected && connect_bus(m) < 0)
                return NULL;
        return sd_bus_is_ready(m->bus) > 0 ? m->bus : NULL;
}

static int monitor_ready(SessionMonitor *m) {
        int sleeping, r;

        if (!session_bus(m) || m->sleeping)
                return -EHOSTDOWN;
        if (!m->owner) {
                sd_bus_message *reply = NULL;
                const char *owner;

                r = sd_bus_call_method(m->bus, BUS, BUS_PATH, BUS, "GetNameOwner", NULL, &reply, "s", LOGIN);
                if (r < 0)
                        return r;
                if (sd_bus_message_read(reply, "s", &owner) > 0 && owner[0] == ':')
                        m->owner = strdup(owner);
                sd_bus_message_unref(reply);
                if (!m->owner)
                        return -EIO;
        }

        r = sd_bus_get_property_trivial(m->bus, m->owner, LOGIN_PATH, LOGIN ".Manager",
                                        "PreparingForSleep", NULL, 'b', &sleeping);
        if (r < 0)
                return r;
        return sleeping ? -EHOSTDOWN : 0;
}

/* logind uses the decimal audit ID or a separate c-prefixed counter. */
static uint64_t session_number(const char *id) {
        bool counter = id[0] == 'c';
        const char *digits = id + counter;
        uint64_t n;

        if (!*digits || (digits[0] == '0' && digits[1]) || digits[strspn(digits, "0123456789")])
                return 0;
        n = strtoull(digits, NULL, 10);
        return n >= UINT64_MAX / 2 ? 0 : (n + 1) * 2 + counter;
}

static int parse_session(sd_bus_message *reply, const char *id, Session *ret) {
        const char *name = NULL, *seat = NULL, *class = NULL, *state = NULL;
        int active = -1, locked = -1, remote = -1, r;
        uint32_t uid = UINT32_MAX;

        if (sd_bus_message_enter_container(reply, 'a', "{sv}") <= 0)
                return -EBADMSG;
        while ((r = sd_bus_message_enter_container(reply, 'e', "sv")) > 0) {
                const char *key;

                if (sd_bus_message_read(reply, "s", &key) <= 0)
                        return -EBADMSG;
                if (strcmp(key, "Id") == 0)
                        r = sd_bus_message_read(reply, "v", "s", &name);
                else if (strcmp(key, "Seat") == 0)
                        r = sd_bus_message_read(reply, "v", "(so)", &seat, NULL);
                else if (strcmp(key, "User") == 0)
                        r = sd_bus_message_read(reply, "v", "(uo)", &uid, NULL);
                else if (strcmp(key, "Class") == 0)
                        r = sd_bus_message_read(reply, "v", "s", &class);
                else if (strcmp(key, "State") == 0)
                        r = sd_bus_message_read(reply, "v", "s", &state);
                else if (strcmp(key, "Active") == 0)
                        r = sd_bus_message_read(reply, "v", "b", &active);
                else if (strcmp(key, "Remote") == 0)
                        r = sd_bus_message_read(reply, "v", "b", &remote);
                else if (strcmp(key, "LockedHint") == 0)
                        r = sd_bus_message_read(reply, "v", "b", &locked);
                else
                        r = sd_bus_message_skip(reply, "v");
                if (r < 0 || sd_bus_message_exit_container(reply) < 0)
                        return -EBADMSG;
        }
        if (r < 0 || !name || strcmp(name, id) != 0 || !seat || !class || !state ||
            uid == UINT32_MAX || active < 0 || locked < 0 || remote < 0)
                return -EBADMSG;
        *ret = (Session) {
                .id = session_number(name),
                .uid = uid,
                .local = !remote && seat[0],
                .user = strcmp(class, "user") == 0,
                .active = active && strcmp(state, "active") == 0,
                .unlocked = !locked,
        };
        return ret->id ? 0 : -EBADMSG;
}

static int read_session(SessionMonitor *m, const char *id, Session *ret) {
        sd_bus_message *reply = NULL;
        uint64_t queued;
        char *path = NULL;
        int r;

        r = sd_bus_path_encode(LOGIN_PATH "/session", id, &path);
        if (r < 0)
                return r;
        r = sd_bus_call_method(m->bus, m->owner, path, BUS ".Properties", "GetAll", NULL, &reply, "s", LOGIN ".Session");
        free(path);
        if (r < 0)
                return r;
        r = parse_session(reply, id, ret);
        sd_bus_message_unref(reply);
        if (r < 0)
                return r;

        /* A synchronous call may have queued a lock or an owner change. */
        if (sd_bus_get_n_queued_read(m->bus, &queued) < 0 || queued)
                return -EAGAIN;
        ret->generation = m->generation;
        return 0;
}

int session_lookup(SessionMonitor *m, pid_t pid, Session *ret) {
        char *id = NULL;
        int r;

        r = sd_pid_get_session(pid, &id);
        if (r < 0)
                return r;
        r = monitor_ready(m);
        if (r >= 0)
                r = read_session(m, id, ret);
        free(id);

        /* Only absence of a session on the peer permits enumeration. */
        return r == -ENODATA ? -EIO : r;
}

int session_enumerate(SessionMonitor *m, uid_t uid, const Session **ret, size_t *ret_n) {
        char **ids = NULL;
        int r, n;

        r = monitor_ready(m);
        if (r < 0)
                return r;
        n = sd_uid_get_sessions(uid, true, &ids);
        if (n < 0)
                return n;
        if ((size_t) n > sizeof m->sessions / sizeof m->sessions[0])
                r = -E2BIG;
        for (int i = 0; i < n; i++) {
                if (r >= 0)
                        r = read_session(m, ids[i], m->sessions + i);
                free(ids[i]);
        }
        free(ids);
        if (r < 0)
                return r;

        *ret = m->sessions;
        *ret_n = (size_t) n;
        return 0;
}
