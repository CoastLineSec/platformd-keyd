/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "session.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOGIN "org.freedesktop.login1"
#define PATH "/org/freedesktop/login1"
#define SESSION PATH "/session/_31"
#define PROPERTIES "org.freedesktop.DBus.Properties"

static int lookup_error, n_sessions = 2;
static uint64_t invalidated;
static unsigned invalidations;
static bool bus_down, retained;

int __wrap_sd_bus_open_system(sd_bus **ret) {
        return bus_down ? -ENOTCONN : sd_bus_open_user(ret);
}

int __wrap_sd_pid_get_session(pid_t pid, char **ret) {
        assert(pid == getpid());
        if (lookup_error)
                return lookup_error;
        *ret = strdup("1");
        return *ret ? 0 : -ENOMEM;
}

int __wrap_sd_uid_get_sessions(uid_t uid, int active, char ***ret) {
        assert(uid == 1000 && active > 0);
        if (n_sessions < 0)
                return n_sessions;
        *ret = calloc(n_sessions + 1, sizeof(char*));
        assert(*ret);
        for (int i = 0; i < n_sessions; i++) {
                (*ret)[i] = strdup(i == 0 ? "1" : "c1");
                assert((*ret)[i]);
        }
        return n_sessions;
}

void manager_invalidate_session(Manager *manager, uint64_t id) {
        retained = false;
        invalidated = id;
        invalidations++;
}

void manager_cancel_session(Manager *manager, uint64_t id) {
        manager_invalidate_session(manager, id);
        retained = true;
}

enum {
        READY, REMOTE, LOCKED, CLOSING, INACTIVE, GREETER, NO_SEAT, MISSING, WRONG_ID,
        SLEEPING, UNKNOWN, LOCK, CHANGE, IDLE, REMOVE, NEW, SLEEP, RESUME, MALFORMED,
        INVALIDATE, ACTIVE_CHANGE, CLASS_CHANGE, STATE_CHANGE,
        RACE, RELEASE, ACQUIRE, QUIT,
};

static int mock_logind(sd_bus_message *m, void *userdata, sd_bus_error *error) {
        static uint32_t state;
        sd_bus *bus = sd_bus_message_get_bus(m);

        if (sd_bus_message_is_method_call(m, "io.platformd.Test", "SetState") > 0) {
                assert(sd_bus_message_read(m, "u", &state) > 0);
                switch (state) {
                case LOCK:
                        assert(sd_bus_emit_signal(bus, SESSION, LOGIN ".Session", "Lock", "") >= 0);
                        break;
                case CHANGE:
                case IDLE:
                case ACTIVE_CHANGE:
                case CLASS_CHANGE:
                case STATE_CHANGE:
                        assert(sd_bus_emit_signal(bus, SESSION, PROPERTIES, "PropertiesChanged", "sa{sv}as",
                                                  LOGIN ".Session", 1, state == IDLE ? "IdleHint" :
                                                  state == ACTIVE_CHANGE ? "Active" : state == CLASS_CHANGE ? "Class" :
                                                  state == STATE_CHANGE ? "State" : "LockedHint",
                                                  "b", 1, 0) >= 0);
                        break;
                case INVALIDATE:
                        assert(sd_bus_emit_signal(bus, SESSION, PROPERTIES, "PropertiesChanged", "sa{sv}as",
                                                  LOGIN ".Session", 0, 1, "Active") >= 0);
                        break;
                case REMOVE:
                case NEW:
                        assert(sd_bus_emit_signal(bus, PATH, LOGIN ".Manager", state == NEW ? "SessionNew" : "SessionRemoved",
                                                  "so", "1", SESSION) >= 0);
                        break;
                case SLEEP:
                case RESUME:
                case MALFORMED:
                        assert(sd_bus_emit_signal(bus, PATH, LOGIN ".Manager", "PrepareForSleep",
                                                  state == MALFORMED ? "u" : "b", state == SLEEP) >= 0);
                        break;
                case RELEASE:
                        assert(sd_bus_release_name(bus, LOGIN) >= 0);
                        break;
                case ACQUIRE:
                        assert(sd_bus_request_name(bus, LOGIN, 0) >= 0);
                        break;
                case QUIT:
                        assert(sd_event_exit(sd_bus_get_event(bus), 0) >= 0);
                        break;
                }
                return sd_bus_reply_method_return(m, "");
        }
        if (sd_bus_message_is_method_call(m, PROPERTIES, "Get") > 0) {
                const char *interface, *key;

                assert(sd_bus_message_read(m, "ss", &interface, &key) > 0);
                assert(strcmp(interface, LOGIN ".Manager") == 0 && strcmp(key, "PreparingForSleep") == 0);
                if (state == UNKNOWN)
                        return sd_bus_reply_method_errno(m, ENODATA, NULL);
                return sd_bus_reply_method_return(m, "v", "b", state == SLEEPING);
        }
        if (sd_bus_message_is_method_call(m, PROPERTIES, "GetAll") > 0) {
                bool second = strcmp(sd_bus_message_get_path(m), SESSION) != 0;

                if (state == RACE)
                        assert(sd_bus_emit_signal(bus, SESSION, LOGIN ".Session", "Lock", "") >= 0);
                return sd_bus_reply_method_return(m, "a{sv}", 9,
                                                  "Id", "s", second || state == WRONG_ID ? "c1" : "1",
                                                  "Name", "s", "test",
                                                  "User", "(uo)", 1000U, PATH "/user/_31000",
                                                  "Seat", "(so)", state == NO_SEAT ? "" : "seat0", PATH "/seat/seat0",
                                                  "Class", "s", state == GREETER ? "greeter" : "user",
                                                  "State", "s", state == CLOSING ? "closing" : "active",
                                                  "Remote", "b", second || state == REMOTE,
                                                  "Active", "b", state != INACTIVE,
                                                  state == MISSING ? "IdleHint" : "LockedHint", "b", state == LOCKED);
        }
        return 0;
}

static void serve(int fd) {
        sd_bus *bus;
        sd_event *event;
        const char *name;

        assert(sd_bus_open_user(&bus) >= 0);
        assert(sd_bus_set_exit_on_disconnect(bus, true) >= 0);
        assert(sd_bus_request_name(bus, LOGIN, 0) >= 0);
        assert(sd_bus_add_filter(bus, NULL, mock_logind, NULL) >= 0);
        assert(sd_event_new(&event) >= 0);
        assert(sd_bus_attach_event(bus, event, SD_EVENT_PRIORITY_NORMAL) >= 0);
        assert(sd_bus_get_unique_name(bus, &name) >= 0);
        assert(write(fd, name, strlen(name) + 1) == (ssize_t) strlen(name) + 1);
        close(fd);
        assert(sd_event_loop(event) >= 0);
        sd_bus_flush_close_unref(bus);
        sd_event_unref(event);
}

static sd_bus *control;
static char owner[64];
static sd_event *event;

static void set_state(uint32_t state) {
        assert(sd_bus_call_method(control, owner, "/", "io.platformd.Test", "SetState", NULL, NULL, "u", state) >= 0);
}

static void expect_change(uint32_t state, uint64_t id) {
        unsigned n = invalidations;

        set_state(state);
        while (n == invalidations)
                assert(sd_event_run(event, 2000000) > 0);
        assert(invalidated == id);
}

int main(void) {
        Manager manager = {};
        const char *recipient;
        SessionMonitor *monitor;
        Session s;
        const Session *sessions;
        uint64_t id, generation;
        size_t n;
        pid_t pid;
        int status, p[2];

        assert(getenv("DBUS_SESSION_BUS_ADDRESS"));
        assert(pipe(p) >= 0);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                close(p[0]);
                serve(p[1]);
                return 0;
        }
        close(p[1]);
        assert(read(p[0], owner, sizeof owner) > 0);
        close(p[0]);

        assert(sd_event_new(&event) >= 0);
        assert(sd_bus_open_user(&control) >= 0);
        set_state(SLEEPING);
        assert(session_monitor_new(event, &manager, &monitor) == 0);
        assert(session_lookup(monitor, getpid(), &s) == -EHOSTDOWN);
        set_state(UNKNOWN);
        assert(session_lookup(monitor, getpid(), &s) == -EIO);
        set_state(READY);
        while (sd_event_run(event, 0) > 0)
                ;
        assert(session_lookup(monitor, getpid(), &s) == 0);
        assert(s.uid == 1000 && s.id && s.generation && s.user && s.local && s.active && s.unlocked);
        id = s.id;
        generation = s.generation;

        for (uint32_t state = REMOTE; state <= NO_SEAT; state++) {
                set_state(state);
                assert(session_lookup(monitor, getpid(), &s) == 0);
                assert(!(s.user && s.local && s.active && s.unlocked));
        }
        set_state(MISSING);
        assert(session_lookup(monitor, getpid(), &s) == -EBADMSG);
        set_state(WRONG_ID);
        assert(session_lookup(monitor, getpid(), &s) == -EBADMSG);

        set_state(READY);
        lookup_error = -EIO;
        assert(session_lookup(monitor, getpid(), &s) == -EIO);
        lookup_error = -ENODATA;
        assert(session_lookup(monitor, getpid(), &s) == -ENODATA);
        assert(session_enumerate(monitor, 1000, &sessions, &n) == 0);
        assert(n == 2 && sessions[0].local && !sessions[1].local && sessions[0].id != sessions[1].id);
        n_sessions = 17;
        assert(session_enumerate(monitor, 1000, &sessions, &n) == -E2BIG);
        n_sessions = -EIO;
        assert(session_enumerate(monitor, 1000, &sessions, &n) == -EIO);
        lookup_error = 0;

        assert(sd_bus_get_unique_name(session_bus(monitor), &recipient) == 0);
        assert(sd_bus_emit_signal_to(control, recipient, PATH, LOGIN ".Manager", "PrepareForSleep", "b", 1) >= 0);
        set_state(IDLE);
        expect_change(LOCK, id);
        assert(retained);
        assert(invalidations == 1);
        expect_change(CHANGE, id);
        assert(retained);
        expect_change(ACTIVE_CHANGE, id);
        expect_change(CLASS_CHANGE, id);
        expect_change(STATE_CHANGE, id);
        expect_change(INVALIDATE, id);
        expect_change(REMOVE, id);
        assert(!retained);
        expect_change(NEW, id);
        assert(session_lookup(monitor, getpid(), &s) == 0 && s.generation == generation);
        expect_change(SLEEP, 0);
        assert(session_lookup(monitor, getpid(), &s) == -EHOSTDOWN);
        expect_change(RESUME, 0);
        assert(session_lookup(monitor, getpid(), &s) == 0 && s.generation != generation);
        expect_change(MALFORMED, 0);
        assert(session_lookup(monitor, getpid(), &s) == -EHOSTDOWN);
        expect_change(RELEASE, 0);
        assert(session_lookup(monitor, getpid(), &s) < 0);
        expect_change(ACQUIRE, 0);
        assert(session_lookup(monitor, getpid(), &s) == 0);
        set_state(RACE);
        assert(session_lookup(monitor, getpid(), &s) == -EAGAIN);
        while (sd_event_run(event, 0) > 0)
                ;
        assert(invalidated == id);

        n = invalidations;
        bus_down = true;
        assert(shutdown(sd_bus_get_fd(session_bus(monitor)), SHUT_RDWR) == 0);
        while (n == invalidations)
                assert(sd_event_run(event, 2000000) > 0);
        assert(invalidated == 0);
        assert(session_lookup(monitor, getpid(), &s) < 0);
        bus_down = false;
        set_state(READY);
        assert(session_bus(monitor));
        while (sd_event_run(event, 0) > 0)
                ;
        assert(session_lookup(monitor, getpid(), &s) == 0);

        set_state(QUIT);
        session_monitor_free(monitor);
        sd_bus_close_unref(control);
        sd_event_unref(event);
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        return 0;
}
