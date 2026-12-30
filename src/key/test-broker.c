/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "broker.h"
#include "key-client.h"
#include "packet.h"
#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pwd.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <openssl/evp.h>

static bool testing, foreign, wrong_path;
static int prompt = -1;
static int inherited = -1;
static bool retain_socket;

int __real_getpeername(int fd, struct sockaddr *sa, socklen_t *size);
ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);
struct passwd* __real_getpwuid(uid_t uid);
int __real_packet_connect(const char *path);

static uid_t prompt_uid(void) {
        return getuid() == 101 ? 102 : 101;
}

struct passwd* __wrap_getpwuid(uid_t uid) {
        static struct passwd pw;

        if (!testing)
                return __real_getpwuid(uid);
        assert(uid == getuid());
        pw = (struct passwd) { .pw_uid = uid, .pw_name = "local" };
        return &pw;
}

int __wrap_getpeername(int fd, struct sockaddr *sa, socklen_t *size) {
        if (!testing)
                return __real_getpeername(fd, sa, size);
        struct sockaddr_un *un = (struct sockaddr_un*) sa;

        assert(*size == sizeof *un);
        un->sun_family = AF_UNIX;
        snprintf(un->sun_path, sizeof un->sun_path, "/run/user/%u/wayland-0", getuid() + wrong_path);
        return 0;
}

int __wrap_packet_connect(const char *path) {
        int pair[2];

        if (!testing || strcmp(path, PROMPT_SOCKET) != 0)
                return __real_packet_connect(path);
        assert(prompt < 0);
        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        prompt = pair[1];
        if (retain_socket) {
                inherited = dup(pair[0]);
                assert(inherited >= 0);
        }
        return pair[0];
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *msg, int flags) {
        ssize_t n = __real_recvmsg(fd, msg, flags);

        /* All three endpoints run in the same test process. */
        if (testing && !foreign && n > 0)
                for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c))
                        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS) {
                                struct ucred cred;

                                memcpy(&cred, CMSG_DATA(c), sizeof cred);
                                assert(cred.uid == getuid());
                                cred.uid = prompt_uid();
                                memcpy(CMSG_DATA(c), &cred, sizeof cred);
                        }
        return n;
}

static bool readable(int fd) {
        struct pollfd p = { .fd = fd, .events = POLLIN };

        return poll(&p, 1, 0) > 0;
}

static int register_agent(Manager *m, const char *path) {
        int fd = packet_connect(path);
        Session session;

        assert(fd >= 0);
        assert(manager_select_session(m, getpid(), getuid(), &session) == 0);
        while (!broker_available(m, &session))
                assert(sd_event_run(sd_varlink_server_get_event(m->server), 1000000) > 0);
        return fd;
}

static void test_decisions(Manager *m) {
        Operation o = { .deadline = UINT64_MAX };
        PromptDecision d = { .version = PROMPT_VERSION, .decision.approve = 1 }, received;
        int p[2];

        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, p) == 0);
        assert(setsockopt(p[0], SOL_SOCKET, SO_PASSCRED, &(int) { 1 }, sizeof(int)) == 0);
        uint32_t version = PROMPT_VERSION + 1;
        assert(packet_send(p[1], &version, sizeof version, -1) == 0);
        assert(!broker_ready(m, p[0]));
        version = PROMPT_VERSION;
        foreign = true;
        assert(packet_send(p[1], &version, sizeof version, -1) == 0);
        assert(!broker_ready(m, p[0]));
        foreign = false;
        assert(packet_send(p[1], &version, sizeof version - 1, -1) == 0);
        assert(!broker_ready(m, p[0]));
        for (unsigned i = 0; i < 9; i++) {
                PromptDecision bad = d;
                size_t size = sizeof d;

                if (i == 0)
                        bad.version++;
                if (i == 1)
                        bad.nonce[0]++;
                if (i == 2)
                        bad.decision.commitment[31]++;
                if (i == 3)
                        bad.reserved++;
                if (i == 4)
                        bad.decision.approve = 2;
                if (i == 5)
                        size--;
                if (i == 6)
                        foreign = true;
                if (i == 7)
                        o.deadline = 1;
                assert(packet_send(p[1], &bad, size, i == 8 ? p[1] : -1) == 0);
                assert(broker_receive(m, p[0], &o, d.decision.commitment, &received) ==
                       (i == 6 ? -EACCES : i == 7 ? -ETIMEDOUT : -EBADMSG));
                foreign = false;
                o.deadline = UINT64_MAX;
        }
        uint8_t extra[sizeof d + 1] = {};
        memcpy(extra, &d, sizeof d);
        assert(packet_send(p[1], extra, sizeof extra, -1) == 0);
        assert(broker_receive(m, p[0], &o, d.decision.commitment, &received) == -EBADMSG);
        close(p[0]);
        close(p[1]);
}

void test_broker(Manager *m, const uint8_t id[32], const char *pin, const char *dir) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        sd_event *event = sd_varlink_server_get_event(m->server);
        int listener, agent, duplicate;
        uint64_t timeout = m->timeout_usec;

        testing = true;
        listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(listener >= 0);
        assert(snprintf(sa.sun_path, sizeof sa.sun_path, "%s/agent", dir) < (int) sizeof sa.sun_path);
        assert(bind(listener, (struct sockaddr*) &sa, sizeof sa) == 0 && listen(listener, 8) == 0);
        uid_t service_uid = getuid() == 103 ? 104 : 103;
        assert(broker_start(m, listener, service_uid, 0) < 0);
        assert(broker_start(m, listener, service_uid, service_uid) < 0);
        assert(broker_start(m, listener, service_uid, prompt_uid()) == 0);
        test_decisions(m);
        agent = register_agent(m, sa.sun_path);
        duplicate = packet_connect(sa.sun_path);
        assert(duplicate >= 0);
        while (!readable(duplicate))
                assert(sd_event_run(event, 1000000) > 0);
        uint8_t byte;
        assert(read(duplicate, &byte, 1) == 0);
        close(duplicate);

        enum { OK, REFUSE, FOREIGN, DUPLICATE, DISPLAY_LOST, WRONG_DISPLAY, PROMPT_LOST, STOPPED,
               CLIENT_LOST, AGENT_LOST, LOCK, AGENT_EARLY, NO_PROMPT, WRONG_AGENT_VERSION,
               CLIENT_WORKER, AGENT_WORKER, PROMPT_WORKER, LOCK_WORKER, SECOND_DECISION, _MAX };
        for (int i = 0; i < _MAX; i++) {
                bool disconnect = i == CLIENT_LOST || i == CLIENT_WORKER;
                bool no_display = i == DISPLAY_LOST || i == WRONG_DISPLAY || i == WRONG_AGENT_VERSION;
                int pair[2], channel, display[2], passed;
                PromptRequest request;
                uint32_t version;
                KeyClient client = {};
                uint8_t digest[32];

                if (agent < 0)
                        agent = register_agent(m, sa.sun_path);
                /* Keep the descriptor open as if the worker had not run close_range() yet. */
                retain_socket = i == LOCK_WORKER;
                m->timeout_usec = i == STOPPED ? 250000 : timeout;
                assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
                assert(sd_varlink_server_add_connection(m->server, pair[0], NULL) >= 0);
                assert(key_client_open(&client, event, pair[1]) >= 0);
                assert(key_client_sign(&client, id, "abc", 3) >= 0);
                while (!readable(agent) && !client.done)
                        assert(sd_event_run(event, 1000000) > 0);
                assert(!client.done);
                assert(packet_receive(agent, &version, sizeof version, &channel, (uid_t) -1) == 0);
                assert(version == PROMPT_VERSION);
                if (i == AGENT_EARLY) {
                        close(agent);
                        agent = -1;
                        while (!client.done)
                                assert(sd_event_run(event, 1000000) > 0);
                } else if (i != DISPLAY_LOST) {
                        if (i == WRONG_AGENT_VERSION)
                                version++;
                        assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, display) == 0);
                        assert(packet_send(channel, &version, sizeof version, display[1]) == 0);
                        close(display[1]);
                        wrong_path = i == WRONG_DISPLAY;
                        while (prompt < 0 && !client.done)
                                assert(sd_event_run(event, 1000000) > 0);
                        wrong_path = false;
                        close(display[0]);
                        if (no_display)
                                assert(prompt < 0);
                }
                close(channel);
                if (!no_display && i != AGENT_EARLY) {
                        assert(prompt >= 0);
                        assert(packet_receive(prompt, &request, sizeof request, &passed, (uid_t) -1) == 0);
                        close(passed);
                        assert(request.version == PROMPT_VERSION && request.action == ACTION_SIGN);
                        assert(strcmp(request.account, "local") == 0 && request.uid == getuid());
                        assert(request.size == 3 && memcmp(request.id, id, 32) == 0);
                        assert(EVP_Digest("abc", 3, digest, NULL, EVP_sha256(), NULL) == 1 &&
                               memcmp(request.digest, digest, 32) == 0);
                        assert(memcmp(request.fingerprint, (uint8_t[32]) {}, 32) != 0);
                        if (i != NO_PROMPT) {
                                assert(packet_send(prompt, &version, sizeof version, -1) == 0);
                                assert(sd_event_run(event, 1000000) > 0);
                        }
                        if (i >= CLIENT_WORKER) {
                                assert(prompt_reply(prompt, &request, true, pin, NULL) == 0);
                                while (!m->worker) {
                                        assert(!client.done);
                                        assert(sd_event_run(event, 1000000) > 0);
                                }
                        }
                        if (i == PROMPT_LOST || i == NO_PROMPT || i == PROMPT_WORKER) {
                                close(prompt);
                                prompt = -1;
                        } else if (disconnect)
                                key_client_close(&client);
                        else if (i == AGENT_LOST || i == AGENT_WORKER) {
                                close(agent);
                                agent = -1;
                        } else if (i == LOCK || i == LOCK_WORKER) {
                                manager_cancel_session(m, 1);
                                assert(!readable(agent));
                        } else if (i != STOPPED) {
                                foreign = i == FOREIGN;
                                assert(prompt_reply(prompt, &request, i != REFUSE, i == REFUSE ? NULL : pin, NULL) == 0);
                                if (i == DUPLICATE)
                                        assert(prompt_reply(prompt, &request, true, pin, NULL) == 0);
                        }
                }

                while (disconnect ? !!m->pending : !client.done)
                        assert(sd_event_run(event, 1000000) > 0);
                foreign = false;
                if (i == OK) {
                        assert(client.signature_size && !client.error[0]);
                        assert(prompt_result(prompt, &request) == PROMPT_SUCCESS);
                } else if (!disconnect) {
                        assert(!client.signature_size);
                        assert(strcmp(client.error, i == STOPPED ? "io.platformd.Key.TimedOut" :
                                      no_display || i == NO_PROMPT ? "io.platformd.Key.NotReady" :
                                      "io.platformd.Key.Cancelled") == 0);
                }
                if (!disconnect)
                        key_client_close(&client);
                if (prompt >= 0) {
                        assert(readable(prompt));
                        close(prompt);
                        prompt = -1;
                }
                if (retain_socket) {
                        assert(inherited >= 0);
                        close(inherited);
                        inherited = -1;
                }
                while (sd_varlink_server_current_connections(m->server) > 0 || m->worker)
                        assert(sd_event_run(event, 1000000) > 0);
                assert(!m->pending);
                test_pin_erased(pin);
        }
        if (agent >= 0)
                close(agent);
        m->timeout_usec = timeout;
        broker_stop(m);
        testing = false;
}
