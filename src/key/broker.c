/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "broker.h"
#include "packet.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct Agent {
        Manager *manager;
        struct Agent *next;
        Session session;
        struct ucred cred;
        int fd, pidfd;
        sd_event_source *socket, *process;
} Agent;

struct Broker {
        sd_event_source *listener;
        Agent *agents;
        uid_t service_uid, prompt_uid;
};

static bool live(int fd, int pidfd) {
        struct pollfd p[] = {
                { .fd = fd, .events = POLLRDHUP },
                { .fd = pidfd, .events = POLLIN },
        };

        return fd >= 0 && pidfd >= 0 && poll(p, 2, 0) == 0;
}

static bool matches(const Session *s, uid_t uid, uint64_t id, uint64_t generation) {
        return s->uid == uid && s->id == id && s->generation == generation;
}

static int peer(Manager *m, int fd, struct ucred *cred, Session *session) {
        socklen_t n = sizeof *cred;
        int pidfd;

        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, cred, &n) < 0 || n != sizeof *cred ||
            cred->pid <= 0 || cred->uid == m->broker->service_uid || cred->uid == m->broker->prompt_uid)
                return -EACCES;
        n = sizeof pidfd;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &n) < 0)
                return -errno;
        if (manager_select_session(m, cred->pid, cred->uid, session) < 0 || !live(fd, pidfd)) {
                close(pidfd);
                return -EACCES;
        }
        return pidfd;
}

static void agent_free(Agent *a) {
        sd_event_source_unref(a->socket);
        sd_event_source_unref(a->process);
        close(a->fd);
        if (a->pidfd >= 0)
                close(a->pidfd);
        free(a);
}

void broker_forget(Manager *m, uint64_t session) {
        if (!m->broker)
                return;

        for (Agent **p = &m->broker->agents; *p; ) {
                Agent *a = *p;

                if (session && a->session.id != session) {
                        p = &a->next;
                        continue;
                }
                *p = a->next;
                agent_free(a);
        }
}

static int on_loss(sd_event_source *source, int fd, uint32_t events, void *userdata) {
        Agent *a = userdata;

        manager_invalidate_session(a->manager, a->session.id);
        return 0;
}

static int on_agent(sd_event_source *source, int fd, uint32_t events, void *userdata) {
        Manager *m = userdata;
        Broker *b = m->broker;
        sd_event *event = sd_event_source_get_event(source);
        unsigned count = 0;
        Agent *a;
        int client;

        client = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (client < 0)
                return 0;
        a = calloc(1, sizeof *a);
        if (!a) {
                close(client);
                return 0;
        }
        a->manager = m;
        a->fd = client;
        a->pidfd = peer(m, client, &a->cred, &a->session);
        if (a->pidfd < 0)
                goto fail;
        for (Agent *i = b->agents; i; i = i->next)
                if (i->session.id == a->session.id || ++count >= 64)
                        goto fail;
        if (sd_event_add_io(event, &a->socket, client, EPOLLIN | EPOLLRDHUP, on_loss, a) < 0 ||
            sd_event_add_io(event, &a->process, a->pidfd, EPOLLIN, on_loss, a) < 0)
                goto fail;
        a->next = b->agents;
        b->agents = a;
        return 0;
fail:
        agent_free(a);
        return 0;
}

int broker_start(Manager *m, int listener, uid_t service_uid, uid_t prompt_uid) {
        int flags, r;

        if (m->broker || prompt_uid == 0 || prompt_uid == (uid_t) -1 || prompt_uid == service_uid)
                return -EINVAL;
        flags = fcntl(listener, F_GETFL);
        if (flags < 0 || fcntl(listener, F_SETFL, flags | O_NONBLOCK) < 0)
                return -errno;
        m->broker = calloc(1, sizeof(Broker));
        if (!m->broker)
                return -ENOMEM;
        m->broker->service_uid = service_uid;
        m->broker->prompt_uid = prompt_uid;
        r = sd_event_add_io(sd_varlink_server_get_event(m->server), &m->broker->listener, listener, EPOLLIN, on_agent, m);
        if (r >= 0)
                r = sd_event_source_set_io_fd_own(m->broker->listener, true);
        if (r < 0)
                broker_stop(m);
        return r;
}

void broker_stop(Manager *m) {
        if (!m->broker)
                return;
        broker_forget(m, 0);
        sd_event_source_unref(m->broker->listener);
        free(m->broker);
        m->broker = NULL;
}

static Agent* find_agent(Manager *m, uid_t uid, uint64_t id, uint64_t generation) {
        for (Agent *a = m->broker->agents; a; a = a->next) {
                Session session;

                if (matches(&a->session, uid, id, generation) &&
                    manager_select_session(m, a->cred.pid, uid, &session) >= 0 &&
                    matches(&session, uid, id, generation) && live(a->fd, a->pidfd))
                        return a;
        }
        return NULL;
}

bool broker_available(Manager *m, const Session *s) {
        return find_agent(m, s->uid, s->id, s->generation) != NULL;
}
