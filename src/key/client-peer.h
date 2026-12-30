/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#include <systemd/sd-varlink.h>

static inline int client_peer_start(sd_varlink *link, uid_t uid) {
        struct ucred listener;
        socklen_t size = sizeof listener;
        int fd, r;

        fd = sd_varlink_get_fd(link);
        if (fd < 0)
                return fd;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &listener, &size) < 0)
                return -errno;
        if (size != sizeof listener || listener.pid <= 0 ||
            (listener.uid != uid && !(listener.uid == 0 && listener.pid == 1)))
                return -EPERM;

        /* With socket activation SO_PEERCRED identifies the manager. Check
         * the sender of the first reply before submitting the request. */
        if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &(int) { 1 }, sizeof(int)) < 0)
                return -errno;
        r = sd_varlink_set_relative_timeout(link, UINT64_C(30000000));
        if (r < 0)
                return r;
        return sd_varlink_invoke(link, "org.varlink.service.GetInfo", NULL);
}

static inline int client_peer_verify(sd_varlink *link, uid_t uid) {
        union {
                struct cmsghdr header;
                uint8_t buffer[CMSG_SPACE(sizeof(struct ucred))];
        } control;
        struct ucred sender;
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
        ssize_t n;

        n = recvmsg(fd, &msg, MSG_PEEK | MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0)
                return -errno;
        if (n == 0)
                return -ECONNRESET;
        c = CMSG_FIRSTHDR(&msg);
        if ((msg.msg_flags & MSG_CTRUNC) || !c || c->cmsg_level != SOL_SOCKET ||
            c->cmsg_type != SCM_CREDENTIALS || c->cmsg_len != CMSG_LEN(sizeof sender))
                return -EPERM;
        memcpy(&sender, CMSG_DATA(c), sizeof sender);
        if (sender.uid != uid || sender.pid <= 0)
                return -EPERM;
        if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &(int) { 0 }, sizeof(int)) < 0)
                return -errno;
        return 0;
}
