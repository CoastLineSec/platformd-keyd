/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "packet.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int packet_connect(const char *path) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        int fd, r;

        if (strlen(path) >= sizeof sa.sun_path)
                return -ENAMETOOLONG;
        strcpy(sa.sun_path, path);
        fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
                return -errno;
        if (connect(fd, (struct sockaddr*) &sa, sizeof sa) < 0) {
                r = -errno;
                close(fd);
                return r;
        }
        return fd;
}

int packet_send(int fd, const void *data, size_t size, int pass) {
        union {
                struct cmsghdr align;
                uint8_t buffer[CMSG_SPACE(sizeof(int))];
        } control = {};
        struct iovec iov = { .iov_base = (void*) data, .iov_len = size };
        struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
        ssize_t n;

        if (pass >= 0) {
                struct cmsghdr *c;

                msg.msg_control = control.buffer;
                msg.msg_controllen = sizeof control.buffer;
                c = CMSG_FIRSTHDR(&msg);
                c->cmsg_level = SOL_SOCKET;
                c->cmsg_type = SCM_RIGHTS;
                c->cmsg_len = CMSG_LEN(sizeof(int));
                memcpy(CMSG_DATA(c), &pass, sizeof pass);
        }
        n = sendmsg(fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        return n < 0 ? -errno : (size_t) n == size ? 0 : -EIO;
}

int packet_receive(int fd, void *data, size_t size, int *ret_fd, uid_t sender) {
        union {
                struct cmsghdr align;
                uint8_t buffer[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct ucred))];
        } control;
        struct iovec iov = { .iov_base = data, .iov_len = size };
        struct msghdr msg = {
                .msg_iov = &iov, .msg_iovlen = 1,
                .msg_control = control.buffer, .msg_controllen = sizeof control.buffer,
        };
        int received = -1;
        bool authorized = sender == (uid_t) -1, invalid;
        ssize_t n;

        n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0)
                return -errno;
        invalid = (size_t) n != size || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
                        size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);

                        for (size_t i = 0; i < count; i++) {
                                int passed;

                                memcpy(&passed, CMSG_DATA(c) + i * sizeof(int), sizeof passed);
                                if (ret_fd && received < 0)
                                        received = passed;
                                else {
                                        close(passed);
                                        invalid = true;
                                }
                        }
                } else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
                           c->cmsg_len == CMSG_LEN(sizeof(struct ucred)) && !authorized) {
                        struct ucred cred;

                        memcpy(&cred, CMSG_DATA(c), sizeof cred);
                        authorized = cred.uid == sender && cred.pid > 0;
                } else
                        invalid = true;
        }
        if (invalid || !authorized || (ret_fd && received < 0)) {
                if (received >= 0)
                        close(received);
                return !n ? -ECONNRESET : !authorized ? -EACCES : -EBADMSG;
        }
        if (ret_fd)
                *ret_fd = received;
        return 0;
}
