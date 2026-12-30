/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "packet.h"
#include "prompt.h"
#include "test-tpm.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

int __real_main(void);
int agent_serve(int fd, const struct sockaddr_un *sa);

unsigned __wrap_sleep(unsigned delay) {
        static const unsigned delays[] = { 1, 2, 4, 8, 16, 32, 60, 60 };
        static size_t i;

        assert(delay == delays[i++]);
        if (i == sizeof delays / sizeof delays[0])
                _exit(EXIT_SUCCESS);
        return 0;
}

static void wait_readable(int fd) {
        struct pollfd p = { .fd = fd, .events = POLLIN };

        assert(poll(&p, 1, 5000) == 1);
        assert(p.revents & (POLLIN | POLLHUP));
}

static void expect_closed(int fd) {
        char byte;

        wait_readable(fd);
        assert(recv(fd, &byte, 1, MSG_DONTWAIT) == 0);
        close(fd);
}

static int request(int fd, uint32_t version) {
        int pair[2];

        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        assert(packet_send(fd, &version, sizeof version, pair[1]) == 0);
        close(pair[1]);
        return pair[0];
}

static void handoff(int fd, int listener) {
        static const char marker[] = "17394628";
        int channel, display, peer;
        char data[sizeof marker];
        uint32_t version;

        channel = request(fd, PROMPT_VERSION);
        wait_readable(channel);
        assert(packet_receive(channel, &version, sizeof version, &display, (uid_t) -1) == 0);
        assert(version == PROMPT_VERSION);
        expect_closed(channel);
        wait_readable(listener);
        peer = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        assert(peer >= 0);

        /* The agent must have closed its copy before the display is used. */
        assert(send(peer, marker, sizeof marker, MSG_NOSIGNAL) == sizeof marker);
        wait_readable(display);
        assert(recv(display, data, sizeof data, MSG_DONTWAIT) == sizeof data);
        assert(memcmp(data, marker, sizeof data) == 0);
        explicit_bzero(data, sizeof data);
        close(display);
        expect_closed(peer);
}

static void test_agent(const struct sockaddr_un *sa, int expected) {
        int pair[2], status;
        pid_t pid;

        assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                close(pair[0]);
                assert(agent_serve(pair[1], sa) == expected);
                test_pin_erased("17394628");
                close(pair[1]);
                _exit(EXIT_SUCCESS);
        }
        close(pair[1]);

        if (expected == -EPROTO)
                expect_closed(request(pair[0], PROMPT_VERSION + 1));
        else if (expected == -EBADMSG)
                assert(packet_send(pair[0], &(uint32_t) { PROMPT_VERSION }, sizeof(uint32_t), -1) == 0);
        else {
                int listener;

                expect_closed(request(pair[0], PROMPT_VERSION));
                listener = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                assert(listener >= 0);
                assert(bind(listener, (const struct sockaddr*) sa, sizeof *sa) == 0);
                assert(listen(listener, 2) == 0);
                handoff(pair[0], listener);
                handoff(pair[0], listener);
                close(listener);
                assert(unlink(sa->sun_path) == 0);
        }
        close(pair[0]);
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
}

int __wrap_main(void) {
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        char dir[] = "/tmp/platformd-agent.XXXXXXXX";

        assert(unsetenv("WAYLAND_DISPLAY") == 0);
        assert(__real_main() == EXIT_SUCCESS);
        assert(setenv("WAYLAND_DISPLAY", "../display", 1) == 0);
        assert(__real_main() == EXIT_FAILURE);

        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
                assert(setenv("WAYLAND_DISPLAY", "wayland-keyd-missing", 1) == 0);
                (void) __real_main();
                _exit(EXIT_FAILURE);
        }
        int status;
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);

        assert(mkdtemp(dir));
        assert(snprintf(sa.sun_path, sizeof sa.sun_path, "%s/display", dir) < (int) sizeof sa.sun_path);
        test_agent(&sa, -EPROTO);
        test_agent(&sa, -EBADMSG);
        test_agent(&sa, -ECONNRESET);
        assert(rmdir(dir) == 0);
        return 0;
}
