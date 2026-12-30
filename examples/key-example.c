/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <platformd/key.h>

#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>

static const char* error_message(int r) {
        switch (r) {
        case -ENOENT:    return "Key service unavailable. Check machine setup.";
        case -EACCES:    return "Operation refused.";
        case -EPERM:     return "Unexpected key service peer.";
        case -ECANCELED: return "Operation cancelled.";
        case -ENOKEY:    return "Key unavailable. Use account recovery.";
        case -EBUSY:     return "Key service busy.";
        case -ETIMEDOUT: return "Operation timed out.";
        case -EAGAIN:    return "Key service not ready. The TPM may be locked out.";
        case -EUCLEAN:   return "Key store update not confirmed.";
        default:         return "Connection lost or invalid reply.";
        }
}

static int send_all(int fd, const void *data, size_t size) {
        const uint8_t *p = data;

        while (size > 0) {
                ssize_t n = send(fd, p, size, MSG_NOSIGNAL);

                if (n <= 0)
                        return -EIO;
                p += n;
                size -= n;
        }
        return 0;
}

static int login(int fd, unsigned port, const char *account) {
        uint8_t id[PD_KEY_ID_SIZE], data[160];
        uint64_t expiry;
        void *signature;
        size_t size;
        int n, r;

        n = snprintf((char*) data, sizeof data, "platformd-key-example\n127.0.0.1:%u\n%s\nlogin\n", port, account);
        if (n < 0 || (size_t) n + 40 > sizeof data ||
            recv(fd, id, sizeof id, MSG_WAITALL) != sizeof id ||
            recv(fd, data + n, 40, MSG_WAITALL) != 40)
                return -EBADMSG;
        memcpy(&expiry, data + n, sizeof expiry);
        if (be64toh(expiry) <= (uint64_t) time(NULL))
                return -ETIMEDOUT;

        r = pd_key_sign(id, data, n + 40, &signature, &size);
        if (r < 0)
                return r;
        if (size < 8 || size > 72 || send_all(fd, &(uint8_t) { size }, 1) < 0 ||
            send_all(fd, signature, size) < 0)
                r = -EIO;
        free(signature);
        return r;
}

static int run(unsigned port, const char *account, bool enroll) {
        struct sockaddr_in address = {
                .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        };
        struct timeval timeout = { .tv_sec = 90 };
        uint8_t id[PD_KEY_ID_SIZE];
        char command[64], result;
        pd_key_availability state;
        void *public = NULL;
        size_t size = 0;
        int fd = -1, r;

        r = pd_key_get_availability(enroll ? "create" : "sign", &state);
        if (r < 0)
                return r;
        if (state == PD_KEY_SETUP_REQUIRED)
                return -ENXIO;
        if (state == PD_KEY_UNAVAILABLE)
                return -EAGAIN;

        if (enroll) {
                uint8_t fingerprint[32];
                char label[64];

                snprintf(label, sizeof label, "Local example: %s", account);
                r = pd_key_create(label, id, &public, &size);
                if (r < 0)
                        return r;
                if (size != 91 || EVP_Digest(public, size, fingerprint, NULL, EVP_sha256(), NULL) != 1) {
                        r = -EBADMSG;
                        goto finish;
                }
                fputs("Public key SHA-256: ", stderr);
                for (size_t i = 0; i < sizeof fingerprint; i++)
                        fprintf(stderr, "%02x", fingerprint[i]);
                fputc('\n', stderr);
        }

        r = -EIO;
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) < 0 ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) < 0 ||
            connect(fd, (struct sockaddr*) &address, sizeof address) < 0)
                goto finish;
        snprintf(command, sizeof command, "%s %s\n", enroll ? "register" : "login", account);
        if (send_all(fd, command, strlen(command)) < 0)
                goto finish;
        if (enroll) {
                if (send_all(fd, id, sizeof id) < 0 || send_all(fd, public, size) < 0)
                        goto finish;
        } else {
                r = login(fd, port, account);
                if (r < 0)
                        goto finish;
        }
        r = recv(fd, &result, 1, 0) == 1 ? result == '1' ? 0 : 1 : -EIO;
finish:
        if (fd >= 0)
                close(fd);
        free(public);
        return r;
}

int main(int argc, char **argv) {
        unsigned long port;
        bool enroll;
        int r;

        if (argc != 4 || argv[1][0] == '0' || strlen(argv[1]) > 5 ||
            argv[1][strspn(argv[1], "0123456789")] || !(port = strtoul(argv[1], NULL, 10)) || port > 65535 ||
            !*argv[2] || strlen(argv[2]) > 32 || argv[2][strspn(argv[2], "abcdefghijklmnopqrstuvwxyz0123456789-")] ||
            (strcmp(argv[3], "register") != 0 && strcmp(argv[3], "login") != 0)) {
                fputs("Usage: key-example PORT ACCOUNT register|login\n", stderr);
                return EXIT_FAILURE;
        }
        enroll = strcmp(argv[3], "register") == 0;
        r = run((unsigned) port, argv[2], enroll);
        if (r != 0) {
                fprintf(stderr, "%s\n", r == -ENXIO ? "Machine setup or PIN enrollment required." :
                        r > 0 ? "Server refused the request." : error_message(r));
                return EXIT_FAILURE;
        }

        puts(enroll ? "Registered." : "Signed in.");
        return EXIT_SUCCESS;
}
