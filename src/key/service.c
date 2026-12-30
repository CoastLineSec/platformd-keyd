/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "service.h"
#include "broker.h"
#include "registry.h"
#include "session.h"

#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <systemd/sd-daemon.h>
#include <tss2/tss2_tcti_device.h>

#define DEVICE "/dev/tpmrm0"
#define STATE "/var/lib/platformd-keyd"
#define USEC_PER_SEC UINT64_C(1000000)

typedef struct Service {
        StoreRoot *root;
        SessionMonitor *monitor;
        bool stopping;
} Service;

int device_open(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        TSS2_TCTI_CONTEXT *tcti;
        size_t size = 0;

        if (Tss2_Tcti_Device_Init(NULL, &size, DEVICE) != TSS2_RC_SUCCESS || !size)
                return -EIO;
        tcti = calloc(1, size);
        if (!tcti)
                return -ENOMEM;
        if (Tss2_Tcti_Device_Init(tcti, &size, DEVICE) != TSS2_RC_SUCCESS) {
                free(tcti);
                return -EIO;
        }
        *ret = tcti;
        return 0;
}

int policy_read(int fd, TpmPolicy *ret) {
        char line[128], canonical[128], name[69];
        struct stat st;
        TpmPolicy policy = {};
        ssize_t n;

        if (fstat(fd, &st) < 0)
                return -errno;
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022))
                return -EOPNOTSUPP;
        n = read(fd, line, sizeof line - 1);
        if (n < 0)
                return -errno;
        if (n != st.st_size || n >= (ssize_t) sizeof line - 1 || memchr(line, 0, n))
                return -EOPNOTSUPP;
        line[n] = 0;
        if (sscanf(line, "%68[0123456789abcdef] %5u %5u %5u",
                   name, &policy.maximum, &policy.interval, &policy.recovery) != 4 ||
            strlen(name) != 68 || strncmp(name, "000b", 4) != 0 ||
            snprintf(canonical, sizeof canonical, "%s %u %u %u\n",
                     name, policy.maximum, policy.interval, policy.recovery) != n ||
            strcmp(line, canonical) != 0)
                return -EOPNOTSUPP;
        policy.parent.size = 34;
        for (size_t i = 0; i < policy.parent.size; i++)
                if (sscanf(name + 2*i, "%2hhx", &policy.parent.name[i]) != 1)
                        return -EOPNOTSUPP;
        *ret = policy;
        return 0;
}

static int read_policy(TpmPolicy *ret) {
        int fd, r;

        fd = open("/etc/platformd-keyd/admission", O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if (fd < 0)
                return errno == ENOENT ? -EOPNOTSUPP : -errno;
        r = policy_read(fd, ret);
        close(fd);
        return r;
}

static int lookup(pid_t pid, Session *ret, void *userdata) {
        Service *s = userdata;

        return session_lookup(s->monitor, pid, ret);
}

static int enumerate(uid_t uid, const Session **ret, size_t *n, void *userdata) {
        Service *s = userdata;

        return session_enumerate(s->monitor, uid, ret, n);
}

static int acquire(uid_t uid, bool passive, Account **ret, void *userdata) {
        Service *s = userdata;

        return registry_acquire(s->root, session_bus(s->monitor), uid, passive, ret);
}

static int verify(Account *a, void *userdata) {
        Service *s = userdata;

        return registry_verify(session_bus(s->monitor), a);
}

static int state_open(void) {
        struct passwd *pw = getpwnam(KEYD_USER);
        int fd;

        if (!pw || pw->pw_uid == 0 || pw->pw_uid != geteuid())
                return -EPERM;
        fd = open(STATE, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        return fd < 0 ? -errno : fd;
}

int service_retire(const char *value) {
        unsigned long uid;
        int fd, r;

        if (!*value || value[strspn(value, "0123456789")])
                return -EINVAL;
        uid = strtoul(value, NULL, 10);
        if (uid >= (uid_t) -1)
                return -ERANGE;
        fd = state_open();
        if (fd < 0)
                return fd;
        r = registry_retire(fd, (uid_t) uid);
        close(fd);
        return r;
}

int service_store_open(int state_fd, const char *credentials, StoreRoot **ret) {
        int dir, fd, r;

        if (!credentials || credentials[0] != '/')
                return -ENOKEY;
        dir = open(credentials, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (dir < 0)
                return -errno;
        fd = openat(dir, "storage-key", O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
        if (fd < 0)
                r = -errno;
        else {
                r = store_root_open(state_fd, fd, ret);
                close(fd);
        }
        close(dir);
        return r;
}

int service_listen(Manager *m, int app, int maintenance) {
        int r;

        if (sd_is_socket_unix(app, SOCK_STREAM, 1, KEYD_SOCKET, 0) <= 0 ||
            sd_is_socket_unix(maintenance, SOCK_STREAM, 1, KEYD_MAINTENANCE_SOCKET, 0) <= 0)
                return -EINVAL;
        r = sd_varlink_server_listen_fd(m->server, app);
        if (r < 0)
                return r;
        return sd_varlink_server_listen_fd(m->maintenance, maintenance);
}

static int activate(Manager *m) {
        char **names = NULL;
        int n, app = -1, maintenance = -1, agent = -1, r;

        n = sd_listen_fds_with_names(true, &names);
        if (n < 0)
                return n;
        for (int i = 0; i < n; i++) {
                if (strcmp(names[i], "application") == 0)
                        app = i + SD_LISTEN_FDS_START;
                else if (strcmp(names[i], "maintenance") == 0)
                        maintenance = i + SD_LISTEN_FDS_START;
                else if (strcmp(names[i], "agent") == 0)
                        agent = i + SD_LISTEN_FDS_START;
                free(names[i]);
        }
        free(names);
        if (n != 2 + (agent >= 0) || app < 0 || maintenance < 0)
                return -EINVAL;
        r = service_listen(m, app, maintenance);
        if (r < 0 || agent < 0)
                return r;
        if (sd_is_socket_unix(agent, SOCK_SEQPACKET, 1, AGENT_SOCKET, 0) <= 0)
                return -EINVAL;
        if (m->present) {
                close(agent);
                return 0;
        }
        struct passwd *pw = getpwnam(PROMPT_USER);
        if (!pw) {
                close(agent);
                return 0;
        }
        return broker_start(m, agent, geteuid(), pw->pw_uid);
}

static int on_signal(sd_event_source *source, const struct signalfd_siginfo *si, void *userdata) {
        Service *s = userdata;

        s->stopping = true;
        return 0;
}

static void on_probe(const TpmResult *result, void *userdata) {
        Manager *m = userdata;

        m->worker = NULL;
        switch (result->error) {
        case 0:
        case -ECANCELED:
                return;
        case -ENXIO:
                fputs("Storage parent missing at 0x81000001.\n", stderr);
                break;
        case -EXDEV:
                fputs("Unexpected storage parent at 0x81000001.\n", stderr);
                break;
        case -ENOLCK:
                fputs("TPM locked out.\n", stderr);
                break;
        case -EOPNOTSUPP:
                fputs("TPM admission missing or protection settings unsuitable.\n", stderr);
                break;
        default:
                fputs("Failed to query the TPM.\n", stderr);
        }
}

static uint64_t now(void) {
        struct timespec ts;

        if (clock_gettime(CLOCK_BOOTTIME, &ts) < 0)
                return UINT64_MAX;
        return (uint64_t) ts.tv_sec * USEC_PER_SEC + ts.tv_nsec / 1000;
}

static int drain(Manager *m, sd_event *event, uint64_t timeout) {
        uint64_t until = now() + timeout;

        while (m->worker) {
                uint64_t t = now();
                int r;

                if (t >= until)
                        return -ETIMEDOUT;
                r = sd_event_run(event, until - t);
                if (r < 0)
                        return r;
        }
        return 0;
}

int service_run(Manager *m) {
        sd_event *event = NULL;
        Service s = {};
        int fd, r;

        if (prctl(PR_SET_DUMPABLE, 0) < 0)
                return -errno;
        fd = state_open();
        if (fd < 0)
                return fd;
        r = service_store_open(fd, secure_getenv("CREDENTIALS_DIRECTORY"), &s.root);
        close(fd);
        if (r < 0) {
                fputs("Failed to open the state directory or storage credential.\n", stderr);
                return r;
        }

        m->device->policy = read_policy;
        m->timeout_usec = 60 * USEC_PER_SEC;
        m->lookup = lookup;
        m->enumerate = enumerate;
        m->acquire = acquire;
        m->verify = verify;
        m->release = registry_release;
        m->userdata = &s;
        r = sd_event_new(&event);
        if (r >= 0)
                r = sd_event_add_signal(event, NULL, SIGTERM|SD_EVENT_SIGNAL_PROCMASK, on_signal, &s);
        if (r >= 0)
                r = sd_event_add_signal(event, NULL, SIGINT|SD_EVENT_SIGNAL_PROCMASK, on_signal, &s);
        if (r >= 0)
                r = session_monitor_new(event, m, &s.monitor);
        if (r < 0)
                goto finish;

        if (tpm_check_start(event, m->device, on_probe, m, &m->worker) < 0)
                fputs("Failed to start TPM probe.\n", stderr);
        else if (drain(m, event, 2 * USEC_PER_SEC) < 0) {
                fputs("TPM probe timed out.\n", stderr);
                tpm_worker_cancel(m->worker);
        }

        if (s.stopping)
                goto finish;
        r = manager_start(m, event);
        if (r >= 0)
                r = activate(m);
        if (r >= 0)
                r = sd_notify(false, "READY=1");
        while (r >= 0 && !s.stopping)
                r = sd_event_run(event, UINT64_MAX);
finish:
        (void) sd_notify(false, "STOPPING=1");
        if (m->worker && !m->active)
                tpm_worker_cancel(m->worker);
        if (manager_stop(m) == -EINPROGRESS) {
                if (drain(m, event, 10 * USEC_PER_SEC) < 0 || manager_stop(m) != 0)
                        _exit(EXIT_FAILURE);
        }
        session_monitor_free(s.monitor);
        sd_event_unref(event);
        store_root_unref(s.root);
        return r < 0 ? r : 0;
}
