/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "service.h"
#include "session.h"
#include "../setup/setup.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <systemd/sd-daemon.h>
#include <tss2/tss2_tcti_device.h>

#define NAME "000b0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define LINE NAME " 3 300 1000\n"

static int policy_fd = -1;
static uid_t owner;
static mode_t mode;
static bool truncated;

int __real_fstat64(int fd, struct stat64 *st);

int __wrap_fstat64(int fd, struct stat64 *st) {
        int r = __real_fstat64(fd, st);

        if (r >= 0 && fd == policy_fd) {
                st->st_uid = owner;
                st->st_mode = mode;
                if (truncated)
                        st->st_size++;
        } else if (r >= 0 && S_ISDIR(st->st_mode))
                st->st_uid = geteuid();
        return r;
}

static int parse(const char *line, size_t size, TpmPolicy *ret) {
        int r;

        policy_fd = memfd_create("admission", MFD_CLOEXEC);
        assert(policy_fd >= 0);
        assert(write(policy_fd, line, size) == (ssize_t) size);
        assert(lseek(policy_fd, 0, SEEK_SET) == 0);
        r = policy_read(policy_fd, ret);
        close(policy_fd);
        policy_fd = -1;
        return r;
}

static void test_policy(void) {
        static const char *const invalid[] = {
                "", "000b 3 300 1000\n", NAME " 3 300\n", NAME " 3 300 1000",
                NAME " 3 300 1000 1\n", NAME " 3  300 1000\n", NAME "\t3 300 1000\n",
                NAME " 3 +300 1000\n", NAME " 3 300 -1000\n", NAME " 3 300 100000\n",
        };
        TpmPolicy p;
        char malformed[] = LINE;

        mode = S_IFREG | 0644;
        assert(parse(LINE, strlen(LINE), &p) == 0);
        assert(p.maximum == 3 && p.interval == 300 && p.recovery == 1000);
        assert(p.parent.size == 34 && p.parent.name[0] == 0 && p.parent.name[1] == 11);
        for (size_t i = 2; i < p.parent.size; i++)
                assert(p.parent.name[i] == 1 + ((i - 2) % 8) * 0x22);
        for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; i++)
                assert(parse(invalid[i], strlen(invalid[i]), &p) == -EOPNOTSUPP);

        malformed[3] = 'c';
        assert(parse(malformed, strlen(LINE), &p) == -EOPNOTSUPP);
        malformed[3] = 'b';
        malformed[35] = 'x';
        assert(parse(malformed, strlen(LINE), &p) == -EOPNOTSUPP);
        memcpy(malformed, LINE, sizeof malformed);
        memmove(malformed + 67, malformed + 68, sizeof malformed - 68);
        assert(parse(malformed, strlen(malformed), &p) == -EOPNOTSUPP);
        assert(parse(LINE, sizeof LINE, &p) == -EOPNOTSUPP);
        truncated = true;
        assert(parse(LINE, strlen(LINE), &p) == -EOPNOTSUPP);
        truncated = false;
        owner = 123;
        assert(parse(LINE, strlen(LINE), &p) == -EOPNOTSUPP);
        owner = 0;
        mode = S_IFREG | 0664;
        assert(parse(LINE, strlen(LINE), &p) == -EOPNOTSUPP);
        mode = S_IFREG | 0646;
        assert(parse(LINE, strlen(LINE), &p) == -EOPNOTSUPP);
        mode = S_IFIFO | 0600;
        assert(parse(LINE, strlen(LINE), &p) == -EOPNOTSUPP);
}

static unsigned calls, fail;

TSS2_RC __wrap_Tss2_Tcti_Device_Init(TSS2_TCTI_CONTEXT *ctx, size_t *size, const char *conf) {
        assert(conf && strcmp(conf, "/dev/tpmrm0") == 0);
        calls++;
        assert(calls == 1 ? !ctx : calls == 2 && ctx && *size == 64);
        *size = fail == 3 ? 0 : 64;
        return calls == fail ? TSS2_TCTI_RC_IO_ERROR : TSS2_RC_SUCCESS;
}

static void test_device(void) {
        for (fail = 0; fail <= 3; fail++) {
                TSS2_TCTI_CONTEXT *ctx = NULL;

                calls = 0;
                assert(device_open(NULL, &ctx) == (fail ? -EIO : 0));
                assert(calls == (fail == 1 || fail == 3 ? 1U : 2U));
                assert(!!ctx == !fail);
                free(ctx);
        }
}

static char directory[] = "/tmp/platformd-service.XXXXXXXX";
static int state_fd;

static void test_credential(void) {
        StoreRoot *root = NULL;
        char link[128];
        int fd;

        assert(service_store_open(state_fd, NULL, &root) == -ENOKEY);
        assert(service_store_open(state_fd, ".", &root) == -ENOKEY);
        assert(service_store_open(state_fd, directory, &root) == -ENOENT);
        fd = openat(state_fd, "storage-key", O_CREAT|O_EXCL|O_CLOEXEC|O_WRONLY, 0600);
        assert(fd >= 0);
        assert(ftruncate(fd, 31) == 0);
        assert(service_store_open(state_fd, directory, &root) == -ENOKEY);
        assert(ftruncate(fd, 33) == 0);
        assert(service_store_open(state_fd, directory, &root) == -ENOKEY);
        assert(ftruncate(fd, 32) == 0);
        close(fd);
        assert(renameat(state_fd, "storage-key", state_fd, "other") == 0);
        assert(symlinkat("other", state_fd, "storage-key") == 0);
        assert(service_store_open(state_fd, directory, &root) == -ELOOP);
        assert(renameat(state_fd, "other", state_fd, "storage-key") == 0);
        assert(symlinkat(".", state_fd, "link") == 0);
        assert(snprintf(link, sizeof link, "%s/link", directory) > 0);
        assert(service_store_open(state_fd, link, &root) < 0);
        assert(unlinkat(state_fd, "link", 0) == 0);
        assert(service_store_open(state_fd, directory, &root) == 0);
        store_root_unref(root);
}

enum {
        MAINTENANCE_FD = SD_LISTEN_FDS_START,
        APPLICATION_FD,
};

static Manager *manager;
static int datagram_fd = -1, closed_fd = -1, listener_error;
static unsigned listeners;

int __real_sd_varlink_server_new(sd_varlink_server **ret, sd_varlink_server_flags_t flags);

int __wrap_sd_varlink_server_new(sd_varlink_server **ret, sd_varlink_server_flags_t flags) {
        assert(flags & SD_VARLINK_SERVER_ACCOUNT_UID);
        assert(flags & SD_VARLINK_SERVER_FD_PASSING_INPUT_STRICT);
        return __real_sd_varlink_server_new(ret, flags);
}

int __wrap_sd_is_socket_unix(int fd, int type, int listening, const char *path, size_t length) {
        assert(fd == APPLICATION_FD || fd == MAINTENANCE_FD);
        assert(path && type == SOCK_STREAM && listening == 1 && length == 0);
        if (fd == closed_fd)
                return -EBADF;
        if (fd == datagram_fd)
                return 0;
        return strcmp(path, fd == APPLICATION_FD ? "/run/platformd-keyd/io.platformd.Key" :
                       "/run/platformd-keyd/io.platformd.Key.Maintenance") == 0;
}

int __wrap_sd_varlink_server_listen_fd(sd_varlink_server *server, int fd) {
        assert(manager && (fd == APPLICATION_FD || fd == MAINTENANCE_FD));
        assert(server == (fd == APPLICATION_FD ? manager->server : manager->maintenance));
        listeners++;
        return fd == listener_error ? -EMFILE : 0;
}

static void test_listeners(void) {
        Manager m = {};

        manager = &m;
        assert(service_listen(&m, MAINTENANCE_FD, APPLICATION_FD) == -EINVAL);
        for (int fd = MAINTENANCE_FD; fd <= APPLICATION_FD; fd++) {
                datagram_fd = fd;
                assert(service_listen(&m, APPLICATION_FD, MAINTENANCE_FD) == -EINVAL);
                datagram_fd = -1;
                closed_fd = fd;
                assert(service_listen(&m, APPLICATION_FD, MAINTENANCE_FD) == -EINVAL);
                closed_fd = -1;
        }
        assert(listeners == 0);
        listener_error = APPLICATION_FD;
        assert(service_listen(&m, APPLICATION_FD, MAINTENANCE_FD) == -EMFILE && listeners == 1);
        listeners = 0;
        listener_error = MAINTENANCE_FD;
        assert(service_listen(&m, APPLICATION_FD, MAINTENANCE_FD) == -EMFILE && listeners == 2);
        listener_error = -1;
        listeners = 0;
        manager = NULL;
}

static struct passwd account = { .pw_uid = 991 };
static uid_t service_uid = 991;
static unsigned invalid_activation;
static bool ready, stopping, reaped;

uid_t __wrap_geteuid(void) {
        return service_uid;
}

struct passwd *__wrap_getpwnam(const char *name) {
        assert(strcmp(name, "platformd-keyd") == 0);
        return &account;
}

int __wrap_open64(const char *path, int flags, ...) {
        if (strncmp(path, directory, strlen(directory)) == 0)
                return openat(AT_FDCWD, path, flags);
        assert(strcmp(path, "/var/lib/platformd-keyd") == 0);
        assert(flags == (O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));
        return openat(state_fd, ".", flags);
}

int __wrap_session_monitor_new(sd_event *event, Manager *m, SessionMonitor **ret) {
        assert(event && m == manager);
        *ret = NULL;
        return 0;
}

int __wrap_sd_listen_fds_with_names(int unset, char ***ret) {
        char **names = calloc(4, sizeof(char*));

        assert(unset && names);
        names[0] = strdup(invalid_activation == 1 ? "application" : "maintenance");
        names[1] = strdup(invalid_activation == 2 ? "maintenance" : "application");
        assert(names[0] && names[1]);
        *ret = names;
        if (invalid_activation == 3) {
                names[2] = strdup("unknown");
                assert(names[2]);
                return 3;
        }
        return 2;
}

static int open_device(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        if (!ready)
                return -ENODEV;
        for (;;)
                pause();
}

static void worker_done(const TpmResult *result, void *userdata) {
        assert(stopping && result->error == -ECANCELED);
        manager->worker = NULL;
        reaped = true;
}

int __wrap_sd_notify(int unset, const char *state) {
        if (invalid_activation) {
                assert(!ready && strcmp(state, "STOPPING=1") == 0);
                return 1;
        }
        if (strcmp(state, "READY=1") == 0) {
                sd_event *event = sd_varlink_server_get_event(manager->server);

                assert(!ready && listeners == 2 && !manager->worker);
                ready = true;
                assert(tpm_check_start(event, manager->device, worker_done, NULL, &manager->worker) == 0);
                assert(raise(SIGTERM) == 0);
        } else {
                assert(ready && !stopping && manager->worker && strcmp(state, "STOPPING=1") == 0);
                stopping = true;
        }
        return 1;
}

static void test_shutdown(void) {
        TpmDevice device = { .open = open_device };
        Manager m = { .device = &device };
        int dumpable = prctl(PR_GET_DUMPABLE);

        account.pw_uid = service_uid = 0;
        assert(service_retire("1000") == -EPERM);
        service_uid = 991;
        account.pw_uid = 992;
        assert(service_retire("1000") == -EPERM);
        account.pw_uid = geteuid();
        assert(service_retire("0x10") == -EINVAL);
        assert(service_retire("4294967295") == -ERANGE);
        assert(setenv("CREDENTIALS_DIRECTORY", directory, 1) == 0);
        manager = &m;
        for (invalid_activation = 1; invalid_activation <= 3; invalid_activation++) {
                assert(service_run(&m) == -EINVAL);
                assert(!listeners && !m.server && !m.maintenance && !m.worker);
        }
        invalid_activation = 0;
        assert(service_run(&m) == 0);
        assert(prctl(PR_GET_DUMPABLE) == 0);
        assert(prctl(PR_SET_DUMPABLE, dumpable) == 0);
        assert(ready && stopping && reaped && !m.worker && !m.server && !m.maintenance);
        assert(waitid(P_ALL, 0, &(siginfo_t) {}, WEXITED|WNOHANG) < 0 && errno == ECHILD);
        manager = NULL;
}

static int open_swtpm(TpmDevice *device, TSS2_TCTI_CONTEXT **ret) {
        return setup_open(ret);
}

static int read_admission(TpmPolicy *ret) {
        return policy_read(STDIN_FILENO, ret);
}

static void probe_done(const TpmResult *result, void *userdata) {
        int *error = userdata;

        *error = result->error;
}

static int probe_admission(void) {
        TpmDevice device = { .open = open_swtpm, .policy = read_admission };
        int error = -EINPROGRESS;
        TpmWorker *worker;
        sd_event *event;

        assert(sd_event_new(&event) >= 0);
        assert(tpm_check_start(event, &device, probe_done, &error, &worker) >= 0);
        while (error == -EINPROGRESS)
                assert(sd_event_run(event, 5000000) > 0);
        sd_event_unref(event);
        assert(error == 0 || error == -EXDEV);
        return error == -EXDEV ? 2 : EXIT_SUCCESS;
}

int main(int argc, char **argv) {
        if (argc == 2 && strcmp(argv[1], "--probe") == 0)
                return probe_admission();
        assert(argc == 1);
        test_device();
        test_policy();
        test_listeners();
        assert(mkdtemp(directory));
        state_fd = openat(AT_FDCWD, directory, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        assert(state_fd >= 0);
        test_credential();
        test_shutdown();
        assert(unlinkat(state_fd, "storage-key", 0) == 0);
        close(state_fd);
        assert(rmdir(directory) == 0);
        return EXIT_SUCCESS;
}
