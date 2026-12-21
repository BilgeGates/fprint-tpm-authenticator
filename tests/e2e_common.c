/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#undef NDEBUG
#include "e2e_common.h"

#include <assert.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

int channel = -1;
fido_dev_t *dev;
static pid_t daemon_pid, signer_pid;

static void *io_open(const char *path) { (void)path; return &channel; }
static void io_close(void *handle) { (void)handle; }

int io_read(void *handle, unsigned char *buf, size_t len, int ms)
{
    (void)handle;
    struct pollfd p = {.fd = channel, .events = POLLIN};
    int ready;
    do {
        ready = poll(&p, 1, ms < 0 ? 10000 : ms);
    } while (ready < 0);
    return ready == 1 ? (int)recv(channel, buf, len, 0) : -1;
}

int io_write(void *handle, const unsigned char *buf, size_t len)
{
    (void)handle;
    if (len != 65 || send(channel, buf + 1, 64, 0) != 64) {
        return -1;
    }
    return (int)len;
}

static pid_t spawn(const char *path, char *const argv[], int keep_a, int keep_b)
{
    const pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        (void)unsetenv("DBUS_SESSION_BUS_ADDRESS");
        (void)unsetenv("XDG_RUNTIME_DIR");
        const int a = fcntl(keep_a, F_DUPFD_CLOEXEC, 10);
        const int b = keep_b >= 0 ? fcntl(keep_b, F_DUPFD_CLOEXEC, 10) : -1;
        assert(a >= 10 && dup2(a, 3) == 3);
        assert(keep_b < 0 || (b >= 10 && dup2(b, 4) == 4));
        execv(path, argv);
        _exit(127);
    }
    return pid;
}

void start(const char *signer, const char *daemon, const char *state, const char *tcti)
{
    int client[2], link[2];
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, client) == 0);
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, link) == 0);
    char *signer_argv[] = {(char *)signer, "--fd", "3", "--state-root", (char *)state,
                           "--tcti", (char *)tcti, NULL};
    signer_pid = spawn(signer, signer_argv, link[1], -1);
    char *daemon_argv[] = {(char *)daemon, "--fd", "3", "--signer-fd", "4", NULL};
    daemon_pid = spawn(daemon, daemon_argv, client[1], link[0]);
    (void)close(client[1]);
    (void)close(link[0]);
    (void)close(link[1]);
    channel = client[0];
    const fido_dev_io_t io = {io_open, io_close, io_read, io_write};
    dev = fido_dev_new();
    assert(dev != NULL);
    CHECK(fido_dev_set_io_functions(dev, &io), FIDO_OK);
    CHECK(fido_dev_open(dev, "fpta-test"), FIDO_OK);
}

void stop(void)
{
    CHECK(fido_dev_close(dev), FIDO_OK);
    fido_dev_free(&dev);
    (void)close(channel);
    assert(waitpid(daemon_pid, NULL, 0) == daemon_pid);
    assert(waitpid(signer_pid, NULL, 0) == signer_pid);
}

