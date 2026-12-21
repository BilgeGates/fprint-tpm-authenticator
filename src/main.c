/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "fpta/ctaphid.h"
#include "fpta/version.h"
#include "prompt.h"
#include "signer_proto.h"

#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_SOCKET "/run/fpta-broker.sock"
#define KEEPALIVE_MS 100U
#define CTAP2_ERR_OTHER 0x7fU
#define SW_UNKNOWN 0x6f00U

typedef struct {
    int fd;
    bool dead;
    uint64_t last_keepalive;
    fpta_ctaphid hid;
    const char *signer_path;
    int signer;
    fpta_prompt prompt;
    bool cancel_sent;
    bool refusal_sent;
} relay;

static volatile sig_atomic_t stopping;

static void on_signal(int number)
{
    (void)number;
    stopping = 1;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static bool send_report(void *ctx, const uint8_t report[FPTA_REPORT_SIZE])
{
    relay *r = ctx;
    if (!r->dead &&
        send(r->fd, report, FPTA_REPORT_SIZE, MSG_NOSIGNAL) != (ssize_t)FPTA_REPORT_SIZE) {
        r->dead = true;
    }
    return !r->dead;
}

static bool receive_one(relay *r)
{
    uint8_t report[FPTA_REPORT_SIZE + 1];
    const ssize_t n = recv(r->fd, report, sizeof report, MSG_DONTWAIT);
    if (n > 0) {
        fpta_ctaphid_input(&r->hid, report, (size_t)n, now_ms());
        return true;
    }
    if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        r->dead = true;
    }
    return false;
}

static int connect_socket(const char *path)
{
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof address.sun_path) {
        return -1;
    }
    memcpy(address.sun_path, path, strlen(path) + 1);
    const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void drop_signer(relay *r)
{
    if (r->signer >= 0) {
        (void)close(r->signer);
        r->signer = -1;
    }
}

static bool signer_send(relay *r, const uint8_t *data, size_t len)
{
    if (r->signer >= 0 && send(r->signer, data, len, MSG_NOSIGNAL) == (ssize_t)len) {
        return true;
    }
    drop_signer(r);
    return false;
}

/* Reads the broker and forwards cancellation; true when the request should stop waiting. */
static bool service_client(relay *r)
{
    while (!r->dead && receive_one(r)) {
    }
    if (r->hid.cancelled && !r->cancel_sent) {
        r->cancel_sent = true;
        const uint8_t msg[2] = {SP_CANCEL, SP_CANCEL_CLIENT};
        (void)signer_send(r, msg, sizeof msg);
    }
    fpta_prompt_process(&r->prompt);
    if (r->prompt.cancelled && !r->refusal_sent) {
        r->refusal_sent = true;
        const uint8_t msg[2] = {SP_CANCEL, SP_CANCEL_REFUSED};
        (void)signer_send(r, msg, sizeof msg);
    }
    return r->dead || stopping != 0;
}

static bool prompt_pump(void *ctx, int bus_fd, int bus_events)
{
    relay *r = ctx;
    struct pollfd fds[2] = {{.fd = r->fd, .events = POLLIN},
                            {.fd = bus_fd, .events = (short)bus_events}};
    if (poll(fds, 2, 50) < 0 && errno != EINTR) {
        return false;
    }
    const uint64_t now = now_ms();
    if (now - r->last_keepalive >= KEEPALIVE_MS) {
        r->last_keepalive = now;
        fpta_ctaphid_keepalive(&r->hid, CTAPHID_STATUS_UPNEEDED);
    }
    while (!r->dead && receive_one(r)) {
    }
    return !r->dead && !r->hid.cancelled && stopping == 0;
}

static size_t failure(uint8_t cmd, uint8_t *response)
{
    if (cmd == CTAPHID_MSG) {
        response[0] = (uint8_t)(SW_UNKNOWN >> 8);
        response[1] = (uint8_t)SW_UNKNOWN;
        return 2;
    }
    response[0] = CTAP2_ERR_OTHER;
    return 1;
}

static void signer_ui(relay *r, const uint8_t *msg, size_t n)
{
    if (msg[0] == SP_UI_OPEN && n >= 2 && n <= 2 + 253) {
        char rp_id[254];
        memcpy(rp_id, msg + 2, n - 2);
        rp_id[n - 2] = '\0';
        if (strlen(rp_id) == n - 2) {
            fpta_prompt_open(&r->prompt, rp_id, (fpta_operation)msg[1], prompt_pump, r);
        }
        const uint8_t ready[2] = {SP_UI_READY, r->prompt.cancelled ? 0 : 1};
        r->refusal_sent = r->prompt.cancelled;
        (void)signer_send(r, ready, sizeof ready);
    } else if (msg[0] == SP_UI_STATE && n == 3) {
        fpta_prompt_state(&r->prompt, msg[1], (int8_t)msg[2]);
    } else if (msg[0] == SP_UI_CLOSE && n == 1) {
        fpta_prompt_close(&r->prompt);
    } else if (msg[0] == SP_KEEPALIVE && n == 2) {
        fpta_ctaphid_keepalive(&r->hid, msg[1]);
    }
}

static size_t forward(void *ctx, uint32_t cid, uint8_t cmd, const uint8_t *request,
                      size_t request_len, uint8_t *response, size_t cap)
{
    relay *r = ctx;
    static uint8_t msg[SP_MESSAGE_MAX];
    if (r->signer < 0) {
        r->signer = connect_socket(r->signer_path);
        if (r->signer < 0) {
            fprintf(stderr, "fpta: cannot connect to %s: %s\n", r->signer_path,
                    strerror(errno));
            return failure(cmd, response);
        }
    }
    msg[0] = SP_REQUEST;
    msg[1] = cmd;
    msg[2] = (uint8_t)(cid >> 24);
    msg[3] = (uint8_t)(cid >> 16);
    msg[4] = (uint8_t)(cid >> 8);
    msg[5] = (uint8_t)cid;
    memcpy(msg + SP_REQUEST_HEADER, request, request_len);
    r->cancel_sent = r->refusal_sent = false;
    const bool sent = signer_send(r, msg, SP_REQUEST_HEADER + request_len);
    explicit_bzero(msg, SP_REQUEST_HEADER + request_len);
    if (!sent) {
        return failure(cmd, response);
    }
    while (r->signer >= 0) {
        if (service_client(r) || r->signer < 0) {
            break;
        }
        struct pollfd fds[3] = {{.fd = r->signer, .events = POLLIN},
                                {.fd = r->fd, .events = POLLIN},
                                {.fd = fpta_prompt_fd(&r->prompt),
                                 .events = (short)fpta_prompt_events(&r->prompt)}};
        if (poll(fds, 3, 100) < 0 && errno != EINTR) {
            break;
        }
        if ((fds[0].revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
            continue;
        }
        const ssize_t n = recv(r->signer, msg, sizeof msg, MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            continue;
        }
        if (n <= 0 || (size_t)n > sizeof msg) {
            drop_signer(r);
            break;
        }
        if (msg[0] == SP_RESPONSE) {
            const size_t len = (size_t)n - 1;
            if (len == 0 || len > cap) {
                break;
            }
            memcpy(response, msg + 1, len);
            explicit_bzero(msg, (size_t)n);
            return len;
        }
        signer_ui(r, msg, (size_t)n);
    }
    fpta_prompt_close(&r->prompt);
    return failure(cmd, response);
}

static void usage(FILE *out)
{
    fputs("Usage: fptad [--socket PATH | --fd N] [--signer PATH | --signer-fd N]\n"
          "       fptad --version | --help\n",
          out);
}

static bool parse_fd(const char *text, int *out)
{
    char *end = NULL;
    const long number = strtol(text, &end, 10);
    if (*text == '\0' || *end != '\0' || number < 0 || number > 1023) {
        return false;
    }
    *out = (int)number;
    return true;
}

int main(int argc, char **argv)
{
    const char *socket_path = DEFAULT_SOCKET;
    static relay r = {.signer = -1, .signer_path = SP_DEFAULT_SOCKET};
    int inherited = -1;

    const struct option options[] = {
        {"socket", required_argument, NULL, 's'}, {"fd", required_argument, NULL, 'f'},
        {"signer", required_argument, NULL, 'g'}, {"signer-fd", required_argument, NULL, 'G'},
        {"version", no_argument, NULL, 'v'}, {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}};
    int option;
    while ((option = getopt_long(argc, argv, "", options, NULL)) != -1) {
        switch (option) {
        case 's': socket_path = optarg; break;
        case 'g': r.signer_path = optarg; break;
        case 'v': puts("fptad " FPTA_VERSION); return 0;
        case 'h': usage(stdout); return 0;
        case 'f':
            if (!parse_fd(optarg, &inherited)) {
                usage(stderr);
                return 2;
            }
            break;
        case 'G':
            if (!parse_fd(optarg, &r.signer)) {
                usage(stderr);
                return 2;
            }
            break;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc) {
        usage(stderr);
        return 2;
    }
    if (geteuid() == 0) {
        fputs("fpta: refusing to run as root\n", stderr);
        return 1;
    }
    (void)umask(077);
    (void)prctl(PR_SET_DUMPABLE, 0);

    r.fd = inherited >= 0 ? inherited : connect_socket(socket_path);
    if (r.fd < 0) {
        fprintf(stderr, "fpta: cannot connect to %s: %s\n", socket_path, strerror(errno));
        return 1;
    }
    struct sigaction action = {.sa_handler = on_signal};
    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);
    fpta_prompt_init(&r.prompt);
    fpta_ctaphid_init(&r.hid, send_report, &r, forward, &r);
    while (!stopping && !r.dead) {
        struct pollfd p = {.fd = r.fd, .events = POLLIN};
        const int ready = poll(&p, 1, r.hid.assembling ? 100 : -1);
        if (ready < 0 && errno != EINTR) {
            break;
        }
        if (ready > 0) {
            (void)receive_one(&r);
        }
        fpta_ctaphid_expire(&r.hid, now_ms());
    }
    const int status = stopping ? 0 : 1;
    fpta_prompt_free(&r.prompt);
    drop_signer(&r);
    (void)close(r.fd);
    return status;
}
