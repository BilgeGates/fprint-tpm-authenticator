/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "fpta/ctap2.h"
#include "fpta/u2f.h"
#include "fpta/version.h"
#include "signer_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <systemd/sd-daemon.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_STATE_ROOT "/var/lib/fpta"
#define DEFAULT_TCTI "device:/dev/tpmrm0"
#define KEEPALIVE_MS 100U
#define UI_READY_TIMEOUT_MS 6000U

typedef struct {
    int fd;
    bool dead;
    bool cancelled;
    bool refused;
    bool ui_answered;
    bool ui_allowed;
    uint64_t last_keepalive;
} peer;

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

static void send_record(peer *p, const uint8_t *data, size_t len)
{
    if (!p->dead && send(p->fd, data, len, MSG_NOSIGNAL) != (ssize_t)len) {
        p->dead = true;
    }
}

static void note_control(peer *p, const uint8_t *msg, ssize_t n)
{
    if (n == 2 && msg[0] == SP_CANCEL) {
        if (msg[1] == SP_CANCEL_REFUSED) {
            p->refused = true;
        } else {
            p->cancelled = true;
        }
    } else if (n == 2 && msg[0] == SP_UI_READY) {
        p->ui_answered = true;
        p->ui_allowed = msg[1] == 1;
    }
}

static void drain(peer *p)
{
    uint8_t msg[SP_MESSAGE_MAX];
    while (!p->dead) {
        const ssize_t n = recv(p->fd, msg, sizeof msg, MSG_DONTWAIT | MSG_TRUNC);
        if (n > 0) {
            note_control(p, msg, n);
        } else {
            if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                p->dead = true;
            }
            return;
        }
    }
}

static bool tick(void *ctx)
{
    peer *p = ctx;
    drain(p);
    const uint64_t now = now_ms();
    if (now - p->last_keepalive >= KEEPALIVE_MS) {
        p->last_keepalive = now;
        const uint8_t msg[2] = {SP_KEEPALIVE, CTAPHID_STATUS_UPNEEDED};
        send_record(p, msg, sizeof msg);
    }
    return p->dead || p->cancelled || stopping != 0;
}

static bool ui_open(void *ctx, const char *rp_id, fpta_operation op)
{
    peer *p = ctx;
    uint8_t msg[2 + FPTA_RP_ID_MAX];
    const size_t len = strnlen(rp_id, FPTA_RP_ID_MAX);
    msg[0] = SP_UI_OPEN;
    msg[1] = (uint8_t)op;
    memcpy(msg + 2, rp_id, len);
    p->ui_answered = false;
    send_record(p, msg, 2 + len);
    const uint64_t deadline = now_ms() + UI_READY_TIMEOUT_MS;
    while (!p->ui_answered && now_ms() < deadline) {
        if (tick(p)) {
            return true;
        }
        (void)poll(&(struct pollfd){.fd = p->fd, .events = POLLIN}, 1, 50);
    }
    return !p->ui_answered || (p->ui_allowed && !p->refused);
}

static void ui_state(void *ctx, int state, int attempts_left)
{
    const uint8_t msg[3] = {SP_UI_STATE, (uint8_t)state, (uint8_t)attempts_left};
    send_record(ctx, msg, sizeof msg);
}

static void ui_close(void *ctx)
{
    const uint8_t msg[1] = {SP_UI_CLOSE};
    send_record(ctx, msg, sizeof msg);
}

static bool refused(void *ctx)
{
    const peer *p = ctx;
    return p->refused;
}

static int open_state(const char *root, uid_t uid, char *path, size_t cap)
{
    if (mkdir(root, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "fpta-signer: cannot create %s: %s\n", root, strerror(errno));
        return -1;
    }
    struct stat st;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 077) != 0) {
        fprintf(stderr, "fpta-signer: %s must be a directory owned by the signer, mode 0700\n",
                root);
        return -1;
    }
    const int n = snprintf(path, cap, "%s/%u", root, (unsigned)uid);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

static bool lookup_user(uid_t uid, char *name, size_t cap)
{
    struct passwd pw, *found = NULL;
    char buffer[4096];
    return getpwuid_r(uid, &pw, buffer, sizeof buffer, &found) == 0 && found != NULL &&
           (size_t)snprintf(name, cap, "%s", pw.pw_name) < cap;
}

static size_t handle(fpta_ctap2 *ctap, fpta_u2f *u2f, uint8_t cmd, uint32_t cid,
                     const uint8_t *request, size_t len, uint8_t *response, size_t cap)
{
    if (cmd == CTAPHID_CBOR) {
        return fpta_ctap2_handle(ctap, cid, request, len, response, cap);
    }
    return fpta_u2f_handle(u2f, request, len, response, cap);
}

static int serve(peer *p, fpta_ctap2 *ctap, fpta_u2f *u2f)
{
    static uint8_t msg[SP_MESSAGE_MAX];
    static uint8_t reply[1 + FPTA_MAX_MESSAGE];
    while (!stopping && !p->dead) {
        /* MSG_TRUNC returns the full length, so oversized records are dropped. */
        const ssize_t n = recv(p->fd, msg, sizeof msg, MSG_TRUNC);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n == 0) {
            return 0;
        }
        if (n < 0) {
            return 1;
        }
        if (msg[0] != SP_REQUEST || n < (ssize_t)SP_REQUEST_HEADER + 1 ||
            (size_t)n > sizeof msg ||
            (msg[1] != CTAPHID_CBOR && msg[1] != CTAPHID_MSG)) {
            continue;
        }
        const uint32_t cid = ((uint32_t)msg[2] << 24) | ((uint32_t)msg[3] << 16) |
                             ((uint32_t)msg[4] << 8) | msg[5];
        p->cancelled = p->refused = false;
        reply[0] = SP_RESPONSE;
        const size_t out = handle(ctap, u2f, msg[1], cid, msg + SP_REQUEST_HEADER,
                                  (size_t)n - SP_REQUEST_HEADER, reply + 1, FPTA_MAX_MESSAGE);
        explicit_bzero(msg, (size_t)n);
        send_record(p, reply, 1 + out);
        explicit_bzero(reply, 1 + out);
    }
    return 0;
}

static void usage(FILE *out)
{
    fputs("Usage: fpta-signer [--fd N] [--state-root DIR] [--tcti CONF]\n"
          "       fpta-signer --check [--tcti CONF]\n"
          "       fpta-signer --version | --help\n"
          "Normally started by fpta-signer.socket for each fptad connection.\n",
          out);
}

int main(int argc, char **argv)
{
    const char *tcti = DEFAULT_TCTI;
    const char *root = DEFAULT_STATE_ROOT;
    int fd = -1;
    bool check_only = false;

    const struct option options[] = {
        {"fd", required_argument, NULL, 'f'}, {"state-root", required_argument, NULL, 'd'},
        {"tcti", required_argument, NULL, 't'}, {"check", no_argument, NULL, 'c'},
        {"version", no_argument, NULL, 'v'}, {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}};
    int option;
    while ((option = getopt_long(argc, argv, "", options, NULL)) != -1) {
        char *end = NULL;
        long number;
        switch (option) {
        case 'd': root = optarg; break;
        case 't': tcti = optarg; break;
        case 'c': check_only = true; break;
        case 'v': puts("fpta-signer " FPTA_VERSION); return 0;
        case 'h': usage(stdout); return 0;
        case 'f':
            number = strtol(optarg, &end, 10);
            if (*optarg == '\0' || *end != '\0' || number < 0 || number > 1023) {
                usage(stderr);
                return 2;
            }
            fd = (int)number;
            break;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc) {
        usage(stderr);
        return 2;
    }
    if (geteuid() == 0) {
        fputs("fpta-signer: refusing to run as root\n", stderr);
        return 1;
    }
    (void)umask(077);
    (void)prctl(PR_SET_DUMPABLE, 0);

    fpta_tpm *tpm = fpta_tpm_open(tcti);
    if (tpm == NULL) {
        return 1;
    }
    if (check_only) {
        const bool ok = fpta_tpm_probe(tpm);
        puts(ok ? "TPM: OK (primary key can be created)" : "TPM: FAILED");
        fpta_tpm_close(tpm);
        return ok ? 0 : 1;
    }
    if (fd < 0 && sd_listen_fds(1) == 1 &&
        sd_is_socket_unix(SD_LISTEN_FDS_START, SOCK_SEQPACKET, -1, NULL, 0) > 0) {
        fd = SD_LISTEN_FDS_START;
    }
    struct ucred cred;
    socklen_t cred_len = sizeof cred;
    if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
        usage(stderr);
        fpta_tpm_close(tpm);
        return 2;
    }
    char username[256], state[4096];
    if (cred.uid == 0 || !lookup_user(cred.uid, username, sizeof username) ||
        open_state(root, cred.uid, state, sizeof state) != 0) {
        fprintf(stderr, "fpta-signer: refusing client uid %u\n", (unsigned)cred.uid);
        fpta_tpm_close(tpm);
        return 1;
    }

    struct sigaction action = {.sa_handler = on_signal};
    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);

    static peer p;
    p.fd = fd;
    const fpta_waiter waiter = {.fd = fd,
                                .tick = tick,
                                .ui_open = ui_open,
                                .ui_state = ui_state,
                                .ui_close = ui_close,
                                .refused = refused,
                                .ctx = &p,
                                .uid = cred.uid,
                                .username = username};
    int status = 1;
    fpta_store *store = fpta_store_open(state);
    if (store == NULL) {
        fprintf(stderr, "fpta-signer: %s is unusable or served by another signer\n", state);
    }
    fpta_ctap2 *ctap = store != NULL ? fpta_ctap2_new(tpm, store, &waiter) : NULL;
    fpta_u2f *u2f = ctap != NULL ? fpta_u2f_new(tpm, store, &waiter) : NULL;
    if (u2f != NULL) {
        fprintf(stderr, "fpta-signer: serving uid %u\n", (unsigned)cred.uid);
        status = serve(&p, ctap, u2f);
    }
    fpta_u2f_free(u2f);
    fpta_ctap2_free(ctap);
    fpta_store_close(store);
    fpta_tpm_close(tpm);
    (void)close(fd);
    return status;
}
