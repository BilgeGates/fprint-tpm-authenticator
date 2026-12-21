/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "fpta/uv.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>
#include <time.h>

#define SERVICE "net.reactivated.Fprint"
#define MANAGER_PATH "/net/reactivated/Fprint/Manager"
#define MANAGER_IFACE "net.reactivated.Fprint.Manager"
#define DEVICE_IFACE "net.reactivated.Fprint.Device"
#define TOTAL_TIMEOUT_MS 30000U
#define MAX_MISMATCHES 3
#define POLL_SLICE_MS 50

typedef struct {
    sd_bus *bus;
    const fpta_waiter *waiter;
    uint64_t deadline;
    sd_bus_message *reply;
    bool replied;
    bool have_status;
    bool done;
    char status[40];
} session;

static uint64_t now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static void ui_state(const fpta_waiter *w, int state, int attempts_left)
{
    if (w->ui_state != NULL) {
        w->ui_state(w->ctx, state, attempts_left);
    }
}

static int on_reply(sd_bus_message *m, void *ctx, sd_bus_error *error)
{
    (void)error;
    session *s = ctx;
    s->reply = sd_bus_message_ref(m);
    s->replied = true;
    return 1;
}

static int on_status(sd_bus_message *m, void *ctx, sd_bus_error *error)
{
    (void)error;
    session *s = ctx;
    const char *result = NULL;
    int done = 0;
    if (sd_bus_message_read(m, "sb", &result, &done) >= 0) {
        (void)snprintf(s->status, sizeof s->status, "%s", result);
        s->done = done != 0;
        s->have_status = true;
    }
    return 1;
}

static fpta_uv_result pump(session *s)
{
    const fpta_waiter *w = s->waiter;
    if (w->tick(w->ctx)) {
        return FPTA_UV_CANCELLED;
    }
    if (w->refused != NULL && w->refused(w->ctx)) {
        return FPTA_UV_DENIED;
    }
    if (now_ms() >= s->deadline) {
        return FPTA_UV_TIMEOUT;
    }
    const int processed = sd_bus_process(s->bus, NULL);
    if (processed < 0) {
        return FPTA_UV_UNAVAILABLE;
    }
    if (processed > 0) {
        return FPTA_UV_OK;
    }
    struct pollfd fds[2] = {
        {.fd = sd_bus_get_fd(s->bus), .events = (short)sd_bus_get_events(s->bus)},
        {.fd = w->fd, .events = POLLIN},
    };
    if (poll(fds, 2, POLL_SLICE_MS) < 0 && errno != EINTR) {
        return FPTA_UV_UNAVAILABLE;
    }
    return FPTA_UV_OK;
}

static fpta_uv_result wait_for(session *s, const bool *flag)
{
    while (!*flag) {
        const fpta_uv_result result = pump(s);
        if (result != FPTA_UV_OK) {
            return result;
        }
    }
    return FPTA_UV_OK;
}

static fpta_uv_result call(session *s, const char *dest, const char *path, const char *iface,
                           const char *member, const char *arg, sd_bus_message **reply,
                           char failure[96])
{
    sd_bus_slot *slot = NULL;
    s->replied = false;
    s->reply = NULL;
    failure[0] = '\0';
    const int rc = arg != NULL
        ? sd_bus_call_method_async(s->bus, &slot, dest, path, iface, member, on_reply, s, "s", arg)
        : sd_bus_call_method_async(s->bus, &slot, dest, path, iface, member, on_reply, s, "");
    if (rc < 0) {
        return FPTA_UV_UNAVAILABLE;
    }
    fpta_uv_result result = wait_for(s, &s->replied);
    slot = sd_bus_slot_unref(slot);
    if (result != FPTA_UV_OK) {
        return result;
    }
    const sd_bus_error *error = sd_bus_message_get_error(s->reply);
    if (error != NULL) {
        (void)snprintf(failure, 96, "%s", error->name);
        fprintf(stderr, "fpta: %s failed: %s\n", member, error->name);
        result = FPTA_UV_UNAVAILABLE;
    } else if (reply != NULL) {
        *reply = sd_bus_message_ref(s->reply);
    }
    s->reply = sd_bus_message_unref(s->reply);
    return result;
}

static fpta_uv_result read_string(sd_bus_message *reply, const char *type, char *out, size_t cap)
{
    const char *value = NULL;
    const bool ok = sd_bus_message_read(reply, type, &value) >= 0 && value != NULL &&
                    (size_t)snprintf(out, cap, "%s", value) < cap;
    sd_bus_message_unref(reply);
    return ok ? FPTA_UV_OK : FPTA_UV_UNAVAILABLE;
}

static fpta_uv_result run_verification(session *s)
{
    const fpta_waiter *w = s->waiter;
    sd_bus_message *reply = NULL;
    sd_bus_slot *match = NULL;
    char failure[96], owner[256], device[256];

    fpta_uv_result result = call(s, SERVICE, MANAGER_PATH, MANAGER_IFACE, "GetDefaultDevice",
                                 NULL, &reply, failure);
    if (result != FPTA_UV_OK || read_string(reply, "o", device, sizeof device) != FPTA_UV_OK) {
        return FPTA_UV_UNAVAILABLE;
    }
    result = call(s, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                  "GetNameOwner", SERVICE, &reply, failure);
    if (result != FPTA_UV_OK || read_string(reply, "s", owner, sizeof owner) != FPTA_UV_OK) {
        return FPTA_UV_UNAVAILABLE;
    }

    const char *username = w->username != NULL ? w->username : "";
    for (;;) {
        result = call(s, owner, device, DEVICE_IFACE, "Claim", username, NULL, failure);
        if (result == FPTA_UV_OK) {
            break;
        }
        if (strcmp(failure, SERVICE ".Error.AlreadyInUse") != 0) {
            return result;
        }
        const uint64_t retry_at = now_ms() + 250;
        while (now_ms() < retry_at) {
            result = pump(s);
            if (result != FPTA_UV_OK) {
                return result;
            }
        }
    }

    bool started = false;
    if (sd_bus_match_signal(s->bus, &match, owner, device, DEVICE_IFACE, "VerifyStatus",
                            on_status, s) < 0) {
        result = FPTA_UV_UNAVAILABLE;
    }
    for (int mismatches = 0; result == FPTA_UV_OK;) {
        if (!started) {
            s->have_status = false;
            result = call(s, owner, device, DEVICE_IFACE, "VerifyStart", "any", NULL, failure);
            /* Without an error reply the reader may be running, also after a cancellation. */
            started = failure[0] == '\0';
            if (result != FPTA_UV_OK) {
                break;
            }
        }
        result = wait_for(s, &s->have_status);
        if (result != FPTA_UV_OK) {
            break;
        }
        s->have_status = false;
        fprintf(stderr, "fpta: fingerprint reader: %s\n", s->status);
        if (strcmp(s->status, "verify-match") == 0 && s->done) {
            ui_state(w, FPTA_UI_MATCHED, 0);
            break;
        }
        if (strcmp(s->status, "verify-no-match") == 0) {
            if (++mismatches >= MAX_MISMATCHES) {
                ui_state(w, FPTA_UI_FAILED, 0);
                result = FPTA_UV_DENIED;
                break;
            }
            (void)sd_bus_call_method(s->bus, owner, device, DEVICE_IFACE, "VerifyStop", NULL,
                                     NULL, "");
            started = false;
            ui_state(w, FPTA_UI_NO_MATCH, MAX_MISMATCHES - mismatches);
        } else if (s->done || (strcmp(s->status, "verify-retry-scan") != 0 &&
                               strcmp(s->status, "verify-swipe-too-short") != 0 &&
                               strcmp(s->status, "verify-finger-not-centered") != 0 &&
                               strcmp(s->status, "verify-remove-and-retry") != 0)) {
            fprintf(stderr, "fpta: verification ended with %s\n", s->status);
            ui_state(w, FPTA_UI_FAILED, 0);
            result = FPTA_UV_UNAVAILABLE;
        } else {
            ui_state(w, FPTA_UI_RETRY, 0);
        }
    }

    /* Always release the reader, also after cancellation. */
    if (started) {
        (void)sd_bus_call_method(s->bus, owner, device, DEVICE_IFACE, "VerifyStop", NULL, NULL, "");
    }
    (void)sd_bus_call_method(s->bus, owner, device, DEVICE_IFACE, "Release", NULL, NULL, "");
    sd_bus_slot_unref(match);
    return result;
}

static bool on_seat(uid_t uid)
{
    char **seats = NULL;
    const int count = sd_uid_get_seats(uid, 1, &seats);
    for (char **p = seats; p != NULL && *p != NULL; p++) {
        free(*p);
    }
    free(seats);
    return count > 0;
}

fpta_uv_result fpta_uv_verify(const char *rp_id, fpta_operation op, const fpta_waiter *waiter)
{
    if (waiter->uid != 0 && !on_seat(waiter->uid)) {
        fprintf(stderr, "fpta: uid %u is not on an active seat\n", (unsigned)waiter->uid);
        return FPTA_UV_DENIED;
    }
    session s = {.waiter = waiter, .deadline = now_ms() + TOTAL_TIMEOUT_MS};
    /* A fresh connection per request: closing it releases a stale claim. */
    if (sd_bus_open_system(&s.bus) < 0) {
        return FPTA_UV_UNAVAILABLE;
    }
    (void)sd_bus_set_method_call_timeout(s.bus, 5000000);

    fpta_uv_result result = FPTA_UV_DENIED;
    if (waiter->ui_open == NULL || waiter->ui_open(waiter->ctx, rp_id, op)) {
        result = run_verification(&s);
    }
    if (result == FPTA_UV_DENIED && waiter->refused != NULL && waiter->refused(waiter->ctx)) {
        fprintf(stderr, "fpta: cancelled in the prompt window\n");
    }
    if (waiter->ui_close != NULL) {
        waiter->ui_close(waiter->ctx);
    }
    sd_bus_message_unref(s.reply);
    sd_bus_close_unref(s.bus);
    return result;
}
