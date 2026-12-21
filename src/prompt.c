/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "prompt.h"

#include <stdio.h>
#include <time.h>

#define PROMPT_START_MS 4000U
#define NOTIFY_TIMEOUT_MS 30000
#define PROMPT_SERVICE "net.fpta.Prompt"
#define PROMPT_PATH "/net/fpta/Prompt"
#define PROMPT_IFACE "net.fpta.Prompt1"

static uint64_t now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static uint32_t notify(sd_bus *user, uint32_t replaces, const char *body)
{
    if (user == NULL) {
        return 0;
    }
    sd_bus_message *reply = NULL;
    uint32_t id = 0;
    if (sd_bus_call_method(user, "org.freedesktop.Notifications",
                           "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
                           "Notify", NULL, &reply, "susssasa{sv}i", "fpta", replaces,
                           "auth-fingerprint-symbolic", "Fingerprint required: touch the sensor",
                           body, 0, 1, "urgency", "y", 2, NOTIFY_TIMEOUT_MS) >= 0) {
        (void)sd_bus_message_read(reply, "u", &id);
    }
    sd_bus_message_unref(reply);
    return id;
}

static void notify_close(sd_bus *user, uint32_t id)
{
    if (user != NULL && id != 0) {
        (void)sd_bus_call_method(user, "org.freedesktop.Notifications",
                                 "/org/freedesktop/Notifications",
                                 "org.freedesktop.Notifications", "CloseNotification", NULL,
                                 NULL, "u", id);
    }
}

static int on_cancelled(sd_bus_message *m, void *ctx, sd_bus_error *error)
{
    (void)error;
    fpta_prompt *p = ctx;
    uint32_t id = 0;
    if (sd_bus_message_read(m, "u", &id) >= 0 && id != 0 && id == p->id) {
        p->cancelled = true;
    }
    return 1;
}

typedef struct {
    sd_bus_message *reply;
    bool replied;
} pending;

static int on_begin(sd_bus_message *m, void *ctx, sd_bus_error *error)
{
    (void)error;
    pending *r = ctx;
    r->reply = sd_bus_message_ref(m);
    r->replied = true;
    return 1;
}

void fpta_prompt_init(fpta_prompt *p)
{
    *p = (fpta_prompt){0};
    if (sd_bus_open_user(&p->bus) >= 0) {
        (void)sd_bus_set_method_call_timeout(p->bus, 1000000);
    } else {
        p->bus = NULL;
    }
}

void fpta_prompt_free(fpta_prompt *p)
{
    p->cancel_slot = sd_bus_slot_unref(p->cancel_slot);
    p->bus = sd_bus_flush_close_unref(p->bus);
}

static bool wait_begin(fpta_prompt *p, pending *r, fpta_prompt_pump pump, void *ctx)
{
    const uint64_t deadline = now_ms() + PROMPT_START_MS;
    while (!r->replied) {
        const int processed = sd_bus_process(p->bus, NULL);
        if (processed < 0 || now_ms() >= deadline) {
            return false;
        }
        if (processed == 0 &&
            !pump(ctx, sd_bus_get_fd(p->bus), sd_bus_get_events(p->bus))) {
            return false;
        }
    }
    return true;
}

void fpta_prompt_open(fpta_prompt *p, const char *rp_id, fpta_operation op,
                      fpta_prompt_pump pump, void *ctx)
{
    char safe[254];
    (void)snprintf(safe, sizeof safe, "%s", rp_id);
    for (char *c = safe; *c != '\0'; c++) {
        if (*c == '<' || *c == '>' || *c == '&') {
            *c = '?';
        }
    }
    (void)snprintf(p->text, sizeof p->text, "%s: %s",
                   op == FPTA_OP_REGISTER ? "Create a passkey for"
                   : op == FPTA_OP_SIGN_IN ? "Sign in to"
                   : op == FPTA_OP_MANAGE  ? "Manage the passkeys on this security key"
                                           : "Select this security key for",
                   safe);
    p->id = 0;
    p->note = 0;
    p->cancelled = false;
    if (p->bus == NULL) {
        return;
    }
    pending r = {0};
    sd_bus_slot *slot = NULL;
    if (sd_bus_call_method_async(p->bus, &slot, PROMPT_SERVICE, PROMPT_PATH, PROMPT_IFACE,
                                 "Begin", on_begin, &r, "su", rp_id, (uint32_t)op) >= 0 &&
        wait_begin(p, &r, pump, ctx) && sd_bus_message_get_error(r.reply) == NULL &&
        sd_bus_message_read(r.reply, "u", &p->id) >= 0 && p->id != 0) {
        /* Accept Cancelled only from the instance that answered Begin. */
        const char *sender = sd_bus_message_get_sender(r.reply);
        (void)snprintf(p->owner, sizeof p->owner, "%s", sender != NULL ? sender : "");
        if (p->owner[0] == '\0' ||
            sd_bus_match_signal(p->bus, &p->cancel_slot, p->owner, PROMPT_PATH, PROMPT_IFACE,
                                "Cancelled", on_cancelled, p) < 0) {
            p->id = 0;
        }
    } else {
        p->id = 0;
    }
    sd_bus_slot_unref(slot);
    sd_bus_message_unref(r.reply);
    if (p->id == 0) {
        fprintf(stderr, "fpta: prompt window unavailable, using a notification\n");
        p->note = notify(p->bus, 0, p->text);
    }
}

void fpta_prompt_state(fpta_prompt *p, int state, int attempts_left)
{
    if (p->id != 0) {
        (void)sd_bus_call_method_async(p->bus, NULL, p->owner, PROMPT_PATH, PROMPT_IFACE,
                                       "SetState", NULL, NULL, "uui", p->id, (uint32_t)state,
                                       (int32_t)attempts_left);
        (void)sd_bus_flush(p->bus);
    } else if (state == FPTA_UI_NO_MATCH) {
        char body[448];
        (void)snprintf(body, sizeof body, "Not recognised, %d attempt(s) left. %s",
                       attempts_left, p->text);
        p->note = notify(p->bus, p->note, body);
    }
}

void fpta_prompt_close(fpta_prompt *p)
{
    if (p->id != 0) {
        (void)sd_bus_call_method(p->bus, p->owner, PROMPT_PATH, PROMPT_IFACE, "End", NULL,
                                 NULL, "u", p->id);
    } else {
        notify_close(p->bus, p->note);
    }
    p->cancel_slot = sd_bus_slot_unref(p->cancel_slot);
    p->id = 0;
    p->note = 0;
}

int fpta_prompt_fd(const fpta_prompt *p)
{
    return p->bus != NULL ? sd_bus_get_fd(p->bus) : -1;
}

int fpta_prompt_events(const fpta_prompt *p)
{
    return p->bus != NULL ? sd_bus_get_events(p->bus) : 0;
}

void fpta_prompt_process(fpta_prompt *p)
{
    while (p->bus != NULL) {
        const int processed = sd_bus_process(p->bus, NULL);
        if (processed < 0) {
            p->cancel_slot = sd_bus_slot_unref(p->cancel_slot);
            p->bus = sd_bus_flush_close_unref(p->bus);
            p->id = 0;
        }
        if (processed <= 0) {
            break;
        }
    }
}
