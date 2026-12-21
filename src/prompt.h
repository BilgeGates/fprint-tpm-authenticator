/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_PROMPT_H
#define FPTA_PROMPT_H

#include "fpta/uv.h"

#include <stdbool.h>
#include <stdint.h>
#include <systemd/sd-bus.h>

typedef struct {
    sd_bus *bus;
    uint32_t id;
    char owner[256];
    sd_bus_slot *cancel_slot;
    bool cancelled;
    uint32_t note;
    char text[384];
} fpta_prompt;

/* pump is called while waiting for the window; it returns false to give up. */
typedef bool (*fpta_prompt_pump)(void *ctx, int bus_fd, int bus_events);

void fpta_prompt_init(fpta_prompt *p);
void fpta_prompt_free(fpta_prompt *p);
void fpta_prompt_open(fpta_prompt *p, const char *rp_id, fpta_operation op,
                      fpta_prompt_pump pump, void *ctx);
void fpta_prompt_state(fpta_prompt *p, int state, int attempts_left);
void fpta_prompt_close(fpta_prompt *p);
int fpta_prompt_fd(const fpta_prompt *p);
int fpta_prompt_events(const fpta_prompt *p);
void fpta_prompt_process(fpta_prompt *p);

#endif
