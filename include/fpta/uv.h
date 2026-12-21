/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_UV_H
#define FPTA_UV_H

#include <stdbool.h>
#include <sys/types.h>

typedef enum {
    FPTA_UV_OK,
    FPTA_UV_DENIED,
    FPTA_UV_TIMEOUT,
    FPTA_UV_CANCELLED,
    FPTA_UV_UNAVAILABLE
} fpta_uv_result;

typedef enum { FPTA_OP_REGISTER, FPTA_OP_SIGN_IN, FPTA_OP_SELECT, FPTA_OP_MANAGE } fpta_operation;

enum { FPTA_UI_WAITING, FPTA_UI_NO_MATCH, FPTA_UI_RETRY, FPTA_UI_MATCHED, FPTA_UI_FAILED };

typedef struct {
    int fd;
    /* Returns true when the request was cancelled by the client. */
    bool (*tick)(void *ctx);
    /* Returns false when the user refused in the confirmation window. */
    bool (*ui_open)(void *ctx, const char *rp_id, fpta_operation op);
    void (*ui_state)(void *ctx, int state, int attempts_left);
    void (*ui_close)(void *ctx);
    bool (*refused)(void *ctx);
    void *ctx;
    uid_t uid;
    const char *username;
} fpta_waiter;

/* Provided at link time; there is no runtime switch that skips verification. */
fpta_uv_result fpta_uv_verify(const char *rp_id, fpta_operation op, const fpta_waiter *waiter);

#endif
