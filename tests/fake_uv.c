/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "fpta/uv.h"

#include <poll.h>
#include <string.h>

static fpta_uv_result scripted(const char *rp_id, const fpta_waiter *waiter)
{
    if (strncmp(rp_id, "deny.", 5) == 0 || strcmp(rp_id, "U2F app deadbeef") == 0) {
        return FPTA_UV_DENIED;
    }
    if (strncmp(rp_id, "wait.", 5) == 0) {
        for (int i = 0; i < 100; i++) {
            if (waiter->tick(waiter->ctx)) {
                return FPTA_UV_CANCELLED;
            }
            if (waiter->refused != NULL && waiter->refused(waiter->ctx)) {
                return FPTA_UV_DENIED;
            }
            (void)poll(&(struct pollfd){.fd = waiter->fd, .events = POLLIN}, 1, 50);
        }
        return FPTA_UV_TIMEOUT;
    }
    return FPTA_UV_OK;
}

fpta_uv_result fpta_uv_verify(const char *rp_id, fpta_operation op, const fpta_waiter *waiter)
{
    if (waiter->ui_open != NULL && !waiter->ui_open(waiter->ctx, rp_id, op)) {
        if (waiter->ui_close != NULL) {
            waiter->ui_close(waiter->ctx);
        }
        return FPTA_UV_DENIED;
    }
    const fpta_uv_result result = scripted(rp_id, waiter);
    if (waiter->ui_state != NULL) {
        waiter->ui_state(waiter->ctx, result == FPTA_UV_OK ? FPTA_UI_MATCHED : FPTA_UI_FAILED, 0);
    }
    if (waiter->ui_close != NULL) {
        waiter->ui_close(waiter->ctx);
    }
    return result;
}
