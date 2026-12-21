/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "fpta/ctap2.h"
#include "fpta/ctaphid.h"
#include "fpta/u2f.h"

#include <stdio.h>
#include <stdlib.h>

static fpta_ctap2 *ctap;
static fpta_u2f *u2f;

static bool drop(void *ctx, const uint8_t report[FPTA_REPORT_SIZE])
{
    (void)ctx;
    (void)report;
    return true;
}

static size_t dispatch(void *ctx, uint32_t cid, uint8_t cmd, const uint8_t *request, size_t len,
                       uint8_t *response, size_t cap)
{
    (void)ctx;
    if (cmd == CTAPHID_CBOR) {
        return fpta_ctap2_handle(ctap, cid, request, len, response, cap);
    }
    return fpta_u2f_handle(u2f, request, len, response, cap);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static fpta_ctaphid hid;
    static uint8_t response[FPTA_MAX_MESSAGE];
    if (ctap == NULL) {
        char dir[] = "/tmp/fpta-fuzz.XXXXXX";
        if (mkdtemp(dir) == NULL) {
            abort();
        }
        fpta_store *store = fpta_store_open(dir);
        ctap = fpta_ctap2_new(NULL, store, NULL);
        u2f = fpta_u2f_new(NULL, store, NULL);
        if (store == NULL || ctap == NULL || u2f == NULL) {
            abort();
        }
    }
    if (size < 2) {
        return 0;
    }
    switch (data[0] % 3) {
    case 0:
        (void)fpta_ctap2_handle(ctap, 1, data + 1, size - 1, response, sizeof response);
        break;
    case 1:
        (void)fpta_u2f_handle(u2f, data + 1, size - 1, response, sizeof response);
        break;
    default:
        fpta_ctaphid_init(&hid, drop, NULL, dispatch, NULL);
        hid.next_cid = 4;
        for (size_t off = 1; off + FPTA_REPORT_SIZE <= size; off += FPTA_REPORT_SIZE) {
            fpta_ctaphid_input(&hid, data + off, FPTA_REPORT_SIZE, off);
        }
        break;
    }
    return 0;
}
