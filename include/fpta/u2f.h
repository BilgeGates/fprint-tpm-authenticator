/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_U2F_H
#define FPTA_U2F_H

#include "fpta/store.h"
#include "fpta/tpm.h"
#include "fpta/uv.h"

#include <stddef.h>
#include <stdint.h>

typedef struct fpta_u2f fpta_u2f;

fpta_u2f *fpta_u2f_new(fpta_tpm *tpm, fpta_store *store, const fpta_waiter *waiter);
void fpta_u2f_free(fpta_u2f *u2f);
/* Handles one CTAPHID_MSG APDU; the response ends with the status word. */
size_t fpta_u2f_handle(fpta_u2f *u2f, const uint8_t *apdu, size_t len, uint8_t *response,
                       size_t cap);

#endif
