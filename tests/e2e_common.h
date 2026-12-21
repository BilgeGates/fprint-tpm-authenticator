/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_E2E_COMMON_H
#define FPTA_E2E_COMMON_H

#include <fido.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr, want)                                                            \
    do {                                                                             \
        const int got_ = (expr);                                                     \
        if (got_ != (want)) {                                                        \
            fprintf(stderr, "line %d: %s = %s, expected %s\n", __LINE__, #expr,      \
                    fido_strerr(got_), fido_strerr(want));                           \
            exit(1);                                                                 \
        }                                                                            \
    } while (0)

extern int channel;
extern fido_dev_t *dev;

void start(const char *signer, const char *daemon, const char *state, const char *tcti);
void stop(void);
int io_read(void *handle, unsigned char *buf, size_t len, int ms);
int io_write(void *handle, const unsigned char *buf, size_t len);

#endif
