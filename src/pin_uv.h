/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_PIN_UV_H
#define FPTA_PIN_UV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* PIN/UV auth protocols one and two, CTAP 2.1 section 6.5.6 and 6.5.7. */

typedef struct fpta_puv fpta_puv;

typedef struct {
    uint8_t protocol;
    uint8_t hmac_key[32];
    uint8_t aes_key[32];
} fpta_puv_shared;

fpta_puv *fpta_puv_new(void);
void fpta_puv_free(fpta_puv *puv);
bool fpta_puv_public(const fpta_puv *puv, uint8_t x[32], uint8_t y[32]);
/* Rejects a peer point that is not on P-256. */
bool fpta_puv_agree(const fpta_puv *puv, uint8_t protocol, const uint8_t x[32],
                    const uint8_t y[32], fpta_puv_shared *out);
void fpta_puv_forget(fpta_puv_shared *shared);

/* Protocol two prepends a random 16-byte IV; protocol one uses a zero IV. */
size_t fpta_puv_encrypt(const fpta_puv_shared *shared, const uint8_t *in, size_t len,
                        uint8_t *out, size_t cap);
size_t fpta_puv_decrypt(const fpta_puv_shared *shared, const uint8_t *in, size_t len,
                        uint8_t *out, size_t cap);
/* HMAC-SHA-256 with key, truncated to 16 bytes for protocol one. */
bool fpta_puv_verify(uint8_t protocol, const uint8_t *key, size_t key_len, const uint8_t *msg,
                     size_t msg_len, const uint8_t *mac, size_t mac_len);
bool fpta_puv_protocol_ok(uint64_t protocol);

#endif
