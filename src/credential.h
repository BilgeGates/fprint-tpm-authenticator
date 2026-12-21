/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_CREDENTIAL_H
#define FPTA_CREDENTIAL_H

#include "fpta/store.h"
#include "fpta/tpm.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FPTA_CRED_HMAC_SECRET 0x01U
#define FPTA_CRED_PROTECT_SHIFT 1U
#define FPTA_CRED_PROTECT_MASK 0x06U
#define FPTA_CRED_LARGE_BLOB 0x08U

static inline uint8_t fpta_cred_protect(uint8_t flags)
{
    const uint8_t level = (uint8_t)((flags & FPTA_CRED_PROTECT_MASK) >> FPTA_CRED_PROTECT_SHIFT);
    return level == 0 ? 1 : level;
}

#define FPTA_U2F_HANDLE_MAX 255U

typedef struct {
    const uint8_t *blob;
    size_t blob_len;
    uint8_t flags;
    uint8_t storage[FPTA_TPM_BLOB_MAX];
} fpta_cred;

size_t fpta_cred_wrap(const uint8_t secret[32], const uint8_t rp_hash[32],
                      const fpta_tpm_key *key, uint8_t flags, uint8_t out[FPTA_CRED_ID_MAX]);
/* The short form, version 3, fits a U2F key handle. */
size_t fpta_cred_wrap_short(const uint8_t secret[32], const uint8_t rp_hash[32],
                            const fpta_tpm_key *key, uint8_t flags,
                            uint8_t out[FPTA_U2F_HANDLE_MAX]);
bool fpta_cred_open(const uint8_t secret[32], const uint8_t rp_hash[32], const uint8_t *id,
                    size_t len, fpta_cred *cred);

#define FPTA_SIG_MAX 72U
/* Signs a SHA-256 digest with a TPM key blob; returns the DER signature length. */
size_t fpta_cred_sign(fpta_tpm *tpm, const uint8_t *blob, size_t blob_len,
                      const uint8_t digest[32], uint8_t out[FPTA_SIG_MAX]);

#endif
