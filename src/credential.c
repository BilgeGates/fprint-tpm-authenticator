/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "credential.h"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <string.h>

/* Credential ID, version 2: 0x02, 16 random bytes, flags, TPM blob length (BE16),
 * TPM blob, HMAC-SHA-256 over rpIdHash and everything before the MAC. Version 1
 * has no flags byte and is still accepted. Version 3: 0x03, flags, the packed TPM
 * key from fpta_tpm_pack, MAC. */
#define CRED_V1_PREFIX 19U
#define CRED_V2_PREFIX 20U
#define CRED_MAC 32U
#define CRED_V3_PREFIX 2U

static bool cred_mac(const uint8_t secret[32], const uint8_t rp_hash[32], const uint8_t *body,
                     size_t len, uint8_t mac[CRED_MAC])
{
    uint8_t input[32 + FPTA_CRED_ID_MAX];
    unsigned int out = 0;
    memcpy(input, rp_hash, 32);
    memcpy(input + 32, body, len);
    return HMAC(EVP_sha256(), secret, 32, input, 32 + len, mac, &out) != NULL &&
           out == CRED_MAC;
}

size_t fpta_cred_wrap(const uint8_t secret[32], const uint8_t rp_hash[32],
                      const fpta_tpm_key *key, uint8_t flags, uint8_t out[FPTA_CRED_ID_MAX])
{
    const size_t body = CRED_V2_PREFIX + key->blob_len;
    if (body + CRED_MAC > FPTA_CRED_ID_MAX || RAND_bytes(out + 1, 16) != 1) {
        return 0;
    }
    out[0] = 2;
    out[17] = flags;
    out[18] = (uint8_t)(key->blob_len >> 8);
    out[19] = (uint8_t)key->blob_len;
    memcpy(out + CRED_V2_PREFIX, key->blob, key->blob_len);
    return cred_mac(secret, rp_hash, out, body, out + body) ? body + CRED_MAC : 0;
}

size_t fpta_cred_wrap_short(const uint8_t secret[32], const uint8_t rp_hash[32],
                            const fpta_tpm_key *key, uint8_t flags,
                            uint8_t out[FPTA_U2F_HANDLE_MAX])
{
    const size_t packed = fpta_tpm_pack(key->blob, key->blob_len, out + CRED_V3_PREFIX,
                                        FPTA_U2F_HANDLE_MAX - CRED_V3_PREFIX - CRED_MAC);
    if (packed == 0) {
        return 0;
    }
    out[0] = 3;
    out[1] = flags;
    const size_t body = CRED_V3_PREFIX + packed;
    return cred_mac(secret, rp_hash, out, body, out + body) ? body + CRED_MAC : 0;
}

static bool open_short(const uint8_t secret[32], const uint8_t rp_hash[32], const uint8_t *id,
                       size_t len, fpta_cred *cred)
{
    uint8_t mac[CRED_MAC];
    if (len <= CRED_V3_PREFIX + CRED_MAC || len > FPTA_U2F_HANDLE_MAX ||
        !cred_mac(secret, rp_hash, id, len - CRED_MAC, mac) ||
        CRYPTO_memcmp(mac, id + len - CRED_MAC, CRED_MAC) != 0) {
        return false;
    }
    cred->blob_len = fpta_tpm_unpack(id + CRED_V3_PREFIX, len - CRED_V3_PREFIX - CRED_MAC,
                                     cred->storage);
    cred->blob = cred->storage;
    cred->flags = id[1];
    return cred->blob_len != 0;
}

bool fpta_cred_open(const uint8_t secret[32], const uint8_t rp_hash[32], const uint8_t *id,
                    size_t len, fpta_cred *cred)
{
    if (len >= 1 && id[0] == 3) {
        return open_short(secret, rp_hash, id, len, cred);
    }
    if (len < 1 || len > FPTA_CRED_ID_MAX || (id[0] != 1 && id[0] != 2)) {
        return false;
    }
    const size_t prefix = id[0] == 1 ? CRED_V1_PREFIX : CRED_V2_PREFIX;
    if (len <= prefix + CRED_MAC) {
        return false;
    }
    const size_t blob_len = ((size_t)id[prefix - 2] << 8) | id[prefix - 1];
    uint8_t mac[CRED_MAC];
    if (blob_len != len - prefix - CRED_MAC ||
        !cred_mac(secret, rp_hash, id, len - CRED_MAC, mac) ||
        CRYPTO_memcmp(mac, id + len - CRED_MAC, CRED_MAC) != 0) {
        return false;
    }
    cred->blob = id + prefix;
    cred->blob_len = blob_len;
    cred->flags = id[0] == 2 ? id[17] : 0;
    return true;
}

size_t fpta_cred_sign(fpta_tpm *tpm, const uint8_t *blob, size_t blob_len,
                      const uint8_t digest[32], uint8_t out[FPTA_SIG_MAX])
{
    uint8_t r[32], s[32];
    if (!fpta_tpm_sign(tpm, blob, blob_len, digest, r, s)) {
        return 0;
    }
    size_t result = 0;
    ECDSA_SIG *sig = ECDSA_SIG_new();
    BIGNUM *br = BN_bin2bn(r, 32, NULL);
    BIGNUM *bs = BN_bin2bn(s, 32, NULL);
    if (sig != NULL && br != NULL && bs != NULL && ECDSA_SIG_set0(sig, br, bs) == 1) {
        br = bs = NULL;
        const int n = i2d_ECDSA_SIG(sig, NULL);
        if (n > 0 && (size_t)n <= FPTA_SIG_MAX) {
            uint8_t *p = out;
            result = (size_t)i2d_ECDSA_SIG(sig, &p);
        }
    }
    BN_free(br);
    BN_free(bs);
    ECDSA_SIG_free(sig);
    return result;
}
