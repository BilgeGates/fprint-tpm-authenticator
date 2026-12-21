/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "cbor_util.h"
#include "ctap2_private.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string.h>

/* CredRandom is derived from the store secret, so it needs no storage and also
 * works for credentials that are not discoverable. */
static const char CRED_RANDOM_LABEL[] = "fpta hmac-secret v1";

uint8_t ctap2_hmac_request(fpta_ctap2 *ctap, const cbor_item_t *input, fpta_puv_shared *shared,
                           uint8_t salt[64], size_t *salt_len)
{
    if (!cb_is_map(input)) {
        return ST_UNEXPECTED_TYPE;
    }
    const cbor_item_t *key = cb_find(input, 1, NULL);
    const cbor_item_t *salt_enc = cb_find(input, 2, NULL);
    const cbor_item_t *salt_auth = cb_find(input, 3, NULL);
    const cbor_item_t *proto = cb_find(input, 4, NULL);
    uint64_t protocol = 1;
    if (key == NULL || salt_enc == NULL || salt_auth == NULL) {
        return ST_MISSING_PARAMETER;
    }
    if (!cb_is_bytes(salt_enc) || !cb_is_bytes(salt_auth) ||
        (proto != NULL && !ctap2_read_uint(proto, &protocol))) {
        return ST_UNEXPECTED_TYPE;
    }
    uint8_t x[32], y[32];
    if (!fpta_puv_protocol_ok(protocol) || !ctap2_agreement_key(key, x, y) ||
        !fpta_puv_agree(ctap->puv, (uint8_t)protocol, x, y, shared)) {
        return ST_INVALID_PARAMETER;
    }
    if (!fpta_puv_verify((uint8_t)protocol, shared->hmac_key, sizeof shared->hmac_key,
                         cbor_bytestring_handle(salt_enc), cbor_bytestring_length(salt_enc),
                         cbor_bytestring_handle(salt_auth), cbor_bytestring_length(salt_auth))) {
        fpta_puv_forget(shared);
        return ST_PIN_AUTH_INVALID;
    }
    *salt_len = fpta_puv_decrypt(shared, cbor_bytestring_handle(salt_enc),
                                 cbor_bytestring_length(salt_enc), salt, 64);
    if (*salt_len != 32 && *salt_len != 64) {
        OPENSSL_cleanse(salt, 64);
        fpta_puv_forget(shared);
        return ST_INVALID_LENGTH;
    }
    return ST_OK;
}

static bool hmac256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len,
                    uint8_t out[32])
{
    unsigned int n = 0;
    return HMAC(EVP_sha256(), key, (int)key_len, data, len, out, &n) != NULL && n == 32;
}

size_t ctap2_hmac_output(const fpta_ctap2 *ctap, const uint8_t *cred_id, size_t cred_len, bool uv,
                         const fpta_puv_shared *shared, const uint8_t *salt, size_t salt_len,
                         uint8_t *out, size_t cap)
{
    uint8_t input[sizeof CRED_RANDOM_LABEL + 1 + FPTA_CRED_ID_MAX];
    uint8_t cred_random[32], outputs[64], sealed[80];
    size_t sealed_len = 0;
    if (cred_len > FPTA_CRED_ID_MAX) {
        return 0;
    }
    memcpy(input, CRED_RANDOM_LABEL, sizeof CRED_RANDOM_LABEL);
    input[sizeof CRED_RANDOM_LABEL] = uv ? 1 : 0;
    memcpy(input + sizeof CRED_RANDOM_LABEL + 1, cred_id, cred_len);
    bool ok = hmac256(fpta_store_secret(ctap->store), 32, input,
                      sizeof CRED_RANDOM_LABEL + 1 + cred_len, cred_random);
    for (size_t i = 0; ok && i < salt_len / 32; i++) {
        ok = hmac256(cred_random, sizeof cred_random, salt + 32 * i, 32, outputs + 32 * i);
    }
    if (ok) {
        sealed_len = fpta_puv_encrypt(shared, outputs, salt_len, sealed, sizeof sealed);
    }
    OPENSSL_cleanse(cred_random, sizeof cred_random);
    OPENSSL_cleanse(outputs, sizeof outputs);
    if (sealed_len == 0) {
        return 0;
    }
    cbor_item_t *map = cbor_new_definite_map(1);
    if (map == NULL || !cb_put(map, cb_text("hmac-secret"), cb_bytes(sealed, sealed_len))) {
        if (map != NULL) {
            cbor_decref(&map);
        }
        return 0;
    }
    return cb_serialize(map, out, cap);
}
