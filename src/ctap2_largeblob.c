/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "cbor_util.h"
#include "ctap2_private.h"
#include "fpta/ctaphid.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string.h>

#define MAX_FRAGMENT (FPTA_MAX_MESSAGE - 64U)
#define ARRAY_MIN 17U

static const char LARGE_BLOB_KEY_LABEL[] = "fpta largeBlobKey v1";

bool ctap2_large_blob_key(const fpta_ctap2 *ctap, const uint8_t *cred_id, size_t cred_len,
                          uint8_t out[32])
{
    uint8_t input[sizeof LARGE_BLOB_KEY_LABEL + FPTA_CRED_ID_MAX];
    unsigned int n = 0;
    if (cred_len > FPTA_CRED_ID_MAX) {
        return false;
    }
    memcpy(input, LARGE_BLOB_KEY_LABEL, sizeof LARGE_BLOB_KEY_LABEL);
    memcpy(input + sizeof LARGE_BLOB_KEY_LABEL, cred_id, cred_len);
    const bool ok = HMAC(EVP_sha256(), fpta_store_secret(ctap->store), 32, input,
                         sizeof LARGE_BLOB_KEY_LABEL + cred_len, out, &n) != NULL &&
                    n == 32;
    OPENSSL_cleanse(input, sizeof input);
    return ok;
}

void ctap2_large_blob_reset(fpta_ctap2 *ctap)
{
    ctap->lb_expected = 0;
    ctap->lb_next = 0;
}

static size_t read_part(fpta_ctap2 *ctap, uint64_t want, uint64_t offset, uint8_t *response,
                        size_t cap)
{
    if (want > MAX_FRAGMENT) {
        return ctap2_status(response, ST_INVALID_LENGTH);
    }
    const size_t total = fpta_store_read_large_blob(ctap->store, ctap->lb_buffer);
    if (offset > total) {
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }
    const size_t len = total - offset < want ? total - (size_t)offset : (size_t)want;
    cbor_item_t *out = cbor_new_definite_map(1);
    const bool ok = out != NULL && cb_put(out, cb_uint(1), cb_bytes(ctap->lb_buffer + offset, len));
    return ctap2_reply(out, ok, response, cap);
}

static uint8_t check_write(fpta_ctap2 *ctap, const cbor_item_t *req, const cbor_item_t *set,
                           uint64_t offset)
{
    const cbor_item_t *param = cb_find(req, 5, NULL);
    const cbor_item_t *protocol = cb_find(req, 6, NULL);
    if (param == NULL) {
        return ST_PUAT_REQUIRED;
    }
    if (protocol == NULL) {
        return ST_MISSING_PARAMETER;
    }
    uint8_t msg[32 + 2 + 4 + 32];
    memset(msg, 0xff, 32);
    msg[32] = 0x0c;
    msg[33] = 0x00;
    msg[34] = (uint8_t)offset;
    msg[35] = (uint8_t)(offset >> 8);
    msg[36] = (uint8_t)(offset >> 16);
    msg[37] = (uint8_t)(offset >> 24);
    if (!ctap2_sha256(cbor_bytestring_handle(set), cbor_bytestring_length(set), msg + 38)) {
        return ST_OTHER;
    }
    /* lbw ignores the token's RP ID binding. */
    return ctap2_token_check(ctap, protocol, param, PERM_LBW, ctap->token.rp_id, msg, sizeof msg);
}

static size_t write_part(fpta_ctap2 *ctap, const cbor_item_t *req, const cbor_item_t *set,
                         uint64_t offset, uint8_t *response)
{
    const cbor_item_t *length = cb_find(req, 4, NULL);
    const size_t part = cbor_bytestring_length(set);
    uint64_t total = 0;
    if (part > MAX_FRAGMENT) {
        return ctap2_status(response, ST_INVALID_LENGTH);
    }
    if (offset == 0) {
        if (length == NULL) {
            return ctap2_status(response, ST_INVALID_PARAMETER);
        }
        if (!ctap2_read_uint(length, &total)) {
            return ctap2_status(response, ST_UNEXPECTED_TYPE);
        }
        if (total > FPTA_LARGE_BLOB_MAX) {
            return ctap2_status(response, ST_LARGE_BLOB_STORAGE_FULL);
        }
        if (total < ARRAY_MIN) {
            return ctap2_status(response, ST_INVALID_PARAMETER);
        }
    } else {
        if (length != NULL) {
            return ctap2_status(response, ST_INVALID_PARAMETER);
        }
        if (ctap->lb_expected == 0 || offset != ctap->lb_next) {
            return ctap2_status(response, ST_INVALID_SEQ);
        }
    }
    const uint8_t st = check_write(ctap, req, set, offset);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    if (offset == 0) {
        ctap->lb_expected = (size_t)total;
        ctap->lb_next = 0;
    }
    if (offset + part > ctap->lb_expected) {
        ctap2_large_blob_reset(ctap);
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }
    memcpy(ctap->lb_pending + offset, cbor_bytestring_handle(set), part);
    ctap->lb_next = (size_t)offset + part;
    if (ctap->lb_next < ctap->lb_expected) {
        return ctap2_status(response, ST_OK);
    }

    const size_t len = ctap->lb_expected;
    uint8_t digest[32];
    ctap2_large_blob_reset(ctap);
    if (!ctap2_sha256(ctap->lb_pending, len - 16, digest)) {
        return ctap2_status(response, ST_OTHER);
    }
    if (CRYPTO_memcmp(digest, ctap->lb_pending + len - 16, 16) != 0) {
        return ctap2_status(response, ST_INTEGRITY_FAILURE);
    }
    const bool saved = fpta_store_write_large_blob(ctap->store, ctap->lb_pending, len);
    return ctap2_status(response, saved ? ST_OK : ST_OTHER);
}

size_t ctap2_large_blobs(fpta_ctap2 *ctap, const cbor_item_t *req, uint8_t *response, size_t cap)
{
    const cbor_item_t *get = cb_find(req, 1, NULL);
    const cbor_item_t *set = cb_find(req, 2, NULL);
    const cbor_item_t *offset_item = cb_find(req, 3, NULL);
    uint64_t offset;
    if ((get == NULL) == (set == NULL)) {
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }
    if (offset_item == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!ctap2_read_uint(offset_item, &offset) || (set != NULL && !cb_is_bytes(set))) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (get != NULL) {
        uint64_t want;
        if (!ctap2_read_uint(get, &want)) {
            return ctap2_status(response, ST_UNEXPECTED_TYPE);
        }
        if (cb_find(req, 4, NULL) != NULL) {
            return ctap2_status(response, ST_INVALID_PARAMETER);
        }
        return read_part(ctap, want, offset, response, cap);
    }
    return write_part(ctap, req, set, offset, response);
}
