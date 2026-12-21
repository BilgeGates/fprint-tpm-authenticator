/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "cbor_util.h"
#include "ctap2_private.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <string.h>

/* fpta has no PIN, so only these subcommands exist. */
#define SUB_KEY_AGREEMENT 0x02
#define SUB_TOKEN_WITH_UV 0x06
#define SUB_UV_RETRIES 0x07

#define TOKEN_LIFETIME_MS 30000U

bool ctap2_agreement_key(const cbor_item_t *key, uint8_t x[32], uint8_t y[32])
{
    if (!cb_is_map(key)) {
        return false;
    }
    const cbor_item_t *kty = cb_find(key, 1, NULL);
    const cbor_item_t *crv = NULL, *px = NULL, *py = NULL;
    const struct cbor_pair *pairs = cbor_map_handle(key);
    for (size_t i = 0; i < cbor_map_size(key); i++) {
        if (cbor_isa_negint(pairs[i].key)) {
            const uint64_t k = cbor_get_int(pairs[i].key);
            crv = k == 0 ? pairs[i].value : crv;
            px = k == 1 ? pairs[i].value : px;
            py = k == 2 ? pairs[i].value : py;
        }
    }
    uint64_t kty_value, crv_value;
    if (!ctap2_read_uint(kty, &kty_value) || kty_value != 2 || !ctap2_read_uint(crv, &crv_value) ||
        crv_value != 1 || !cb_is_bytes(px) || !cb_is_bytes(py) ||
        cbor_bytestring_length(px) != 32 || cbor_bytestring_length(py) != 32) {
        return false;
    }
    memcpy(x, cbor_bytestring_handle(px), 32);
    memcpy(y, cbor_bytestring_handle(py), 32);
    return true;
}

static size_t key_agreement(fpta_ctap2 *ctap, uint8_t *response, size_t cap)
{
    uint8_t x[32], y[32];
    if (!fpta_puv_public(ctap->puv, x, y)) {
        return ctap2_status(response, ST_OTHER);
    }
    cbor_item_t *out = cbor_new_definite_map(1);
    const bool ok = out != NULL && cb_put(out, cb_uint(1), ctap2_cose_key(x, y, 24));
    return ctap2_reply(out, ok, response, cap);
}

static fpta_operation operation_for(uint8_t permissions)
{
    if (permissions & PERM_MC) {
        return FPTA_OP_REGISTER;
    }
    return (permissions & PERM_GA) ? FPTA_OP_SIGN_IN : FPTA_OP_MANAGE;
}

static size_t token_with_uv(fpta_ctap2 *ctap, const cbor_item_t *req, uint8_t *response,
                            size_t cap)
{
    const cbor_item_t *key = cb_find(req, 3, NULL);
    const cbor_item_t *perms = cb_find(req, 9, NULL);
    const cbor_item_t *rp = cb_find(req, 10, NULL);
    uint64_t protocol, permissions;
    if (key == NULL || perms == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!ctap2_read_uint(cb_find(req, 1, NULL), &protocol) ||
        !ctap2_read_uint(perms, &permissions) || (rp != NULL && !cb_is_text(rp))) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (!fpta_puv_protocol_ok(protocol) || permissions == 0) {
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }
    if ((permissions & ~(uint64_t)PERM_SUPPORTED) != 0) {
        return ctap2_status(response, ST_UNAUTHORIZED_PERMISSION);
    }
    char rp_id[FPTA_RP_ID_MAX + 1] = "";
    if (rp != NULL) {
        if (cbor_string_length(rp) == 0 || cbor_string_length(rp) > FPTA_RP_ID_MAX) {
            return ctap2_status(response, ST_INVALID_PARAMETER);
        }
        memcpy(rp_id, cbor_string_handle(rp), cbor_string_length(rp));
        rp_id[cbor_string_length(rp)] = '\0';
    } else if (permissions & (PERM_MC | PERM_GA)) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    uint8_t x[32], y[32];
    fpta_puv_shared shared;
    if (!ctap2_agreement_key(key, x, y) ||
        !fpta_puv_agree(ctap->puv, (uint8_t)protocol, x, y, &shared)) {
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }

    ctap2_token_clear(ctap);
    uint8_t st = ctap2_verify_user(ctap, rp_id, operation_for((uint8_t)permissions));
    uint8_t sealed[48];
    size_t sealed_len = 0;
    if (st == ST_OK && RAND_bytes(ctap->token.value, sizeof ctap->token.value) == 1) {
        sealed_len = fpta_puv_encrypt(&shared, ctap->token.value, sizeof ctap->token.value, sealed,
                                      sizeof sealed);
    }
    fpta_puv_forget(&shared);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    if (sealed_len == 0) {
        ctap2_token_clear(ctap);
        return ctap2_status(response, ST_OTHER);
    }
    ctap->token.valid = true;
    ctap->token.user_present = true;
    ctap->token.permissions = (uint8_t)permissions;
    memcpy(ctap->token.rp_id, rp_id, sizeof rp_id);
    ctap->token.expires_ms = ctap2_now_ms() + TOKEN_LIFETIME_MS;

    cbor_item_t *out = cbor_new_definite_map(1);
    const bool ok = out != NULL && cb_put(out, cb_uint(2), cb_bytes(sealed, sealed_len));
    return ctap2_reply(out, ok, response, cap);
}

size_t ctap2_client_pin(fpta_ctap2 *ctap, const cbor_item_t *req, uint8_t *response, size_t cap)
{
    uint64_t sub, protocol;
    if (!ctap2_read_uint(cb_find(req, 2, NULL), &sub)) {
        return ctap2_status(response, cb_find(req, 2, NULL) == NULL ? ST_MISSING_PARAMETER
                                                                    : ST_UNEXPECTED_TYPE);
    }
    if (sub == SUB_UV_RETRIES) {
        cbor_item_t *out = cbor_new_definite_map(1);
        const bool ok = out != NULL && cb_put(out, cb_uint(5), cb_uint(UV_ATTEMPTS));
        return ctap2_reply(out, ok, response, cap);
    }
    if (sub != SUB_KEY_AGREEMENT && sub != SUB_TOKEN_WITH_UV) {
        return ctap2_status(response, ST_INVALID_SUBCOMMAND);
    }
    const cbor_item_t *proto = cb_find(req, 1, NULL);
    if (proto == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!ctap2_read_uint(proto, &protocol)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (!fpta_puv_protocol_ok(protocol)) {
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }
    return sub == SUB_KEY_AGREEMENT ? key_agreement(ctap, response, cap)
                                    : token_with_uv(ctap, req, response, cap);
}

size_t ctap2_selection(fpta_ctap2 *ctap, uint8_t *response, size_t cap)
{
    (void)cap;
    return ctap2_status(response, ctap2_verify_user(ctap, "", FPTA_OP_SELECT));
}

void ctap2_token_clear(fpta_ctap2 *ctap)
{
    OPENSSL_cleanse(&ctap->token, sizeof ctap->token);
}

bool ctap2_token_take_presence(fpta_ctap2 *ctap)
{
    const bool present = ctap->token.valid && ctap->token.user_present;
    ctap->token.user_present = false;
    return present;
}

uint8_t ctap2_token_check(fpta_ctap2 *ctap, const cbor_item_t *protocol, const cbor_item_t *param,
                          uint8_t permission, const char *rp_id, const uint8_t *msg,
                          size_t msg_len)
{
    uint64_t version;
    if (protocol == NULL) {
        return ST_MISSING_PARAMETER;
    }
    if (!ctap2_read_uint(protocol, &version) || !cb_is_bytes(param)) {
        return ST_UNEXPECTED_TYPE;
    }
    if (!fpta_puv_protocol_ok(version)) {
        return ST_INVALID_PARAMETER;
    }
    if (ctap->token.valid && ctap2_now_ms() > ctap->token.expires_ms) {
        ctap2_token_clear(ctap);
    }
    if (!ctap->token.valid ||
        !fpta_puv_verify((uint8_t)version, ctap->token.value, sizeof ctap->token.value, msg,
                         msg_len, cbor_bytestring_handle(param), cbor_bytestring_length(param)) ||
        (ctap->token.permissions & permission) == 0 ||
        (ctap->token.rp_id[0] != '\0' &&
         (rp_id == NULL || strcmp(ctap->token.rp_id, rp_id) != 0))) {
        return ST_PIN_AUTH_INVALID;
    }
    return ST_OK;
}
