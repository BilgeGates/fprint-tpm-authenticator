/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "cbor_util.h"
#include "credential.h"
#include "ctap2_private.h"
#include "fpta/tpm.h"

#include <openssl/crypto.h>
#include <string.h>

#define CM_NEXT_MS 30000U

enum {
    SUB_METADATA = 0x01,
    SUB_RPS_BEGIN = 0x02,
    SUB_RPS_NEXT = 0x03,
    SUB_CREDS_BEGIN = 0x04,
    SUB_CREDS_NEXT = 0x05,
    SUB_DELETE = 0x06,
    SUB_UPDATE_USER = 0x07,
};

void ctap2_cred_mgmt_reset(fpta_ctap2 *ctap)
{
    ctap->cm_mode = CM_NONE;
    ctap->cm_count = 0;
    ctap->cm_index = 0;
    ctap->cm_cid = 0;
    ctap->cm_deadline = 0;
}

static size_t metadata(fpta_ctap2 *ctap, uint8_t *response, size_t cap)
{
    const size_t count = fpta_store_find_rk(ctap->store, NULL, ctap->cm, FPTA_RK_MAX);
    cbor_item_t *out = cbor_new_definite_map(2);
    const bool ok = out != NULL && cb_put(out, cb_uint(1), cb_uint((uint8_t)count)) &&
                    cb_put(out, cb_uint(2), cb_uint((uint8_t)(FPTA_RK_MAX - count)));
    return ctap2_reply(out, ok, response, cap);
}

static size_t rp_reply(fpta_ctap2 *ctap, size_t index, bool first, uint8_t *response, size_t cap)
{
    uint8_t hash[32];
    const char *rp_id = ctap->cm[index].rp_id;
    if (!ctap2_sha256(rp_id, strlen(rp_id), hash)) {
        return ctap2_status(response, ST_OTHER);
    }
    cbor_item_t *out = cbor_new_definite_map(3);
    cbor_item_t *rp = cbor_new_definite_map(1);
    bool ok = out != NULL && rp != NULL && cb_put(rp, cb_text("id"), cb_text(rp_id)) &&
              cb_put(out, cb_uint(3), cbor_incref(rp)) &&
              cb_put(out, cb_uint(4), cb_bytes(hash, 32)) &&
              (!first || cb_put(out, cb_uint(5), cb_uint((uint8_t)ctap->cm_count)));
    if (rp != NULL) {
        cbor_decref(&rp);
    }
    return ctap2_reply(out, ok, response, cap);
}

static size_t rps_begin(fpta_ctap2 *ctap, uint32_t cid, uint8_t *response, size_t cap)
{
    fpta_rk *all = ctap->scratch;
    const size_t total = fpta_store_find_rk(ctap->store, NULL, all, FPTA_RK_MAX);
    ctap2_cred_mgmt_reset(ctap);
    for (size_t i = 0; i < total; i++) {
        bool seen = false;
        for (size_t j = 0; j < ctap->cm_count && !seen; j++) {
            seen = strcmp(ctap->cm[j].rp_id, all[i].rp_id) == 0;
        }
        if (!seen) {
            ctap->cm[ctap->cm_count++] = all[i];
        }
    }
    if (ctap->cm_count == 0) {
        return ctap2_status(response, ST_NO_CREDENTIALS);
    }
    ctap->cm_mode = CM_RPS;
    ctap->cm_index = 1;
    ctap->cm_cid = cid;
    ctap->cm_deadline = ctap2_now_ms() + CM_NEXT_MS;
    return rp_reply(ctap, 0, true, response, cap);
}

static size_t cred_reply(fpta_ctap2 *ctap, size_t index, bool first, uint8_t *response, size_t cap)
{
    const fpta_rk *rk = &ctap->cm[index];
    uint8_t hash[32], x[32], y[32];
    fpta_cred cred;
    if (!ctap2_sha256(rk->rp_id, strlen(rk->rp_id), hash) ||
        !fpta_cred_open(fpta_store_secret(ctap->store), hash, rk->cred_id, rk->cred_id_len,
                        &cred) ||
        !fpta_tpm_public(cred.blob, cred.blob_len, x, y)) {
        return ctap2_status(response, ST_OTHER);
    }
    uint8_t blob_key[32];
    cbor_item_t *out = cbor_new_definite_map(6);
    cbor_item_t *user = cbor_new_definite_map(3);
    cbor_item_t *id = cbor_new_definite_map(2);
    bool ok = out != NULL && user != NULL && id != NULL &&
              cb_put(user, cb_text("id"), cb_bytes(rk->user_id, rk->user_id_len)) &&
              (rk->name[0] == '\0' || cb_put(user, cb_text("name"), cb_text(rk->name))) &&
              (rk->display[0] == '\0' ||
               cb_put(user, cb_text("displayName"), cb_text(rk->display))) &&
              cb_put(id, cb_text("id"), cb_bytes(rk->cred_id, rk->cred_id_len)) &&
              cb_put(id, cb_text("type"), cb_text("public-key")) &&
              cb_put(out, cb_uint(6), cbor_incref(user)) &&
              cb_put(out, cb_uint(7), cbor_incref(id)) &&
              cb_put(out, cb_uint(8), ctap2_cose_key(x, y, 6)) &&
              (!first || cb_put(out, cb_uint(9), cb_uint((uint8_t)ctap->cm_count))) &&
              cb_put(out, cb_uint(10), cb_uint(fpta_cred_protect(cred.flags))) &&
              (!(cred.flags & FPTA_CRED_LARGE_BLOB) ||
               (ctap2_large_blob_key(ctap, rk->cred_id, rk->cred_id_len, blob_key) &&
                cb_put(out, cb_uint(11), cb_bytes(blob_key, 32))));
    OPENSSL_cleanse(blob_key, sizeof blob_key);
    if (user != NULL) {
        cbor_decref(&user);
    }
    if (id != NULL) {
        cbor_decref(&id);
    }
    return ctap2_reply(out, ok, response, cap);
}

static size_t creds_begin(fpta_ctap2 *ctap, uint32_t cid, const uint8_t hash[32], uint8_t *response,
                          size_t cap)
{
    fpta_rk *all = ctap->scratch;
    const size_t total = fpta_store_find_rk(ctap->store, NULL, all, FPTA_RK_MAX);
    ctap2_cred_mgmt_reset(ctap);
    for (size_t i = 0; i < total; i++) {
        uint8_t h[32];
        if (!ctap2_sha256(all[i].rp_id, strlen(all[i].rp_id), h)) {
            return ctap2_status(response, ST_OTHER);
        }
        if (memcmp(h, hash, 32) == 0) {
            ctap->cm[ctap->cm_count++] = all[i];
        }
    }
    if (ctap->cm_count == 0) {
        return ctap2_status(response, ST_NO_CREDENTIALS);
    }
    ctap->cm_mode = CM_CREDS;
    ctap->cm_index = 1;
    ctap->cm_cid = cid;
    ctap->cm_deadline = ctap2_now_ms() + CM_NEXT_MS;
    return cred_reply(ctap, 0, true, response, cap);
}

static size_t next(fpta_ctap2 *ctap, uint32_t cid, ctap2_cm_mode mode, uint8_t *response,
                   size_t cap)
{
    if (ctap->cm_mode != mode || cid != ctap->cm_cid || ctap->cm_index >= ctap->cm_count ||
        ctap2_now_ms() > ctap->cm_deadline) {
        ctap2_cred_mgmt_reset(ctap);
        return ctap2_status(response, ST_NOT_ALLOWED);
    }
    ctap->cm_deadline = ctap2_now_ms() + CM_NEXT_MS;
    const size_t index = ctap->cm_index++;
    return mode == CM_RPS ? rp_reply(ctap, index, false, response, cap)
                          : cred_reply(ctap, index, false, response, cap);
}

static bool find_by_id(fpta_ctap2 *ctap, const cbor_item_t *descriptor, fpta_rk *found)
{
    const cbor_item_t *id = cb_is_map(descriptor) ? cb_find(descriptor, 0, "id") : NULL;
    if (!cb_is_bytes(id)) {
        return false;
    }
    fpta_rk *all = ctap->scratch;
    const size_t total = fpta_store_find_rk(ctap->store, NULL, all, FPTA_RK_MAX);
    for (size_t i = 0; i < total; i++) {
        if (all[i].cred_id_len == cbor_bytestring_length(id) &&
            memcmp(all[i].cred_id, cbor_bytestring_handle(id), all[i].cred_id_len) == 0) {
            *found = all[i];
            return true;
        }
    }
    return false;
}

static void read_user_name(const cbor_item_t *item, char out[FPTA_NAME_MAX + 1])
{
    out[0] = '\0';
    if (cb_is_text(item)) {
        size_t len = cbor_string_length(item);
        const unsigned char *s = cbor_string_handle(item);
        if (len > FPTA_NAME_MAX) {
            len = FPTA_NAME_MAX;
            while (len > 0 && (s[len] & 0xc0) == 0x80) {
                len--;
            }
        }
        memcpy(out, s, len);
        out[len] = '\0';
    }
}

static size_t update_user(fpta_ctap2 *ctap, fpta_rk *rk, const cbor_item_t *user,
                          uint8_t *response)
{
    const cbor_item_t *id = cb_is_map(user) ? cb_find(user, 0, "id") : NULL;
    if (user == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!cb_is_bytes(id)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (cbor_bytestring_length(id) != rk->user_id_len ||
        memcmp(cbor_bytestring_handle(id), rk->user_id, rk->user_id_len) != 0) {
        return ctap2_status(response, ST_INVALID_PARAMETER);
    }
    read_user_name(cb_find(user, 0, "name"), rk->name);
    read_user_name(cb_find(user, 0, "displayName"), rk->display);
    return ctap2_status(response, fpta_store_save_rk(ctap->store, rk) == FPTA_SAVE_OK ? ST_OK
                                                                                     : ST_OTHER);
}

size_t ctap2_cred_mgmt(fpta_ctap2 *ctap, uint32_t cid, const uint8_t *raw, size_t raw_len,
                       const cbor_item_t *req, uint8_t *response, size_t cap)
{
    uint64_t sub;
    const cbor_item_t *sub_item = cb_find(req, 1, NULL);
    if (sub_item == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!ctap2_read_uint(sub_item, &sub)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (sub == SUB_RPS_NEXT || sub == SUB_CREDS_NEXT) {
        return next(ctap, cid, sub == SUB_RPS_NEXT ? CM_RPS : CM_CREDS, response, cap);
    }
    ctap2_cred_mgmt_reset(ctap);
    if (sub < SUB_METADATA || sub > SUB_UPDATE_USER) {
        return ctap2_status(response, ST_INVALID_SUBCOMMAND);
    }

    const cbor_item_t *params = cb_find(req, 2, NULL);
    const cbor_item_t *param = cb_find(req, 4, NULL);
    if (param == NULL) {
        return ctap2_status(response, ST_PUAT_REQUIRED);
    }
    if (params != NULL && !cb_is_map(params)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    uint8_t msg[1 + 2048];
    size_t msg_len = 1, start, value_len;
    msg[0] = (uint8_t)sub;
    if (params != NULL) {
        if (!cb_map_value(raw, raw_len, 2, &start, &value_len) || value_len > sizeof msg - 1) {
            return ctap2_status(response, ST_INVALID_CBOR);
        }
        memcpy(msg + 1, raw + start, value_len);
        msg_len += value_len;
    }
    const char *bound = ctap->token.rp_id[0] != '\0' ? ctap->token.rp_id : NULL;
    const uint8_t st = ctap2_token_check(ctap, cb_find(req, 3, NULL), param, PERM_CM, bound, msg,
                                         msg_len);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    bound = ctap->token.rp_id[0] != '\0' ? ctap->token.rp_id : NULL;

    if (sub == SUB_METADATA || sub == SUB_RPS_BEGIN) {
        if (bound != NULL) {
            return ctap2_status(response, ST_PIN_AUTH_INVALID);
        }
        return sub == SUB_METADATA ? metadata(ctap, response, cap)
                                   : rps_begin(ctap, cid, response, cap);
    }
    if (params == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (sub == SUB_CREDS_BEGIN) {
        const cbor_item_t *hash = cb_find(params, 1, NULL);
        uint8_t bound_hash[32];
        if (!cb_is_bytes(hash) || cbor_bytestring_length(hash) != 32) {
            return ctap2_status(response,
                                hash == NULL ? ST_MISSING_PARAMETER : ST_INVALID_PARAMETER);
        }
        if (bound != NULL && (!ctap2_sha256(bound, strlen(bound), bound_hash) ||
                              memcmp(bound_hash, cbor_bytestring_handle(hash), 32) != 0)) {
            return ctap2_status(response, ST_PIN_AUTH_INVALID);
        }
        return creds_begin(ctap, cid, cbor_bytestring_handle(hash), response, cap);
    }

    fpta_rk rk;
    const cbor_item_t *descriptor = cb_find(params, 2, NULL);
    if (descriptor == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!find_by_id(ctap, descriptor, &rk)) {
        return ctap2_status(response, ST_NO_CREDENTIALS);
    }
    if (bound != NULL && strcmp(bound, rk.rp_id) != 0) {
        return ctap2_status(response, ST_PIN_AUTH_INVALID);
    }
    if (sub == SUB_UPDATE_USER) {
        return update_user(ctap, &rk, cb_find(params, 3, NULL), response);
    }
    return ctap2_status(response, fpta_store_delete_rk(ctap->store, &rk) ? ST_OK : ST_OTHER);
}
