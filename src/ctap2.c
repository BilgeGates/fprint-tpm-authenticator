/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "cbor_util.h"
#include "credential.h"
#include "ctap2_private.h"
#include "fpta/ctaphid.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CMD_MAKE_CREDENTIAL 0x01
#define CMD_GET_ASSERTION 0x02
#define CMD_GET_INFO 0x04
#define CMD_CLIENT_PIN 0x06
#define CMD_RESET 0x07
#define CMD_GET_NEXT_ASSERTION 0x08
#define CMD_CRED_MGMT 0x0a
#define CMD_SELECTION 0x0b
#define CMD_LARGE_BLOBS 0x0c

#define NEXT_ASSERTION_MS 30000U
#define SIG_MAX FPTA_SIG_MAX
#define COSE_KEY_MAX 80U
#define EXTENSIONS_MAX 112U
#define AUTH_DATA_MAX (37U + 16U + 2U + FPTA_CRED_ID_MAX + COSE_KEY_MAX + EXTENSIONS_MAX)

static const uint8_t AAGUID[16] = {0x66, 0x70, 0x74, 0x61, 0x2d, 0x74, 0x70, 0x6d,
                                   0x2d, 0x66, 0x69, 0x64, 0x6f, 0x32, 0x00, 0x01};

uint64_t ctap2_now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_BOOTTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

size_t ctap2_status(uint8_t *response, uint8_t code)
{
    response[0] = code;
    return 1;
}

size_t ctap2_reply(cbor_item_t *map, bool ok, uint8_t *response, size_t cap)
{
    if (ok) {
        const size_t n = cb_serialize(map, response + 1, cap - 1);
        if (n > 0) {
            response[0] = ST_OK;
            return n + 1;
        }
    } else if (map != NULL) {
        cbor_decref(&map);
    }
    response[0] = ST_OTHER;
    return 1;
}

bool ctap2_sha256(const void *data, size_t len, uint8_t out[32])
{
    return EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL) == 1;
}

bool ctap2_read_uint(const cbor_item_t *item, uint64_t *value)
{
    if (item == NULL || !cbor_isa_uint(item)) {
        return false;
    }
    *value = cbor_get_int(item);
    return true;
}

uint8_t ctap2_verify_user(fpta_ctap2 *ctap, const char *rp_id, fpta_operation op)
{
    switch (fpta_uv_verify(rp_id, op, ctap->waiter)) {
    case FPTA_UV_OK:
        return ST_OK;
    case FPTA_UV_TIMEOUT:
        return ST_USER_ACTION_TIMEOUT;
    case FPTA_UV_CANCELLED:
        return ST_KEEPALIVE_CANCEL;
    default:
        return ST_OPERATION_DENIED;
    }
}

cbor_item_t *ctap2_cose_key(const uint8_t x[32], const uint8_t y[32], uint8_t alg)
{
    cbor_item_t *map = cbor_new_definite_map(5);
    if (map == NULL || !cb_put(map, cb_uint(1), cb_uint(2)) ||
        !cb_put(map, cb_uint(3), cb_negint(alg)) || !cb_put(map, cb_negint(0), cb_uint(1)) ||
        !cb_put(map, cb_negint(1), cb_bytes(x, 32)) ||
        !cb_put(map, cb_negint(2), cb_bytes(y, 32))) {
        if (map != NULL) {
            cbor_decref(&map);
        }
        return NULL;
    }
    return map;
}

static bool read_rp_id(const cbor_item_t *item, char out[FPTA_RP_ID_MAX + 1])
{
    if (!cb_is_text(item) || cbor_string_length(item) == 0 ||
        cbor_string_length(item) > FPTA_RP_ID_MAX) {
        return false;
    }
    const unsigned char *s = cbor_string_handle(item);
    for (size_t i = 0; i < cbor_string_length(item); i++) {
        if (s[i] < 0x21 || s[i] > 0x7e) {
            return false;
        }
    }
    memcpy(out, s, cbor_string_length(item));
    out[cbor_string_length(item)] = '\0';
    return true;
}

static void read_name(const cbor_item_t *item, char out[FPTA_NAME_MAX + 1])
{
    out[0] = '\0';
    if (!cb_is_text(item)) {
        return;
    }
    const unsigned char *s = cbor_string_handle(item);
    size_t len = cbor_string_length(item);
    if (len > FPTA_NAME_MAX) {
        len = FPTA_NAME_MAX;
        while (len > 0 && (s[len] & 0xc0) == 0x80) {
            len--;
        }
    }
    memcpy(out, s, len);
    out[len] = '\0';
}

typedef struct {
    bool rk, uv, up, has_up;
} options_t;

static uint8_t read_options(const cbor_item_t *map, options_t *opt)
{
    *opt = (options_t){.up = true};
    if (map == NULL) {
        return ST_OK;
    }
    if (!cb_is_map(map)) {
        return ST_UNEXPECTED_TYPE;
    }
    const char *names[] = {"rk", "uv", "up"};
    for (size_t i = 0; i < 3; i++) {
        const cbor_item_t *v = cb_find(map, 0, names[i]);
        if (v == NULL) {
            continue;
        }
        if (!cbor_is_bool(v)) {
            return ST_UNEXPECTED_TYPE;
        }
        const bool value = cbor_get_bool(v);
        if (i == 0) {
            opt->rk = value;
        } else if (i == 1) {
            opt->uv = value;
        } else {
            opt->up = value;
            opt->has_up = true;
        }
    }
    return ST_OK;
}

/* CTAP 2.1, getAssertion step 7: the level decides whether a credential exists for a
 * request that ends without user verification. */
static bool cred_visible(uint8_t cred_flags, bool uv, bool allow_list)
{
    const uint8_t level = fpta_cred_protect(cred_flags);
    return uv || level == 1 || (level == 2 && allow_list);
}

static uint8_t list_match(const fpta_ctap2 *ctap, const cbor_item_t *list,
                          const uint8_t rp_hash[32], bool uv, const cbor_item_t **match)
{
    *match = NULL;
    if (list == NULL) {
        return ST_OK;
    }
    if (!cb_is_array(list)) {
        return ST_UNEXPECTED_TYPE;
    }
    cbor_item_t **items = cbor_array_handle(list);
    for (size_t i = 0; i < cbor_array_size(list); i++) {
        if (!cb_is_map(items[i])) {
            return ST_UNEXPECTED_TYPE;
        }
        const cbor_item_t *type = cb_find(items[i], 0, "type");
        const cbor_item_t *id = cb_find(items[i], 0, "id");
        if (!cb_is_text(type) || !cb_is_bytes(id)) {
            return ST_UNEXPECTED_TYPE;
        }
        fpta_cred cred;
        if (*match == NULL && cb_text_equals(type, "public-key") &&
            fpta_cred_open(fpta_store_secret(ctap->store), rp_hash, cbor_bytestring_handle(id),
                           cbor_bytestring_length(id), &cred) &&
            cred_visible(cred.flags, uv, true)) {
            *match = id;
        }
    }
    return ST_OK;
}

static size_t sign_assertion(fpta_ctap2 *ctap, const uint8_t *tpm_blob, size_t tpm_blob_len,
                             const uint8_t *auth_data, size_t auth_len, const uint8_t cdh[32],
                             uint8_t out[SIG_MAX])
{
    uint8_t message[AUTH_DATA_MAX + 32], digest[32];
    if (auth_len > AUTH_DATA_MAX) {
        return 0;
    }
    memcpy(message, auth_data, auth_len);
    memcpy(message + auth_len, cdh, 32);
    if (!ctap2_sha256(message, auth_len + 32, digest)) {
        return 0;
    }
    return fpta_cred_sign(ctap->tpm, tpm_blob, tpm_blob_len, digest, out);
}

static void auth_header(uint8_t out[37], const uint8_t rp_hash[32], uint8_t flags,
                        uint32_t counter)
{
    memcpy(out, rp_hash, 32);
    out[32] = flags;
    out[33] = (uint8_t)(counter >> 24);
    out[34] = (uint8_t)(counter >> 16);
    out[35] = (uint8_t)(counter >> 8);
    out[36] = (uint8_t)counter;
}

/* A zero-length pinUvAuthParam asks whether a PIN is set, after a touch. */
static uint8_t probe_pin(fpta_ctap2 *ctap, const char *rp_id)
{
    const uint8_t result = ctap2_verify_user(ctap, rp_id, FPTA_OP_SELECT);
    return result == ST_OK ? ST_PIN_NOT_SET : result;
}

static uint8_t pin_uv_param(fpta_ctap2 *ctap, const cbor_item_t *param, const cbor_item_t *protocol,
                            uint8_t permission, const char *rp_id, const uint8_t cdh[32],
                            bool *used)
{
    *used = false;
    if (param == NULL) {
        return ST_OK;
    }
    if (!cb_is_bytes(param)) {
        return ST_UNEXPECTED_TYPE;
    }
    if (cbor_bytestring_length(param) == 0) {
        return probe_pin(ctap, rp_id);
    }
    const uint8_t st = ctap2_token_check(ctap, protocol, param, permission, rp_id, cdh, 32);
    *used = st == ST_OK;
    return st;
}

static uint8_t user_presence(fpta_ctap2 *ctap, bool token_used, const char *rp_id,
                             fpta_operation op)
{
    if (token_used && ctap2_token_take_presence(ctap)) {
        return ST_OK;
    }
    return ctap2_verify_user(ctap, rp_id, op);
}

static size_t get_info(uint8_t *response, size_t cap)
{
    cbor_item_t *info = cbor_new_definite_map(11);
    cbor_item_t *versions = cbor_new_definite_array(3);
    cbor_item_t *extensions = cbor_new_definite_array(3);
    cbor_item_t *options = cbor_new_definite_map(7);
    cbor_item_t *protocols = cbor_new_definite_array(2);
    cbor_item_t *transports = cbor_new_definite_array(1);
    cbor_item_t *algorithms = cbor_new_definite_array(1);
    cbor_item_t *es256 = cbor_new_definite_map(2);
    cbor_item_t *items[] = {cb_text("U2F_V2"),      cb_text("FIDO_2_0"),
                            cb_text("FIDO_2_1"),    cb_text("credProtect"),
                            cb_text("hmac-secret"), cb_text("largeBlobKey"),
                            cb_uint(2),             cb_uint(1),
                            cb_text("usb")};
    const size_t n_items = sizeof items / sizeof items[0];
    bool ok = info != NULL && versions != NULL && extensions != NULL && options != NULL &&
              protocols != NULL && transports != NULL && algorithms != NULL && es256 != NULL;
    for (size_t i = 0; i < n_items; i++) {
        ok = ok && items[i] != NULL;
    }
    ok = ok && cbor_array_push(versions, items[0]) && cbor_array_push(versions, items[1]) &&
         cbor_array_push(versions, items[2]) && cbor_array_push(extensions, items[3]) &&
         cbor_array_push(extensions, items[4]) && cbor_array_push(extensions, items[5]) &&
         cbor_array_push(protocols, items[6]) && cbor_array_push(protocols, items[7]) &&
         cbor_array_push(transports, items[8]) &&
         cb_put(options, cb_text("rk"), cbor_build_bool(true)) &&
         cb_put(options, cb_text("up"), cbor_build_bool(true)) &&
         cb_put(options, cb_text("uv"), cbor_build_bool(true)) &&
         cb_put(options, cb_text("plat"), cbor_build_bool(false)) &&
         cb_put(options, cb_text("credMgmt"), cbor_build_bool(true)) &&
         cb_put(options, cb_text("largeBlobs"), cbor_build_bool(true)) &&
         cb_put(options, cb_text("pinUvAuthToken"), cbor_build_bool(true)) &&
         cb_put(es256, cb_text("alg"), cb_negint(6)) &&
         cb_put(es256, cb_text("type"), cb_text("public-key")) &&
         cbor_array_push(algorithms, es256);
    for (size_t i = 0; i < n_items; i++) {
        if (items[i] != NULL) {
            cbor_decref(&items[i]);
        }
    }
    if (ok) {
        ok = cb_put(info, cb_uint(1), cbor_incref(versions)) &&
             cb_put(info, cb_uint(2), cbor_incref(extensions)) &&
             cb_put(info, cb_uint(3), cb_bytes(AAGUID, sizeof AAGUID)) &&
             cb_put(info, cb_uint(4), cbor_incref(options)) &&
             cb_put(info, cb_uint(5), cbor_build_uint16(FPTA_MAX_MESSAGE)) &&
             cb_put(info, cb_uint(6), cbor_incref(protocols)) &&
             cb_put(info, cb_uint(7), cb_uint(32)) &&
             cb_put(info, cb_uint(8), cbor_build_uint16(FPTA_CRED_ID_MAX)) &&
             cb_put(info, cb_uint(9), cbor_incref(transports)) &&
             cb_put(info, cb_uint(10), cbor_incref(algorithms)) &&
             cb_put(info, cb_uint(11), cbor_build_uint16(FPTA_LARGE_BLOB_MAX));
    }
    cbor_item_t *owned[] = {versions,   extensions, options, protocols,
                            transports, algorithms, es256};
    for (size_t i = 0; i < 7; i++) {
        if (owned[i] != NULL) {
            cbor_decref(&owned[i]);
        }
    }
    return ctap2_reply(info, ok, response, cap);
}

typedef struct {
    bool hmac_secret;
    bool large_blob_key;
    uint8_t protect;
} mc_extensions;

static uint8_t read_large_blob_key(const cbor_item_t *ext, bool *wanted)
{
    const cbor_item_t *value = cb_find(ext, 0, "largeBlobKey");
    *wanted = value != NULL;
    return value == NULL || (cbor_is_bool(value) && cbor_get_bool(value)) ? ST_OK
                                                                          : ST_INVALID_OPTION;
}

/* Unknown extensions are ignored, as CTAP requires. */
static uint8_t read_mc_extensions(const cbor_item_t *ext, mc_extensions *out)
{
    *out = (mc_extensions){0};
    if (ext == NULL) {
        return ST_OK;
    }
    if (!cb_is_map(ext)) {
        return ST_UNEXPECTED_TYPE;
    }
    const cbor_item_t *hmac = cb_find(ext, 0, "hmac-secret");
    if (hmac != NULL) {
        if (!cbor_is_bool(hmac)) {
            return ST_UNEXPECTED_TYPE;
        }
        out->hmac_secret = cbor_get_bool(hmac);
    }
    const cbor_item_t *protect = cb_find(ext, 0, "credProtect");
    if (protect != NULL) {
        uint64_t level;
        if (!ctap2_read_uint(protect, &level)) {
            return ST_UNEXPECTED_TYPE;
        }
        /* An unknown level must not silently become a weaker one. */
        if (level < 1 || level > 3) {
            return ST_INVALID_OPTION;
        }
        out->protect = (uint8_t)level;
    }
    return read_large_blob_key(ext, &out->large_blob_key);
}

static uint8_t cred_flags_for(const mc_extensions *ext)
{
    return (uint8_t)((ext->hmac_secret ? FPTA_CRED_HMAC_SECRET : 0U) |
                     (ext->large_blob_key ? FPTA_CRED_LARGE_BLOB : 0U) |
                     ((uint8_t)ext->protect << FPTA_CRED_PROTECT_SHIFT));
}

static size_t mc_extension_output(const mc_extensions *ext, uint8_t *out, size_t cap)
{
    const size_t count = (ext->hmac_secret ? 1U : 0U) + (ext->protect != 0 ? 1U : 0U);
    if (count == 0) {
        return 0;
    }
    cbor_item_t *map = cbor_new_definite_map(count);
    if (map == NULL ||
        (ext->protect != 0 && !cb_put(map, cb_text("credProtect"), cb_uint(ext->protect))) ||
        (ext->hmac_secret && !cb_put(map, cb_text("hmac-secret"), cbor_build_bool(true)))) {
        if (map != NULL) {
            cbor_decref(&map);
        }
        return SIZE_MAX;
    }
    const size_t n = cb_serialize(map, out, cap);
    return n == 0 ? SIZE_MAX : n;
}

static size_t make_credential(fpta_ctap2 *ctap, const cbor_item_t *req, uint8_t *response,
                              size_t cap)
{
    const cbor_item_t *cdh = cb_find(req, 1, NULL);
    const cbor_item_t *rp = cb_find(req, 2, NULL);
    const cbor_item_t *user = cb_find(req, 3, NULL);
    const cbor_item_t *params = cb_find(req, 4, NULL);
    if (cdh == NULL || rp == NULL || user == NULL || params == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    if (!cb_is_bytes(cdh) || !cb_is_map(rp) || !cb_is_map(user) || !cb_is_array(params)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (cbor_bytestring_length(cdh) != 32) {
        return ctap2_status(response, ST_INVALID_LENGTH);
    }
    fpta_rk record = {0};
    uint8_t rp_hash[32];
    const cbor_item_t *user_id = cb_find(user, 0, "id");
    if (!read_rp_id(cb_find(rp, 0, "id"), record.rp_id) || !cb_is_bytes(user_id)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (cbor_bytestring_length(user_id) == 0 ||
        cbor_bytestring_length(user_id) > FPTA_USER_ID_MAX) {
        return ctap2_status(response, ST_INVALID_LENGTH);
    }
    record.user_id_len = cbor_bytestring_length(user_id);
    memcpy(record.user_id, cbor_bytestring_handle(user_id), record.user_id_len);
    read_name(cb_find(user, 0, "name"), record.name);
    read_name(cb_find(user, 0, "displayName"), record.display);

    bool token_used;
    uint8_t st = pin_uv_param(ctap, cb_find(req, 8, NULL), cb_find(req, 9, NULL), PERM_MC,
                              record.rp_id, cbor_bytestring_handle(cdh), &token_used);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }

    bool es256 = false;
    cbor_item_t **list = cbor_array_handle(params);
    for (size_t i = 0; i < cbor_array_size(params); i++) {
        if (!cb_is_map(list[i])) {
            return ctap2_status(response, ST_UNEXPECTED_TYPE);
        }
        const cbor_item_t *alg = cb_find(list[i], 0, "alg");
        es256 |= cb_text_equals(cb_find(list[i], 0, "type"), "public-key") && alg != NULL &&
                 cbor_isa_negint(alg) && cbor_get_int(alg) == 6;
    }
    if (!es256) {
        return ctap2_status(response, ST_UNSUPPORTED_ALGORITHM);
    }

    options_t opt;
    mc_extensions ext;
    st = read_options(cb_find(req, 7, NULL), &opt);
    if (st == ST_OK) {
        st = read_mc_extensions(cb_find(req, 6, NULL), &ext);
    }
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    if ((opt.has_up && !opt.up) || (ext.large_blob_key && !opt.rk)) {
        return ctap2_status(response, ST_INVALID_OPTION);
    }

    const cbor_item_t *excluded = NULL;
    if (!ctap2_sha256(record.rp_id, strlen(record.rp_id), rp_hash)) {
        return ctap2_status(response, ST_OTHER);
    }
    st = list_match(ctap, cb_find(req, 5, NULL), rp_hash, true, &excluded);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }

    const fpta_operation op = excluded != NULL ? FPTA_OP_SELECT : FPTA_OP_REGISTER;
    st = user_presence(ctap, token_used, record.rp_id, op);
    if (token_used) {
        ctap2_token_clear(ctap);
    }
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    if (excluded != NULL) {
        return ctap2_status(response, ST_CREDENTIAL_EXCLUDED);
    }

    fpta_tpm_key key;
    uint32_t counter;
    if (!fpta_tpm_create(ctap->tpm, &key)) {
        return ctap2_status(response, ST_OTHER);
    }
    record.cred_id_len = fpta_cred_wrap(fpta_store_secret(ctap->store), rp_hash, &key,
                                        cred_flags_for(&ext), record.cred_id);
    if (record.cred_id_len == 0 || !fpta_store_next_counter(ctap->store, &counter)) {
        return ctap2_status(response, ST_OTHER);
    }
    record.seq = counter;

    uint8_t auth[AUTH_DATA_MAX], sig[SIG_MAX];
    size_t off = 37;
    memcpy(auth + off, AAGUID, 16);
    off += 16;
    auth[off++] = (uint8_t)(record.cred_id_len >> 8);
    auth[off++] = (uint8_t)record.cred_id_len;
    memcpy(auth + off, record.cred_id, record.cred_id_len);
    off += record.cred_id_len;
    const size_t cose = cb_serialize(ctap2_cose_key(key.x, key.y, 6), auth + off, COSE_KEY_MAX);
    if (cose == 0) {
        return ctap2_status(response, ST_OTHER);
    }
    off += cose;
    const size_t ext_len = mc_extension_output(&ext, auth + off, EXTENSIONS_MAX);
    if (ext_len == SIZE_MAX) {
        return ctap2_status(response, ST_OTHER);
    }
    off += ext_len;
    auth_header(auth, rp_hash, (uint8_t)(FLAG_UP | FLAG_UV | FLAG_AT | (ext_len ? FLAG_ED : 0)),
                counter);

    const size_t sig_len = sign_assertion(ctap, key.blob, key.blob_len, auth, off,
                                          cbor_bytestring_handle(cdh), sig);
    if (sig_len == 0) {
        return ctap2_status(response, ST_OTHER);
    }
    if (opt.rk) {
        const fpta_save_result saved = fpta_store_save_rk(ctap->store, &record);
        if (saved != FPTA_SAVE_OK) {
            return ctap2_status(response, saved == FPTA_SAVE_FULL ? ST_KEY_STORE_FULL : ST_OTHER);
        }
    }

    uint8_t blob_key[32];
    if (ext.large_blob_key &&
        !ctap2_large_blob_key(ctap, record.cred_id, record.cred_id_len, blob_key)) {
        return ctap2_status(response, ST_OTHER);
    }
    cbor_item_t *out = cbor_new_definite_map(4);
    cbor_item_t *stmt = cbor_new_definite_map(2);
    bool ok = out != NULL && stmt != NULL && cb_put(stmt, cb_text("alg"), cb_negint(6)) &&
              cb_put(stmt, cb_text("sig"), cb_bytes(sig, sig_len)) &&
              cb_put(out, cb_uint(1), cb_text("packed")) &&
              cb_put(out, cb_uint(2), cb_bytes(auth, off)) &&
              cb_put(out, cb_uint(3), cbor_incref(stmt)) &&
              (!ext.large_blob_key || cb_put(out, cb_uint(5), cb_bytes(blob_key, 32)));
    OPENSSL_cleanse(blob_key, sizeof blob_key);
    if (stmt != NULL) {
        cbor_decref(&stmt);
    }
    return ctap2_reply(out, ok, response, cap);
}

static void forget_pending(fpta_ctap2 *ctap)
{
    ctap->pending_count = 0;
    ctap->pending_hmac = false;
    ctap->pending_large_blob_key = false;
    fpta_puv_forget(&ctap->pending_shared);
    OPENSSL_cleanse(ctap->pending_salt, sizeof ctap->pending_salt);
}

static size_t assertion_reply(fpta_ctap2 *ctap, const uint8_t *cred_id, size_t cred_len,
                              const fpta_rk *user, bool several, size_t count,
                              const uint8_t rp_hash[32], const uint8_t cdh[32], uint8_t flags,
                              uint8_t *response, size_t cap)
{
    fpta_cred cred;
    uint32_t counter;
    uint8_t auth[37 + EXTENSIONS_MAX], sig[SIG_MAX];
    size_t auth_len = 37;
    if (!fpta_cred_open(fpta_store_secret(ctap->store), rp_hash, cred_id, cred_len, &cred) ||
        !fpta_store_next_counter(ctap->store, &counter)) {
        return ctap2_status(response, ST_OTHER);
    }
    /* hmac-secret needs a touch and a credential created with the extension. */
    if (ctap->pending_hmac && (flags & FLAG_UP) && (cred.flags & FPTA_CRED_HMAC_SECRET)) {
        const size_t n = ctap2_hmac_output(ctap, cred_id, cred_len, (flags & FLAG_UV) != 0,
                                           &ctap->pending_shared, ctap->pending_salt,
                                           ctap->pending_salt_len, auth + 37, EXTENSIONS_MAX);
        if (n == 0) {
            return ctap2_status(response, ST_OTHER);
        }
        auth_len += n;
        flags |= FLAG_ED;
    }
    auth_header(auth, rp_hash, flags, counter);
    const size_t sig_len = sign_assertion(ctap, cred.blob, cred.blob_len, auth, auth_len, cdh, sig);
    if (sig_len == 0) {
        return ctap2_status(response, ST_OTHER);
    }

    cbor_item_t *out = cbor_new_definite_map(6);
    cbor_item_t *descriptor = cbor_new_definite_map(2);
    bool ok = out != NULL && descriptor != NULL &&
              cb_put(descriptor, cb_text("id"), cb_bytes(cred_id, cred_len)) &&
              cb_put(descriptor, cb_text("type"), cb_text("public-key")) &&
              cb_put(out, cb_uint(1), cbor_incref(descriptor)) &&
              cb_put(out, cb_uint(2), cb_bytes(auth, auth_len)) &&
              cb_put(out, cb_uint(3), cb_bytes(sig, sig_len));
    if (descriptor != NULL) {
        cbor_decref(&descriptor);
    }
    if (ok && user != NULL) {
        /* Names only after user verification. */
        const bool names = several && (flags & FLAG_UV) != 0;
        cbor_item_t *entity = cbor_new_definite_map(3);
        ok = entity != NULL &&
             cb_put(entity, cb_text("id"), cb_bytes(user->user_id, user->user_id_len)) &&
             (!names || user->name[0] == '\0' ||
              cb_put(entity, cb_text("name"), cb_text(user->name))) &&
             (!names || user->display[0] == '\0' ||
              cb_put(entity, cb_text("displayName"), cb_text(user->display))) &&
             cb_put(out, cb_uint(4), cbor_incref(entity));
        if (entity != NULL) {
            cbor_decref(&entity);
        }
    }
    if (ok && count > 1) {
        ok = cb_put(out, cb_uint(5), cb_uint((uint8_t)count));
    }
    /* Stricter than CTAP: the key, which decrypts the blob, needs a touch. */
    if (ok && ctap->pending_large_blob_key && flags != 0 &&
        (cred.flags & FPTA_CRED_LARGE_BLOB)) {
        uint8_t blob_key[32];
        ok = ctap2_large_blob_key(ctap, cred_id, cred_len, blob_key) &&
             cb_put(out, cb_uint(7), cb_bytes(blob_key, 32));
        OPENSSL_cleanse(blob_key, sizeof blob_key);
    }
    return ctap2_reply(out, ok, response, cap);
}

static uint8_t read_ga_extensions(fpta_ctap2 *ctap, const cbor_item_t *ext)
{
    if (ext == NULL) {
        return ST_OK;
    }
    if (!cb_is_map(ext)) {
        return ST_UNEXPECTED_TYPE;
    }
    const uint8_t blob_st = read_large_blob_key(ext, &ctap->pending_large_blob_key);
    if (blob_st != ST_OK) {
        return blob_st;
    }
    const cbor_item_t *hmac = cb_find(ext, 0, "hmac-secret");
    if (hmac == NULL) {
        return ST_OK;
    }
    const uint8_t st = ctap2_hmac_request(ctap, hmac, &ctap->pending_shared, ctap->pending_salt,
                                          &ctap->pending_salt_len);
    ctap->pending_hmac = st == ST_OK;
    return st;
}

static size_t discoverable(fpta_ctap2 *ctap, const char *rp_id, const uint8_t rp_hash[32],
                           bool uv)
{
    const size_t total = fpta_store_find_rk(ctap->store, rp_id, ctap->pending, FPTA_RK_MAX);
    size_t kept = 0;
    for (size_t i = 0; i < total; i++) {
        fpta_cred cred;
        if (fpta_cred_open(fpta_store_secret(ctap->store), rp_hash, ctap->pending[i].cred_id,
                           ctap->pending[i].cred_id_len, &cred) &&
            cred_visible(cred.flags, uv, false)) {
            if (kept != i) {
                ctap->pending[kept] = ctap->pending[i];
            }
            kept++;
        }
    }
    return kept;
}

static size_t get_assertion(fpta_ctap2 *ctap, uint32_t cid, const cbor_item_t *req,
                            uint8_t *response, size_t cap)
{
    const cbor_item_t *rp = cb_find(req, 1, NULL);
    const cbor_item_t *cdh = cb_find(req, 2, NULL);
    if (rp == NULL || cdh == NULL) {
        return ctap2_status(response, ST_MISSING_PARAMETER);
    }
    char rp_id[FPTA_RP_ID_MAX + 1];
    uint8_t rp_hash[32];
    if (!read_rp_id(rp, rp_id) || !cb_is_bytes(cdh)) {
        return ctap2_status(response, ST_UNEXPECTED_TYPE);
    }
    if (cbor_bytestring_length(cdh) != 32) {
        return ctap2_status(response, ST_INVALID_LENGTH);
    }
    bool token_used;
    uint8_t st = pin_uv_param(ctap, cb_find(req, 6, NULL), cb_find(req, 7, NULL), PERM_GA, rp_id,
                              cbor_bytestring_handle(cdh), &token_used);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    options_t opt;
    st = read_options(cb_find(req, 5, NULL), &opt);
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    if (opt.rk) {
        return ctap2_status(response, ST_UNSUPPORTED_OPTION);
    }
    if (!ctap2_sha256(rp_id, strlen(rp_id), rp_hash)) {
        return ctap2_status(response, ST_OTHER);
    }

    const cbor_item_t *allow = cb_find(req, 3, NULL);
    const cbor_item_t *match = NULL;
    const bool uv = token_used || opt.up || opt.uv;
    st = list_match(ctap, allow, rp_hash, uv, &match);
    if (st == ST_OK) {
        st = read_ga_extensions(ctap, cb_find(req, 4, NULL));
    }
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }
    const bool discover = allow == NULL || cbor_array_size(allow) == 0;
    size_t found = 0;
    if (discover) {
        found = discoverable(ctap, rp_id, rp_hash, uv);
    }
    if (discover ? found == 0 : match == NULL) {
        return ctap2_status(response, ST_NO_CREDENTIALS);
    }

    uint8_t flags = 0;
    if (token_used) {
        st = opt.up ? user_presence(ctap, true, rp_id, FPTA_OP_SIGN_IN) : ST_OK;
        ctap2_token_clear(ctap);
        flags = (uint8_t)(FLAG_UV | (opt.up ? FLAG_UP : 0U));
    } else if (opt.up || opt.uv) {
        st = ctap2_verify_user(ctap, rp_id, FPTA_OP_SIGN_IN);
        flags = (uint8_t)(FLAG_UV | (opt.up ? FLAG_UP : 0U));
    }
    if (st != ST_OK) {
        return ctap2_status(response, st);
    }

    if (!discover) {
        return assertion_reply(ctap, cbor_bytestring_handle(match), cbor_bytestring_length(match),
                               NULL, false, 1, rp_hash, cbor_bytestring_handle(cdh), flags,
                               response, cap);
    }
    if (found > 1 && flags != 0) {
        ctap->pending_count = found;
        ctap->pending_index = 1;
        ctap->pending_cid = cid;
        ctap->pending_deadline = ctap2_now_ms() + NEXT_ASSERTION_MS;
        ctap->pending_flags = flags;
        memcpy(ctap->pending_rp_hash, rp_hash, 32);
        memcpy(ctap->pending_cdh, cbor_bytestring_handle(cdh), 32);
    }
    return assertion_reply(ctap, ctap->pending[0].cred_id, ctap->pending[0].cred_id_len,
                           &ctap->pending[0], found > 1, flags != 0 ? found : 1, rp_hash,
                           cbor_bytestring_handle(cdh), flags, response, cap);
}

static size_t next_assertion(fpta_ctap2 *ctap, uint32_t cid, uint8_t *response, size_t cap)
{
    if (ctap->pending_index >= ctap->pending_count || cid != ctap->pending_cid ||
        ctap2_now_ms() > ctap->pending_deadline) {
        forget_pending(ctap);
        return ctap2_status(response, ST_NOT_ALLOWED);
    }
    const fpta_rk *rk = &ctap->pending[ctap->pending_index++];
    ctap->pending_deadline = ctap2_now_ms() + NEXT_ASSERTION_MS;
    return assertion_reply(ctap, rk->cred_id, rk->cred_id_len, rk, true, 0, ctap->pending_rp_hash,
                           ctap->pending_cdh, ctap->pending_flags, response, cap);
}

fpta_ctap2 *fpta_ctap2_new(fpta_tpm *tpm, fpta_store *store, const fpta_waiter *waiter)
{
    fpta_ctap2 *ctap = calloc(1, sizeof *ctap);
    if (ctap == NULL) {
        return NULL;
    }
    ctap->tpm = tpm;
    ctap->store = store;
    ctap->waiter = waiter;
    ctap->puv = fpta_puv_new();
    if (ctap->puv == NULL) {
        free(ctap);
        return NULL;
    }
    return ctap;
}

void fpta_ctap2_free(fpta_ctap2 *ctap)
{
    if (ctap != NULL) {
        fpta_puv_free(ctap->puv);
        OPENSSL_cleanse(ctap, sizeof *ctap);
        free(ctap);
    }
}

size_t fpta_ctap2_handle(void *opaque, uint32_t cid, const uint8_t *request, size_t request_len,
                         uint8_t *response, size_t cap)
{
    fpta_ctap2 *ctap = opaque;
    if (cap < 2 || request_len == 0) {
        return ctap2_status(response, ST_INVALID_LENGTH);
    }
    const uint8_t command = request[0];
    if (command != CMD_GET_NEXT_ASSERTION) {
        forget_pending(ctap);
    }
    if (command != CMD_CRED_MGMT) {
        ctap2_cred_mgmt_reset(ctap);
    }
    switch (command) {
    case CMD_GET_INFO:
        return get_info(response, cap);
    case CMD_GET_NEXT_ASSERTION:
        return next_assertion(ctap, cid, response, cap);
    case CMD_SELECTION:
        return ctap2_selection(ctap, response, cap);
    case CMD_RESET:
        /* A reset over CTAP would let any local client erase every credential. */
        return ctap2_status(response, ST_NOT_ALLOWED);
    case CMD_MAKE_CREDENTIAL:
    case CMD_GET_ASSERTION:
    case CMD_CLIENT_PIN:
    case CMD_CRED_MGMT:
    case CMD_LARGE_BLOBS:
        break;
    default:
        return ctap2_status(response, ST_INVALID_COMMAND);
    }
    const uint8_t *raw = request + 1;
    const size_t raw_len = request_len - 1;
    size_t end = 0;
    if (!cb_bounded(raw, raw_len, &end, 0) || end != raw_len) {
        return ctap2_status(response, ST_INVALID_CBOR);
    }
    struct cbor_load_result result;
    cbor_item_t *req = cbor_load(raw, raw_len, &result);
    if (req == NULL || result.error.code != CBOR_ERR_NONE || result.read != raw_len ||
        !cb_is_map(req) || !cb_unique_keys(req)) {
        if (req != NULL) {
            cbor_decref(&req);
        }
        return ctap2_status(response, ST_INVALID_CBOR);
    }
    size_t len;
    switch (command) {
    case CMD_MAKE_CREDENTIAL:
        len = make_credential(ctap, req, response, cap);
        break;
    case CMD_GET_ASSERTION:
        len = get_assertion(ctap, cid, req, response, cap);
        break;
    case CMD_CLIENT_PIN:
        len = ctap2_client_pin(ctap, req, response, cap);
        break;
    case CMD_LARGE_BLOBS:
        len = ctap2_large_blobs(ctap, req, response, cap);
        break;
    default:
        len = ctap2_cred_mgmt(ctap, cid, raw, raw_len, req, response, cap);
        break;
    }
    cbor_decref(&req);
    return len;
}
