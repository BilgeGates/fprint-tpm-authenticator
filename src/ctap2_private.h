/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_CTAP2_PRIVATE_H
#define FPTA_CTAP2_PRIVATE_H

#include "fpta/ctap2.h"
#include "fpta/store.h"
#include "pin_uv.h"

#include <cbor.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ST_OK = 0x00,
    ST_INVALID_COMMAND = 0x01,
    ST_INVALID_PARAMETER = 0x02,
    ST_INVALID_LENGTH = 0x03,
    ST_INVALID_SEQ = 0x04,
    ST_UNEXPECTED_TYPE = 0x11,
    ST_INVALID_CBOR = 0x12,
    ST_MISSING_PARAMETER = 0x14,
    ST_LARGE_BLOB_STORAGE_FULL = 0x18,
    ST_CREDENTIAL_EXCLUDED = 0x19,
    ST_UNSUPPORTED_ALGORITHM = 0x26,
    ST_OPERATION_DENIED = 0x27,
    ST_KEY_STORE_FULL = 0x28,
    ST_UNSUPPORTED_OPTION = 0x2b,
    ST_INVALID_OPTION = 0x2c,
    ST_KEEPALIVE_CANCEL = 0x2d,
    ST_NO_CREDENTIALS = 0x2e,
    ST_USER_ACTION_TIMEOUT = 0x2f,
    ST_NOT_ALLOWED = 0x30,
    ST_PIN_AUTH_INVALID = 0x33,
    ST_PIN_NOT_SET = 0x35,
    ST_PUAT_REQUIRED = 0x36,
    ST_INTEGRITY_FAILURE = 0x3c,
    ST_INVALID_SUBCOMMAND = 0x3e,
    ST_UNAUTHORIZED_PERMISSION = 0x40,
    ST_OTHER = 0x7f
};

#define FLAG_UP 0x01U
#define FLAG_UV 0x04U
#define FLAG_AT 0x40U
#define FLAG_ED 0x80U

#define PERM_MC 0x01U
#define PERM_GA 0x02U
#define PERM_CM 0x04U
#define PERM_LBW 0x10U
#define PERM_SUPPORTED (PERM_MC | PERM_GA | PERM_CM | PERM_LBW)

/* Built-in UV attempts per request; fpta never blocks UV. */
#define UV_ATTEMPTS 3U

typedef struct {
    bool valid;
    bool user_present;
    uint8_t permissions;
    uint8_t value[32];
    char rp_id[FPTA_RP_ID_MAX + 1];
    uint64_t expires_ms;
} ctap2_token;

typedef enum { CM_NONE, CM_RPS, CM_CREDS } ctap2_cm_mode;

struct fpta_ctap2 {
    fpta_tpm *tpm;
    fpta_store *store;
    const fpta_waiter *waiter;
    fpta_puv *puv;
    ctap2_token token;

    fpta_rk pending[FPTA_RK_MAX];
    size_t pending_count;
    size_t pending_index;
    uint32_t pending_cid;
    uint64_t pending_deadline;
    uint8_t pending_rp_hash[32];
    uint8_t pending_cdh[32];
    uint8_t pending_flags;
    bool pending_hmac;
    bool pending_large_blob_key;
    fpta_puv_shared pending_shared;
    uint8_t pending_salt[64];
    size_t pending_salt_len;

    fpta_rk cm[FPTA_RK_MAX];
    fpta_rk scratch[FPTA_RK_MAX];
    size_t cm_count;
    size_t cm_index;
    ctap2_cm_mode cm_mode;
    uint32_t cm_cid;
    uint64_t cm_deadline;

    size_t lb_expected;
    size_t lb_next;
    uint8_t lb_buffer[FPTA_LARGE_BLOB_MAX];
    uint8_t lb_pending[FPTA_LARGE_BLOB_MAX];
};

uint64_t ctap2_now_ms(void);
size_t ctap2_status(uint8_t *response, uint8_t code);
size_t ctap2_reply(cbor_item_t *map, bool ok, uint8_t *response, size_t cap);
bool ctap2_sha256(const void *data, size_t len, uint8_t out[32]);
uint8_t ctap2_verify_user(fpta_ctap2 *ctap, const char *rp_id, fpta_operation op);
/* COSE_Key for P-256; alg is the encoded negative integer (6 for ES256, 24 for ECDH). */
cbor_item_t *ctap2_cose_key(const uint8_t x[32], const uint8_t y[32], uint8_t alg);
bool ctap2_read_uint(const cbor_item_t *item, uint64_t *value);

size_t ctap2_client_pin(fpta_ctap2 *ctap, const cbor_item_t *req, uint8_t *response, size_t cap);
size_t ctap2_selection(fpta_ctap2 *ctap, uint8_t *response, size_t cap);
uint8_t ctap2_token_check(fpta_ctap2 *ctap, const cbor_item_t *protocol, const cbor_item_t *param,
                          uint8_t permission, const char *rp_id, const uint8_t *msg,
                          size_t msg_len);
bool ctap2_token_take_presence(fpta_ctap2 *ctap);
void ctap2_token_clear(fpta_ctap2 *ctap);
bool ctap2_agreement_key(const cbor_item_t *key, uint8_t x[32], uint8_t y[32]);

uint8_t ctap2_hmac_request(fpta_ctap2 *ctap, const cbor_item_t *input, fpta_puv_shared *shared,
                           uint8_t salt[64], size_t *salt_len);
size_t ctap2_hmac_output(const fpta_ctap2 *ctap, const uint8_t *cred_id, size_t cred_len, bool uv,
                         const fpta_puv_shared *shared, const uint8_t *salt, size_t salt_len,
                         uint8_t *out, size_t cap);

size_t ctap2_cred_mgmt(fpta_ctap2 *ctap, uint32_t cid, const uint8_t *raw, size_t raw_len,
                       const cbor_item_t *req, uint8_t *response, size_t cap);
void ctap2_cred_mgmt_reset(fpta_ctap2 *ctap);

size_t ctap2_large_blobs(fpta_ctap2 *ctap, const cbor_item_t *req, uint8_t *response, size_t cap);
void ctap2_large_blob_reset(fpta_ctap2 *ctap);
bool ctap2_large_blob_key(const fpta_ctap2 *ctap, const uint8_t *cred_id, size_t cred_len,
                          uint8_t out[32]);

#endif
