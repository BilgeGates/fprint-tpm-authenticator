/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "fpta/u2f.h"

#include "credential.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INS_REGISTER 0x01
#define INS_AUTHENTICATE 0x02
#define INS_VERSION 0x03

#define CHECK_ONLY 0x07
#define ENFORCE_PRESENCE 0x03
#define NO_PRESENCE 0x08

#define SW_NO_ERROR 0x9000U
#define SW_WRONG_LENGTH 0x6700U
#define SW_CONDITIONS_NOT_SATISFIED 0x6985U
#define SW_COMMAND_NOT_ALLOWED 0x6986U
#define SW_WRONG_DATA 0x6a80U
#define SW_INS_NOT_SUPPORTED 0x6d00U
#define SW_CLA_NOT_SUPPORTED 0x6e00U
#define SW_UNKNOWN 0x6f00U

#define CERT_MAX 320U

struct fpta_u2f {
    fpta_tpm *tpm;
    fpta_store *store;
    const fpta_waiter *waiter;
};

typedef struct {
    uint8_t cla, ins, p1;
    const uint8_t *data;
    size_t len;
} apdu;

fpta_u2f *fpta_u2f_new(fpta_tpm *tpm, fpta_store *store, const fpta_waiter *waiter)
{
    fpta_u2f *u2f = calloc(1, sizeof *u2f);
    if (u2f != NULL) {
        u2f->tpm = tpm;
        u2f->store = store;
        u2f->waiter = waiter;
    }
    return u2f;
}

void fpta_u2f_free(fpta_u2f *u2f)
{
    free(u2f);
}

/* ISO 7816-4 cases 1 to 4, short and extended length. */
static bool parse(const uint8_t *in, size_t len, apdu *out)
{
    if (len < 4) {
        return false;
    }
    out->cla = in[0];
    out->ins = in[1];
    out->p1 = in[2];
    out->data = NULL;
    out->len = 0;
    if (len == 4 || len == 5) {
        return true;
    }
    size_t lc, head;
    if (in[4] != 0) {
        lc = in[4];
        head = 5;
        if (len != head + lc && len != head + lc + 1) {
            return false;
        }
    } else {
        if (len == 7) {
            return true;
        }
        if (len < 7) {
            return false;
        }
        lc = ((size_t)in[5] << 8) | in[6];
        head = 7;
        if (lc == 0 || (len != head + lc && len != head + lc + 2)) {
            return false;
        }
    }
    out->data = in + head;
    out->len = lc;
    return true;
}

static size_t status(uint8_t *response, size_t off, unsigned sw)
{
    response[off] = (uint8_t)(sw >> 8);
    response[off + 1] = (uint8_t)sw;
    return off + 2;
}

/* A refusal must not map to 6985: clients resend on it, reopening the prompt. */
static unsigned verify(fpta_u2f *u2f, const uint8_t app[32], fpta_operation op)
{
    char label[32];
    (void)snprintf(label, sizeof label, "U2F app %02x%02x%02x%02x", app[0], app[1], app[2],
                   app[3]);
    switch (fpta_uv_verify(label, op, u2f->waiter)) {
    case FPTA_UV_OK:
        return SW_NO_ERROR;
    case FPTA_UV_TIMEOUT:
    case FPTA_UV_CANCELLED:
        return SW_CONDITIONS_NOT_SATISFIED;
    default:
        return SW_COMMAND_NOT_ALLOWED;
    }
}

static bool sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    return EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL) == 1;
}

static size_t der_header(uint8_t tag, size_t len, uint8_t *out)
{
    out[0] = tag;
    if (len < 0x80) {
        out[1] = (uint8_t)len;
        return 2;
    }
    if (len < 0x100) {
        out[1] = 0x81;
        out[2] = (uint8_t)len;
        return 3;
    }
    out[1] = 0x82;
    out[2] = (uint8_t)(len >> 8);
    out[3] = (uint8_t)len;
    return 4;
}

/* U2F needs an attestation certificate; one shared by all keys would link
 * registrations, so each key certifies itself. */
static size_t certificate(fpta_u2f *u2f, const fpta_tpm_key *key, uint8_t out[CERT_MAX])
{
    static const uint8_t alg[] = {0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
                                  0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
    static const uint8_t name[] = {0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55,
                                   0x04, 0x03, 0x0c, 0x08, 'f',  'p',  't',  'a',  ' ',
                                   'U',  '2',  'F'};
    static const uint8_t validity[] = {0x30, 0x20, 0x17, 0x0d, '2', '0', '0', '1', '0',
                                       '1',  '0',  '0',  '0',  '0', '0', '0', 'Z', 0x18,
                                       0x0f, '9',  '9',  '9',  '9', '1', '2', '3', '1',
                                       '2',  '3',  '5',  '9',  '5', '9', 'Z'};
    static const uint8_t spki[] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                   0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                                   0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04};
    uint8_t body[256], tbs[260], digest[32], sig[FPTA_SIG_MAX];
    size_t n = 0;
    body[n++] = 0x02;
    body[n++] = 16;
    if (RAND_bytes(body + n, 16) != 1) {
        return 0;
    }
    body[n] = (uint8_t)((body[n] & 0x7f) | 0x40);
    n += 16;
    memcpy(body + n, alg, sizeof alg);
    n += sizeof alg;
    memcpy(body + n, name, sizeof name);
    n += sizeof name;
    memcpy(body + n, validity, sizeof validity);
    n += sizeof validity;
    memcpy(body + n, name, sizeof name);
    n += sizeof name;
    memcpy(body + n, spki, sizeof spki);
    n += sizeof spki;
    memcpy(body + n, key->x, 32);
    memcpy(body + n + 32, key->y, 32);
    n += 64;

    const size_t head = der_header(0x30, n, tbs);
    memcpy(tbs + head, body, n);
    const size_t tbs_len = head + n;
    const size_t sig_len = sha256(tbs, tbs_len, digest)
                               ? fpta_cred_sign(u2f->tpm, key->blob, key->blob_len, digest, sig)
                               : 0;
    if (sig_len == 0 || sig_len > FPTA_SIG_MAX) {
        return 0;
    }
    const size_t content = tbs_len + sizeof alg + 3 + sig_len;
    if (4 + content > CERT_MAX) {
        return 0;
    }
    size_t off = der_header(0x30, content, out);
    memcpy(out + off, tbs, tbs_len);
    off += tbs_len;
    memcpy(out + off, alg, sizeof alg);
    off += sizeof alg;
    off += der_header(0x03, sig_len + 1, out + off);
    out[off++] = 0;
    memcpy(out + off, sig, sig_len);
    return off + sig_len;
}

static size_t do_register(fpta_u2f *u2f, const apdu *a, uint8_t *response, size_t cap)
{
    if (a->len != 64) {
        return status(response, 0, SW_WRONG_LENGTH);
    }
    const uint8_t *challenge = a->data;
    const uint8_t *app = a->data + 32;
    const unsigned sw = verify(u2f, app, FPTA_OP_REGISTER);
    if (sw != SW_NO_ERROR) {
        return status(response, 0, sw);
    }

    fpta_tpm_key key;
    uint8_t handle[FPTA_U2F_HANDLE_MAX], cert[CERT_MAX], sig[FPTA_SIG_MAX];
    size_t handle_len = 0;
    /* A coordinate with a leading zero byte does not pack: draw another key. */
    for (int attempt = 0; attempt < 3 && handle_len == 0; attempt++) {
        if (!fpta_tpm_create(u2f->tpm, &key)) {
            break;
        }
        handle_len = fpta_cred_wrap_short(fpta_store_secret(u2f->store), app, &key, 0, handle);
    }
    const size_t cert_len = handle_len != 0 ? certificate(u2f, &key, cert) : 0;

    uint8_t signed_data[1 + 32 + 32 + FPTA_U2F_HANDLE_MAX + 65], digest[32];
    size_t n = 0, sig_len = 0;
    if (cert_len != 0) {
        signed_data[n++] = 0x00;
        memcpy(signed_data + n, app, 32);
        n += 32;
        memcpy(signed_data + n, challenge, 32);
        n += 32;
        memcpy(signed_data + n, handle, handle_len);
        n += handle_len;
        signed_data[n++] = 0x04;
        memcpy(signed_data + n, key.x, 32);
        memcpy(signed_data + n + 32, key.y, 32);
        n += 64;
        sig_len = sha256(signed_data, n, digest)
                      ? fpta_cred_sign(u2f->tpm, key.blob, key.blob_len, digest, sig)
                      : 0;
    }
    if (sig_len == 0 || 1 + 65 + 1 + handle_len + cert_len + sig_len + 2 > cap) {
        OPENSSL_cleanse(&key, sizeof key);
        return status(response, 0, SW_UNKNOWN);
    }

    size_t off = 0;
    response[off++] = 0x05;
    response[off++] = 0x04;
    memcpy(response + off, key.x, 32);
    memcpy(response + off + 32, key.y, 32);
    off += 64;
    response[off++] = (uint8_t)handle_len;
    memcpy(response + off, handle, handle_len);
    off += handle_len;
    memcpy(response + off, cert, cert_len);
    off += cert_len;
    memcpy(response + off, sig, sig_len);
    off += sig_len;
    OPENSSL_cleanse(&key, sizeof key);
    return status(response, off, SW_NO_ERROR);
}

static size_t do_authenticate(fpta_u2f *u2f, const apdu *a, uint8_t *response, size_t cap)
{
    if (a->len < 65 || a->len != 65U + a->data[64]) {
        return status(response, 0, SW_WRONG_LENGTH);
    }
    if (a->p1 != CHECK_ONLY && a->p1 != ENFORCE_PRESENCE && a->p1 != NO_PRESENCE) {
        return status(response, 0, SW_WRONG_DATA);
    }
    const uint8_t *challenge = a->data;
    const uint8_t *app = a->data + 32;
    fpta_cred cred;
    /* Only short handles: CTAP2 credentials, with their credProtect levels, stay CTAP2. */
    if (a->data[64] == 0 || a->data[65] != 3 ||
        !fpta_cred_open(fpta_store_secret(u2f->store), app, a->data + 65, a->data[64], &cred)) {
        return status(response, 0, SW_WRONG_DATA);
    }
    if (a->p1 == CHECK_ONLY) {
        return status(response, 0, SW_CONDITIONS_NOT_SATISFIED);
    }
    const uint8_t presence = a->p1 == ENFORCE_PRESENCE ? 0x01 : 0x00;
    if (presence) {
        const unsigned sw = verify(u2f, app, FPTA_OP_SIGN_IN);
        if (sw != SW_NO_ERROR) {
            return status(response, 0, sw);
        }
    }
    uint32_t counter;
    if (!fpta_store_next_counter(u2f->store, &counter)) {
        return status(response, 0, SW_UNKNOWN);
    }
    uint8_t signed_data[32 + 1 + 4 + 32], digest[32], sig[FPTA_SIG_MAX];
    memcpy(signed_data, app, 32);
    signed_data[32] = presence;
    signed_data[33] = (uint8_t)(counter >> 24);
    signed_data[34] = (uint8_t)(counter >> 16);
    signed_data[35] = (uint8_t)(counter >> 8);
    signed_data[36] = (uint8_t)counter;
    memcpy(signed_data + 37, challenge, 32);
    const size_t sig_len = sha256(signed_data, sizeof signed_data, digest)
                               ? fpta_cred_sign(u2f->tpm, cred.blob, cred.blob_len, digest, sig)
                               : 0;
    if (sig_len == 0 || 5 + sig_len + 2 > cap) {
        return status(response, 0, SW_UNKNOWN);
    }
    memcpy(response, signed_data + 32, 5);
    memcpy(response + 5, sig, sig_len);
    return status(response, 5 + sig_len, SW_NO_ERROR);
}

size_t fpta_u2f_handle(fpta_u2f *u2f, const uint8_t *request, size_t len, uint8_t *response,
                       size_t cap)
{
    apdu a;
    if (cap < 8) {
        return 0;
    }
    if (!parse(request, len, &a)) {
        return status(response, 0, SW_WRONG_LENGTH);
    }
    if (a.cla != 0) {
        return status(response, 0, SW_CLA_NOT_SUPPORTED);
    }
    switch (a.ins) {
    case INS_REGISTER:
        return do_register(u2f, &a, response, cap);
    case INS_AUTHENTICATE:
        return do_authenticate(u2f, &a, response, cap);
    case INS_VERSION:
        if (a.len != 0) {
            return status(response, 0, SW_WRONG_LENGTH);
        }
        memcpy(response, "U2F_V2", 6);
        return status(response, 6, SW_NO_ERROR);
    default:
        return status(response, 0, SW_INS_NOT_SUPPORTED);
    }
}
