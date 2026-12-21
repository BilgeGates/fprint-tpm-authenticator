/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "pin_uv.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

struct fpta_puv {
    EVP_PKEY *key;
};

fpta_puv *fpta_puv_new(void)
{
    fpta_puv *puv = calloc(1, sizeof *puv);
    if (puv != NULL && (puv->key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256")) == NULL) {
        free(puv);
        puv = NULL;
    }
    return puv;
}

void fpta_puv_free(fpta_puv *puv)
{
    if (puv != NULL) {
        EVP_PKEY_free(puv->key);
        free(puv);
    }
}

static bool coordinate(const EVP_PKEY *key, const char *name, uint8_t out[32])
{
    BIGNUM *bn = NULL;
    const bool ok = EVP_PKEY_get_bn_param(key, name, &bn) == 1 && BN_bn2binpad(bn, out, 32) == 32;
    BN_free(bn);
    return ok;
}

bool fpta_puv_public(const fpta_puv *puv, uint8_t x[32], uint8_t y[32])
{
    return coordinate(puv->key, OSSL_PKEY_PARAM_EC_PUB_X, x) &&
           coordinate(puv->key, OSSL_PKEY_PARAM_EC_PUB_Y, y);
}

static EVP_PKEY *peer_key(const uint8_t x[32], const uint8_t y[32])
{
    uint8_t point[65];
    point[0] = 0x04;
    memcpy(point + 1, x, 32);
    memcpy(point + 33, y, 32);
    char group[] = "prime256v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *peer = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &peer, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
    const bool valid = ctx != NULL && EVP_PKEY_public_check(ctx) == 1;
    EVP_PKEY_CTX_free(ctx);
    if (!valid) {
        EVP_PKEY_free(peer);
        return NULL;
    }
    return peer;
}

static bool hkdf(const uint8_t z[32], const char *info, uint8_t out[32])
{
    uint8_t salt[32] = {0};
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof salt),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)z, 32),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info)),
        OSSL_PARAM_construct_end(),
    };
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = kdf != NULL ? EVP_KDF_CTX_new(kdf) : NULL;
    const bool ok = ctx != NULL && EVP_KDF_derive(ctx, out, 32, params) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool fpta_puv_protocol_ok(uint64_t protocol)
{
    return protocol == 1 || protocol == 2;
}

bool fpta_puv_agree(const fpta_puv *puv, uint8_t protocol, const uint8_t x[32],
                    const uint8_t y[32], fpta_puv_shared *out)
{
    uint8_t z[32];
    size_t z_len = sizeof z;
    bool ok = false;
    memset(out, 0, sizeof *out);
    EVP_PKEY *peer = fpta_puv_protocol_ok(protocol) ? peer_key(x, y) : NULL;
    EVP_PKEY_CTX *ctx = peer != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, puv->key, NULL) : NULL;
    if (ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
        EVP_PKEY_derive(ctx, z, &z_len) == 1 && z_len == sizeof z) {
        out->protocol = protocol;
        if (protocol == 1) {
            ok = EVP_Digest(z, sizeof z, out->hmac_key, NULL, EVP_sha256(), NULL) == 1;
            memcpy(out->aes_key, out->hmac_key, 32);
        } else {
            ok = hkdf(z, "CTAP2 HMAC key", out->hmac_key) && hkdf(z, "CTAP2 AES key", out->aes_key);
        }
    }
    OPENSSL_cleanse(z, sizeof z);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    if (!ok) {
        fpta_puv_forget(out);
    }
    return ok;
}

void fpta_puv_forget(fpta_puv_shared *shared)
{
    OPENSSL_cleanse(shared, sizeof *shared);
}

static bool cbc(bool encrypt, const uint8_t key[32], const uint8_t iv[16], const uint8_t *in,
                size_t len, uint8_t *out)
{
    int n = 0, last = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const bool ok = ctx != NULL && len <= INT32_MAX &&
                    EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv, encrypt) == 1 &&
                    EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
                    EVP_CipherUpdate(ctx, out, &n, in, (int)len) == 1 &&
                    EVP_CipherFinal_ex(ctx, out + n, &last) == 1 && (size_t)(n + last) == len;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

size_t fpta_puv_encrypt(const fpta_puv_shared *shared, const uint8_t *in, size_t len,
                        uint8_t *out, size_t cap)
{
    const size_t iv_len = shared->protocol == 2 ? 16 : 0;
    uint8_t iv[16] = {0};
    if (len == 0 || len % 16 != 0 || cap < iv_len + len ||
        (iv_len != 0 && RAND_bytes(iv, sizeof iv) != 1)) {
        return 0;
    }
    memcpy(out, iv, iv_len);
    return cbc(true, shared->aes_key, iv, in, len, out + iv_len) ? iv_len + len : 0;
}

size_t fpta_puv_decrypt(const fpta_puv_shared *shared, const uint8_t *in, size_t len,
                        uint8_t *out, size_t cap)
{
    const size_t iv_len = shared->protocol == 2 ? 16 : 0;
    uint8_t iv[16] = {0};
    if (len <= iv_len || (len - iv_len) % 16 != 0 || cap < len - iv_len) {
        return 0;
    }
    memcpy(iv, in, iv_len);
    return cbc(false, shared->aes_key, iv, in + iv_len, len - iv_len, out) ? len - iv_len : 0;
}

bool fpta_puv_verify(uint8_t protocol, const uint8_t *key, size_t key_len, const uint8_t *msg,
                     size_t msg_len, const uint8_t *mac, size_t mac_len)
{
    uint8_t full[32];
    unsigned int out = 0;
    const size_t want = protocol == 1 ? 16 : 32;
    if (!fpta_puv_protocol_ok(protocol) || mac_len != want ||
        HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len, full, &out) == NULL ||
        out != sizeof full) {
        return false;
    }
    const bool ok = CRYPTO_memcmp(full, mac, want) == 0;
    OPENSSL_cleanse(full, sizeof full);
    return ok;
}
