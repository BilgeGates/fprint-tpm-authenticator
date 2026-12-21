/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
/* The raw cases implement the client side with OpenSSL, independently of src/. */
#undef NDEBUG
#include "e2e_common.h"

#include <assert.h>
#include <cbor.h>
#include <fido/credman.h>
#include <fido/es256.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <string.h>
#include <unistd.h>

#define ST_OK 0x00
#define ST_INVALID_PARAMETER 0x02
#define ST_INVALID_LENGTH 0x03
#define ST_INVALID_SEQ 0x04
#define ST_UNEXPECTED_TYPE 0x11
#define ST_MISSING_PARAMETER 0x14
#define ST_LARGE_BLOB_STORAGE_FULL 0x18
#define ST_OPERATION_DENIED 0x27
#define ST_INVALID_OPTION 0x2c
#define ST_NO_CREDENTIALS 0x2e
#define ST_NOT_ALLOWED 0x30
#define ST_PIN_AUTH_INVALID 0x33
#define ST_PIN_NOT_SET 0x35
#define ST_PUAT_REQUIRED 0x36
#define ST_INTEGRITY_FAILURE 0x3c
#define ST_INVALID_SUBCOMMAND 0x3e
#define ST_UNAUTHORIZED_PERMISSION 0x40

static const unsigned char CDH[32] = {0x21, 7, 7, 7};

static unsigned char raw_cid[4];

static void raw_open(void)
{
    unsigned char init[65] = {0, 0xff, 0xff, 0xff, 0xff, 0x86, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    unsigned char reply[64];
    assert(io_write(&channel, init, sizeof init) == 65);
    assert(io_read(&channel, reply, sizeof reply, 2000) == 64);
    assert(reply[4] == 0x86 && memcmp(reply + 7, init + 8, 8) == 0);
    memcpy(raw_cid, reply + 15, 4);
}

/* CTAP2 canonical CBOR: map keys sorted by encoded length, then bytewise. */
static void assert_canonical(const cbor_item_t *item)
{
    if (cbor_isa_array(item)) {
        for (size_t i = 0; i < cbor_array_size(item); i++) {
            assert_canonical(cbor_array_handle(item)[i]);
        }
        return;
    }
    if (!cbor_isa_map(item)) {
        return;
    }
    const struct cbor_pair *pairs = cbor_map_handle(item);
    unsigned char *prev = NULL;
    size_t prev_len = 0;
    for (size_t i = 0; i < cbor_map_size(item); i++) {
        unsigned char *key = NULL;
        size_t size = 0;
        const size_t len = cbor_serialize_alloc(pairs[i].key, &key, &size);
        assert(len > 0);
        assert(prev == NULL || prev_len < len ||
               (prev_len == len && memcmp(prev, key, len) < 0));
        free(prev);
        prev = key;
        prev_len = len;
        assert_canonical(pairs[i].value);
    }
    free(prev);
}

static void check_reply(const unsigned char *reply, size_t len)
{
    if (len < 2 || reply[0] != ST_OK) {
        return;
    }
    struct cbor_load_result r;
    cbor_item_t *item = cbor_load(reply + 1, len - 1, &r);
    assert(item != NULL && r.read == len - 1);
    assert_canonical(item);
    cbor_decref(&item);
}

static size_t exchange(unsigned char hid_cmd, const unsigned char *msg, size_t total,
                       unsigned char *out, size_t cap)
{
    size_t sent = 0;
    for (unsigned seq = 0; sent < total || seq == 0; seq++) {
        unsigned char report[65] = {0};
        memcpy(report + 1, raw_cid, 4);
        size_t room;
        if (seq == 0) {
            report[5] = hid_cmd;
            report[6] = (unsigned char)(total >> 8);
            report[7] = (unsigned char)total;
            room = 57;
            memcpy(report + 8, msg, total < room ? total : room);
        } else {
            report[5] = (unsigned char)(seq - 1);
            room = 59;
            memcpy(report + 6, msg + sent, total - sent < room ? total - sent : room);
        }
        sent += total - sent < room ? total - sent : room;
        assert(io_write(&channel, report, sizeof report) == 65);
    }
    unsigned char packet[64];
    do {
        assert(io_read(&channel, packet, sizeof packet, 15000) == 64);
    } while (packet[4] == 0xbb);
    assert(memcmp(packet, raw_cid, 4) == 0 && packet[4] == hid_cmd);
    const size_t want = ((size_t)packet[5] << 8) | packet[6];
    assert(want <= cap);
    size_t got = want < 57 ? want : 57;
    memcpy(out, packet + 7, got);
    while (got < want) {
        assert(io_read(&channel, packet, sizeof packet, 2000) == 64);
        const size_t n = want - got < 59 ? want - got : 59;
        memcpy(out + got, packet + 5, n);
        got += n;
    }
    return want;
}

static size_t raw(unsigned char cmd, const unsigned char *body, size_t len, unsigned char *out,
                  size_t cap)
{
    unsigned char msg[8192];
    assert(len + 1 <= sizeof msg);
    msg[0] = cmd;
    if (len > 0) {
        memcpy(msg + 1, body, len);
    }
    const size_t n = exchange(0x90, msg, len + 1, out, cap);
    check_reply(out, n);
    return n;
}

static unsigned apdu_sw(const unsigned char *reply, size_t n)
{
    assert(n >= 2);
    return ((unsigned)reply[n - 2] << 8) | reply[n - 1];
}

/* Extended-length APDU, the encoding libfido2 uses. */
static size_t u2f(unsigned char ins, unsigned char p1, const unsigned char *data, size_t len,
                  unsigned char *out, size_t cap)
{
    unsigned char apdu[600] = {0x00, ins, p1, 0x00};
    size_t n = 4;
    if (len > 0) {
        apdu[n++] = 0;
        apdu[n++] = (unsigned char)(len >> 8);
        apdu[n++] = (unsigned char)len;
        memcpy(apdu + n, data, len);
        n += len;
    }
    return exchange(0x83, apdu, n, out, cap);
}

static size_t send_map(unsigned char cmd, cbor_item_t *map, unsigned char *out, size_t cap)
{
    unsigned char *buf = NULL;
    size_t buf_size = 0;
    const size_t len = cbor_serialize_alloc(map, &buf, &buf_size);
    assert(len > 0);
    cbor_decref(&map);
    const size_t n = raw(cmd, buf, len, out, cap);
    free(buf);
    return n;
}

static void put(cbor_item_t *map, cbor_item_t *key, cbor_item_t *value)
{
    assert(cbor_map_add(map, (struct cbor_pair){.key = cbor_move(key), .value = cbor_move(value)}));
}

static cbor_item_t *reply_map(const unsigned char *reply, size_t len)
{
    assert(len >= 1 && reply[0] == ST_OK);
    struct cbor_load_result result;
    cbor_item_t *map = cbor_load(reply + 1, len - 1, &result);
    assert(map != NULL && cbor_isa_map(map));
    return map;
}

static cbor_item_t *find(const cbor_item_t *map, int key, const char *text)
{
    const struct cbor_pair *pairs = cbor_map_handle(map);
    for (size_t i = 0; i < cbor_map_size(map); i++) {
        const cbor_item_t *k = pairs[i].key;
        if (text == NULL ? cbor_isa_uint(k) && (int)cbor_get_int(k) == key
                         : cbor_isa_string(k) && cbor_string_length(k) == strlen(text) &&
                               memcmp(cbor_string_handle(k), text, strlen(text)) == 0) {
            return pairs[i].value;
        }
        if (text == NULL && key < 0 && cbor_isa_negint(k) && -1 - (int)cbor_get_int(k) == key) {
            return pairs[i].value;
        }
    }
    return NULL;
}

typedef struct {
    int protocol;
    unsigned char hmac_key[32];
    unsigned char aes_key[32];
    unsigned char x[32], y[32];
} client;

static void point(EVP_PKEY *key, unsigned char x[32], unsigned char y[32])
{
    BIGNUM *bx = NULL, *by = NULL;
    assert(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &bx) == 1);
    assert(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &by) == 1);
    assert(BN_bn2binpad(bx, x, 32) == 32 && BN_bn2binpad(by, y, 32) == 32);
    BN_free(bx);
    BN_free(by);
}

static EVP_PKEY *public_key(const unsigned char x[32], const unsigned char y[32])
{
    unsigned char octets[65] = {4};
    memcpy(octets + 1, x, 32);
    memcpy(octets + 33, y, 32);
    char group[] = "prime256v1";
    OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
                           OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, octets, 65),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    assert(ctx != NULL && EVP_PKEY_fromdata_init(ctx) == 1 &&
           EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) == 1);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void kdf(const unsigned char z[32], const char *info, unsigned char out[32])
{
    unsigned char salt[32] = {0};
    size_t out_len = 32;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    assert(ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
           EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) == 1 &&
           EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, 32) == 1 &&
           EVP_PKEY_CTX_set1_hkdf_key(ctx, z, 32) == 1 &&
           EVP_PKEY_CTX_add1_hkdf_info(ctx, (const unsigned char *)info, (int)strlen(info)) == 1 &&
           EVP_PKEY_derive(ctx, out, &out_len) == 1 && out_len == 32);
    EVP_PKEY_CTX_free(ctx);
}

static cbor_item_t *cose(const unsigned char x[32], const unsigned char y[32])
{
    cbor_item_t *map = cbor_new_definite_map(5);
    put(map, cbor_build_uint8(1), cbor_build_uint8(2));
    put(map, cbor_build_uint8(3), cbor_build_negint8(24));
    put(map, cbor_build_negint8(0), cbor_build_uint8(1));
    put(map, cbor_build_negint8(1), cbor_build_bytestring(x, 32));
    put(map, cbor_build_negint8(2), cbor_build_bytestring(y, 32));
    return map;
}

static cbor_item_t *pin_request(int protocol, int sub)
{
    cbor_item_t *map = cbor_new_definite_map(5);
    if (protocol >= 0) {
        put(map, cbor_build_uint8(1), cbor_build_uint8((uint8_t)protocol));
    }
    put(map, cbor_build_uint8(2), cbor_build_uint8((uint8_t)sub));
    return map;
}

static void agree(int protocol, client *c)
{
    unsigned char reply[512];
    const size_t n = send_map(0x06, pin_request(protocol, 2), reply, sizeof reply);
    cbor_item_t *map = reply_map(reply, n);
    const cbor_item_t *key = find(map, 1, NULL);
    assert(key != NULL && cbor_isa_map(key));
    const cbor_item_t *alg = find(key, 3, NULL);
    assert(alg != NULL && cbor_isa_negint(alg) && cbor_get_int(alg) == 24);
    const cbor_item_t *ax = find(key, -2, NULL), *ay = find(key, -3, NULL);
    assert(ax != NULL && ay != NULL && cbor_bytestring_length(ax) == 32);
    EVP_PKEY *peer = public_key(cbor_bytestring_handle(ax), cbor_bytestring_handle(ay));
    cbor_decref(&map);

    EVP_PKEY *mine = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    unsigned char z[32];
    size_t z_len = sizeof z;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, mine, NULL);
    assert(EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
           EVP_PKEY_derive(ctx, z, &z_len) == 1 && z_len == 32);
    EVP_PKEY_CTX_free(ctx);
    c->protocol = protocol;
    point(mine, c->x, c->y);
    if (protocol == 1) {
        assert(EVP_Digest(z, 32, c->hmac_key, NULL, EVP_sha256(), NULL) == 1);
        memcpy(c->aes_key, c->hmac_key, 32);
    } else {
        kdf(z, "CTAP2 HMAC key", c->hmac_key);
        kdf(z, "CTAP2 AES key", c->aes_key);
    }
    EVP_PKEY_free(mine);
    EVP_PKEY_free(peer);
}

static size_t seal(const client *c, bool enc, const unsigned char *in, size_t len,
                    unsigned char *out)
{
    unsigned char iv[16] = {0};
    size_t iv_len = c->protocol == 2 ? 16 : 0, body = len;
    if (enc && iv_len) {
        assert(RAND_bytes(iv, 16) == 1);
        memcpy(out, iv, 16);
    } else if (!enc && iv_len) {
        memcpy(iv, in, 16);
        in += 16;
        body -= 16;
    }
    int n = 0, last = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    assert(EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, c->aes_key, iv, enc) == 1 &&
           EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
           EVP_CipherUpdate(ctx, out + (enc ? iv_len : 0), &n, in, (int)body) == 1 &&
           EVP_CipherFinal_ex(ctx, out + (enc ? iv_len : 0) + n, &last) == 1);
    EVP_CIPHER_CTX_free(ctx);
    return enc ? iv_len + body : body;
}

static size_t mac(int protocol, const unsigned char *key, const unsigned char *msg, size_t len,
                  unsigned char out[32])
{
    unsigned int n = 0;
    assert(HMAC(EVP_sha256(), key, 32, msg, len, out, &n) != NULL && n == 32);
    return protocol == 1 ? 16 : 32;
}

static int token_request(client *c, int protocol, int permissions, const char *rp,
                         unsigned char token[32])
{
    unsigned char reply[512], plain[48];
    agree(protocol, c);
    cbor_item_t *map = pin_request(protocol, 6);
    put(map, cbor_build_uint8(3), cose(c->x, c->y));
    put(map, cbor_build_uint8(9), cbor_build_uint8((uint8_t)permissions));
    if (rp != NULL) {
        put(map, cbor_build_uint8(10), cbor_build_string(rp));
    }
    const size_t n = send_map(0x06, map, reply, sizeof reply);
    if (reply[0] != ST_OK) {
        return reply[0];
    }
    cbor_item_t *out = reply_map(reply, n);
    const cbor_item_t *sealed = find(out, 2, NULL);
    assert(sealed != NULL && cbor_bytestring_length(sealed) == (protocol == 2 ? 48U : 32U));
    assert(seal(c, false, cbor_bytestring_handle(sealed), cbor_bytestring_length(sealed), plain) ==
           32);
    memcpy(token, plain, 32);
    cbor_decref(&out);
    return ST_OK;
}

typedef struct {
    const unsigned char *param;
    size_t param_len;
    int protocol;
    bool hmac;
    bool rk;
    int protect;
    int large_blob_key;
} mc_args;

static cbor_item_t *rp_entity(const char *rp)
{
    cbor_item_t *map = cbor_new_definite_map(1);
    put(map, cbor_build_string("id"), cbor_build_string(rp));
    return map;
}

static cbor_item_t *user_entity(const char *user)
{
    cbor_item_t *map = cbor_new_definite_map(2);
    put(map, cbor_build_string("id"),
        cbor_build_bytestring((const unsigned char *)user, strlen(user)));
    put(map, cbor_build_string("name"), cbor_build_string(user));
    return map;
}

static size_t raw_mc(const char *rp, const char *user, const mc_args *args, unsigned char *reply,
                     size_t cap)
{
    cbor_item_t *map = cbor_new_definite_map(8);
    cbor_item_t *alg = cbor_new_definite_map(2);
    cbor_item_t *algs = cbor_new_definite_array(1);
    put(alg, cbor_build_string("alg"), cbor_build_negint8(6));
    put(alg, cbor_build_string("type"), cbor_build_string("public-key"));
    assert(cbor_array_push(algs, cbor_move(alg)));
    put(map, cbor_build_uint8(1), cbor_build_bytestring(CDH, 32));
    put(map, cbor_build_uint8(2), rp_entity(rp));
    put(map, cbor_build_uint8(3), user_entity(user));
    put(map, cbor_build_uint8(4), algs);
    if (args != NULL && (args->hmac || args->protect != 0 || args->large_blob_key != 0)) {
        cbor_item_t *ext = cbor_new_definite_map(3);
        if (args->large_blob_key != 0) {
            put(ext, cbor_build_string("largeBlobKey"), cbor_build_bool(args->large_blob_key > 0));
        }
        if (args->hmac) {
            put(ext, cbor_build_string("hmac-secret"), cbor_build_bool(true));
        }
        if (args->protect < 0) {
            put(ext, cbor_build_string("credProtect"), cbor_build_string("high"));
        } else if (args->protect > 0) {
            put(ext, cbor_build_string("credProtect"), cbor_build_uint8((uint8_t)args->protect));
        }
        put(map, cbor_build_uint8(6), ext);
    }
    if (args != NULL && args->rk) {
        cbor_item_t *opt = cbor_new_definite_map(1);
        put(opt, cbor_build_string("rk"), cbor_build_bool(true));
        put(map, cbor_build_uint8(7), opt);
    }
    if (args != NULL && args->param != NULL) {
        put(map, cbor_build_uint8(8), cbor_build_bytestring(args->param, args->param_len));
    }
    if (args != NULL && args->protocol > 0) {
        put(map, cbor_build_uint8(9), cbor_build_uint8((uint8_t)args->protocol));
    }
    return send_map(0x01, map, reply, cap);
}

static unsigned char auth_flags(const unsigned char *reply, size_t len, int key)
{
    cbor_item_t *map = reply_map(reply, len);
    const cbor_item_t *auth = find(map, key, NULL);
    assert(auth != NULL && cbor_bytestring_length(auth) >= 37);
    const unsigned char flags = cbor_bytestring_handle(auth)[32];
    cbor_decref(&map);
    return flags;
}

static size_t cred_id(const unsigned char *reply, size_t len, unsigned char *id)
{
    cbor_item_t *map = reply_map(reply, len);
    const unsigned char *auth = cbor_bytestring_handle(find(map, 2, NULL));
    const size_t n = ((size_t)auth[53] << 8) | auth[54];
    memcpy(id, auth + 55, n);
    cbor_decref(&map);
    return n;
}

typedef struct {
    const unsigned char *param;
    size_t param_len;
    int protocol;
    const unsigned char *id;
    size_t id_len;
    cbor_item_t *hmac;
    bool no_up;
    bool large_blob_key;
} ga_args;

static size_t raw_ga(const char *rp, const ga_args *args, unsigned char *reply, size_t cap)
{
    cbor_item_t *map = cbor_new_definite_map(7);
    put(map, cbor_build_uint8(1), cbor_build_string(rp));
    put(map, cbor_build_uint8(2), cbor_build_bytestring(CDH, 32));
    if (args->id != NULL) {
        cbor_item_t *list = cbor_new_definite_array(1);
        cbor_item_t *d = cbor_new_definite_map(2);
        put(d, cbor_build_string("id"), cbor_build_bytestring(args->id, args->id_len));
        put(d, cbor_build_string("type"), cbor_build_string("public-key"));
        assert(cbor_array_push(list, cbor_move(d)));
        put(map, cbor_build_uint8(3), list);
    }
    if (args->hmac != NULL || args->large_blob_key) {
        cbor_item_t *ext = cbor_new_definite_map(2);
        if (args->hmac != NULL) {
            put(ext, cbor_build_string("hmac-secret"), args->hmac);
        }
        if (args->large_blob_key) {
            put(ext, cbor_build_string("largeBlobKey"), cbor_build_bool(true));
        }
        put(map, cbor_build_uint8(4), ext);
    }
    if (args->no_up) {
        cbor_item_t *opt = cbor_new_definite_map(1);
        put(opt, cbor_build_string("up"), cbor_build_bool(false));
        put(map, cbor_build_uint8(5), opt);
    }
    if (args->param != NULL) {
        put(map, cbor_build_uint8(6), cbor_build_bytestring(args->param, args->param_len));
    }
    if (args->protocol > 0) {
        put(map, cbor_build_uint8(7), cbor_build_uint8((uint8_t)args->protocol));
    }
    return send_map(0x02, map, reply, cap);
}

static void test_client_pin_errors(void)
{
    unsigned char reply[512];
    cbor_item_t *map = cbor_new_definite_map(1);
    put(map, cbor_build_uint8(1), cbor_build_uint8(2));
    assert(send_map(0x06, map, reply, sizeof reply) == 1 && reply[0] == ST_MISSING_PARAMETER);
    assert(send_map(0x06, pin_request(2, 1), reply, sizeof reply) == 1 &&
           reply[0] == ST_INVALID_SUBCOMMAND);
    assert(send_map(0x06, pin_request(-1, 2), reply, sizeof reply) == 1 &&
           reply[0] == ST_MISSING_PARAMETER);
    assert(send_map(0x06, pin_request(3, 2), reply, sizeof reply) == 1 &&
           reply[0] == ST_INVALID_PARAMETER);

    size_t n = send_map(0x06, pin_request(-1, 7), reply, sizeof reply);
    map = reply_map(reply, n);
    assert(cbor_get_int(find(map, 5, NULL)) == 3);
    cbor_decref(&map);

    client c;
    agree(1, &c);
    agree(2, &c);
}

static void test_token_errors(void)
{
    unsigned char reply[512], token[32];
    client c;
    assert(token_request(&c, 2, 0x08, NULL, token) == ST_UNAUTHORIZED_PERMISSION);
    assert(token_request(&c, 2, 0x01, NULL, token) == ST_MISSING_PARAMETER);
    assert(token_request(&c, 2, 0x00, "example.com", token) == ST_INVALID_PARAMETER);
    assert(token_request(&c, 2, 0x01, "deny.example", token) == ST_OPERATION_DENIED);

    agree(2, &c);
    unsigned char bad_y[32];
    memcpy(bad_y, c.y, 32);
    bad_y[31] ^= 1;
    cbor_item_t *map = pin_request(2, 6);
    put(map, cbor_build_uint8(3), cose(c.x, bad_y));
    put(map, cbor_build_uint8(9), cbor_build_uint8(1));
    put(map, cbor_build_uint8(10), cbor_build_string("example.com"));
    assert(send_map(0x06, map, reply, sizeof reply) == 1 && reply[0] == ST_INVALID_PARAMETER);
}

static void test_token_use(int protocol)
{
    unsigned char reply[2048], token[32], param[32];
    client c;
    assert(token_request(&c, protocol, 0x01, "token.example", token) == ST_OK);
    const size_t len = mac(protocol, token, CDH, 32, param);
    const mc_args with = {.param = param, .param_len = len, .protocol = protocol};
    size_t n = raw_mc("token.example", "dave", &with, reply, sizeof reply);
    assert((auth_flags(reply, n, 2) & 0x05) == 0x05);

    n = raw_mc("token.example", "dave", &with, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);

    assert(token_request(&c, protocol, 0x01, "token.example", token) == ST_OK);
    mac(protocol, token, CDH, 32, param);
    n = raw_mc("other.example", "dave", &with, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    assert(token_request(&c, protocol, 0x02, "token.example", token) == ST_OK);
    mac(protocol, token, CDH, 32, param);
    n = raw_mc("token.example", "dave", &with, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);

    assert(token_request(&c, protocol, 0x01, "token.example", token) == ST_OK);
    mac(protocol, token, CDH, 32, param);
    const mc_args wrong_len = {.param = param, .param_len = protocol == 1 ? 32 : 16,
                               .protocol = protocol};
    n = raw_mc("token.example", "dave", &wrong_len, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    param[0] ^= 1;
    n = raw_mc("token.example", "dave", &with, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    const mc_args no_protocol = {.param = param, .param_len = len};
    n = raw_mc("token.example", "dave", &no_protocol, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_MISSING_PARAMETER);
    const mc_args bad_protocol = {.param = param, .param_len = len, .protocol = 3};
    n = raw_mc("token.example", "dave", &bad_protocol, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
}

static void test_zero_length_param(void)
{
    unsigned char reply[512];
    const mc_args probe = {.param = (const unsigned char *)"", .param_len = 0};
    const size_t n = raw_mc("example.com", "erin", &probe, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_NOT_SET);
}

static cbor_item_t *hmac_input(const client *c, const unsigned char *salt, size_t salt_len,
                               bool spoil_auth, int protocol_field)
{
    unsigned char enc[80], auth[32];
    const size_t enc_len = seal(c, true, salt, salt_len, enc);
    const size_t auth_len = mac(c->protocol, c->hmac_key, enc, enc_len, auth);
    if (spoil_auth) {
        auth[3] ^= 1;
    }
    cbor_item_t *map = cbor_new_definite_map(4);
    put(map, cbor_build_uint8(1), cose(c->x, c->y));
    put(map, cbor_build_uint8(2), cbor_build_bytestring(enc, enc_len));
    put(map, cbor_build_uint8(3), cbor_build_bytestring(auth, auth_len));
    if (protocol_field > 0) {
        put(map, cbor_build_uint8(4), cbor_build_uint8((uint8_t)protocol_field));
    }
    return map;
}

static size_t hmac_output(const client *c, const unsigned char *reply, size_t len,
                          unsigned char out[64])
{
    cbor_item_t *map = reply_map(reply, len);
    const cbor_item_t *auth = find(map, 2, NULL);
    const unsigned char *a = cbor_bytestring_handle(auth);
    size_t n = 0;
    if (a[32] & 0x80) {
        struct cbor_load_result r;
        cbor_item_t *ext = cbor_load(a + 37, cbor_bytestring_length(auth) - 37, &r);
        const cbor_item_t *sealed = find(ext, 0, "hmac-secret");
        assert(sealed != NULL);
        n = seal(c, false, cbor_bytestring_handle(sealed), cbor_bytestring_length(sealed), out);
        cbor_decref(&ext);
    }
    cbor_decref(&map);
    return n;
}

static void test_hmac_secret(int protocol)
{
    unsigned char reply[2048], id[600], salt[64], out1[64], out2[64];
    const mc_args with_hmac = {.hmac = true};
    size_t n = raw_mc("hmac.example", "frank", &with_hmac, reply, sizeof reply);
    assert(auth_flags(reply, n, 2) & 0x80);
    const size_t id_len = cred_id(reply, n, id);
    memset(salt, 0x5a, sizeof salt);

    client c;
    agree(protocol, &c);
    ga_args ga = {.id = id, .id_len = id_len, .hmac = hmac_input(&c, salt, 32, false, protocol)};
    n = raw_ga("hmac.example", &ga, reply, sizeof reply);
    assert(hmac_output(&c, reply, n, out1) == 32);
    agree(protocol, &c);
    ga.hmac = hmac_input(&c, salt, 64, false, protocol);
    n = raw_ga("hmac.example", &ga, reply, sizeof reply);
    assert(hmac_output(&c, reply, n, out2) == 64);
    assert(memcmp(out1, out2, 32) == 0 && memcmp(out2, out2 + 32, 32) == 0);

    agree(protocol, &c);
    ga.hmac = hmac_input(&c, salt, 32, true, protocol);
    n = raw_ga("hmac.example", &ga, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    agree(protocol, &c);
    ga.hmac = hmac_input(&c, salt, 48, false, protocol);
    n = raw_ga("hmac.example", &ga, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_LENGTH);

    agree(protocol, &c);
    ga.hmac = hmac_input(&c, salt, 32, false, protocol);
    ga.no_up = true;
    n = raw_ga("hmac.example", &ga, reply, sizeof reply);
    assert(hmac_output(&c, reply, n, out2) == 0);
    ga.no_up = false;

    n = raw_mc("hmac.example", "grace", NULL, reply, sizeof reply);
    const size_t plain_len = cred_id(reply, n, id);
    agree(protocol, &c);
    ga = (ga_args){.id = id,
                   .id_len = plain_len,
                   .hmac = hmac_input(&c, salt, 32, false, protocol)};
    n = raw_ga("hmac.example", &ga, reply, sizeof reply);
    assert(hmac_output(&c, reply, n, out2) == 0);
}

/* Extension output of a makeCredential reply, or NULL when it has none. */
static cbor_item_t *mc_extensions(const unsigned char *reply, size_t len)
{
    cbor_item_t *map = reply_map(reply, len);
    const cbor_item_t *auth = find(map, 2, NULL);
    const unsigned char *a = cbor_bytestring_handle(auth);
    const size_t total = cbor_bytestring_length(auth);
    cbor_item_t *ext = NULL;
    if (a[32] & 0x80) {
        size_t off = 55 + (((size_t)a[53] << 8) | a[54]);
        struct cbor_load_result r;
        cbor_item_t *key = cbor_load(a + off, total - off, &r);
        assert(key != NULL);
        off += r.read;
        cbor_decref(&key);
        ext = cbor_load(a + off, total - off, &r);
        assert(ext != NULL && cbor_isa_map(ext) && off + r.read == total);
        assert_canonical(ext);
    }
    cbor_decref(&map);
    return ext;
}

static void test_cred_protect(void)
{
    unsigned char reply[2048], id2[600], id3[600];
    size_t len2 = 0, len3 = 0;
    mc_args args = {.rk = true, .protect = 4};
    size_t n = raw_mc("protect.example", "pat", &args, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_OPTION);
    args.protect = -1;
    n = raw_mc("protect.example", "pat", &args, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_UNEXPECTED_TYPE);

    for (int level = 1; level <= 3; level++) {
        const char user[3] = {'u', (char)('0' + level), '\0'};
        args.protect = level;
        n = raw_mc(level == 1 ? "protect1.example" : "protect.example", user, &args, reply,
                   sizeof reply);
        cbor_item_t *ext = mc_extensions(reply, n);
        assert(ext != NULL && cbor_map_size(ext) == 1 &&
               cbor_get_int(find(ext, 0, "credProtect")) == (uint64_t)level);
        cbor_decref(&ext);
        if (level == 2) {
            len2 = cred_id(reply, n, id2);
        } else if (level == 3) {
            len3 = cred_id(reply, n, id3);
        }
    }
    n = raw_mc("protect.example", "plain", &(mc_args){.rk = true}, reply, sizeof reply);
    assert(mc_extensions(reply, n) == NULL);
    n = raw_mc("both.example", "both", &(mc_args){.hmac = true, .protect = 2}, reply,
               sizeof reply);
    cbor_item_t *both = mc_extensions(reply, n);
    assert(both != NULL && cbor_map_size(both) == 2);
    cbor_decref(&both);

    ga_args ga = {.no_up = true};
    n = raw_ga("protect1.example", &ga, reply, sizeof reply);
    assert(reply[0] == ST_OK && auth_flags(reply, n, 2) == 0);
    n = raw_ga("protect.example", &ga, reply, sizeof reply);
    cbor_item_t *map = reply_map(reply, n);
    const cbor_item_t *who = find(find(map, 4, NULL), 0, "id");
    assert(find(map, 5, NULL) == NULL && cbor_bytestring_length(who) == 5 &&
           memcmp(cbor_bytestring_handle(who), "plain", 5) == 0);
    cbor_decref(&map);

    for (int level = 2; level <= 3; level++) {
        const char user[3] = {'h', (char)('0' + level), '\0'};
        n = raw_mc("hidden.example", user, &(mc_args){.rk = true, .protect = level}, reply,
                   sizeof reply);
        assert(reply[0] == ST_OK);
    }
    n = raw_ga("hidden.example", &(ga_args){.no_up = true}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NO_CREDENTIALS);
    n = raw_ga("hidden.example", &(ga_args){0}, reply, sizeof reply);
    map = reply_map(reply, n);
    assert(cbor_get_int(find(map, 5, NULL)) == 2);
    cbor_decref(&map);

    ga = (ga_args){.id = id2, .id_len = len2, .no_up = true};
    n = raw_ga("protect.example", &ga, reply, sizeof reply);
    assert(reply[0] == ST_OK && auth_flags(reply, n, 2) == 0);
    ga = (ga_args){.id = id3, .id_len = len3, .no_up = true};
    n = raw_ga("protect.example", &ga, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NO_CREDENTIALS);
    ga.no_up = false;
    n = raw_ga("protect.example", &ga, reply, sizeof reply);
    assert((auth_flags(reply, n, 2) & 0x05) == 0x05);

    n = raw_ga("protect.example", &(ga_args){0}, reply, sizeof reply);
    map = reply_map(reply, n);
    assert(cbor_get_int(find(map, 5, NULL)) == 3);
    cbor_decref(&map);
}

static const unsigned char EMPTY_ARRAY[17] = {0x80, 0x76, 0xbe, 0x8b, 0x52, 0x8d, 0x00, 0x75, 0xf7,
                                              0xaa, 0xe9, 0x8d, 0x6f, 0xa5, 0x7a, 0x6d, 0x3c};

typedef struct {
    long get;
    const unsigned char *set;
    size_t set_len;
    long offset;
    long length;
    const unsigned char *token;
    int permissions_protocol;
    bool spoil;
} lb_args;

static size_t raw_lb(const lb_args *a, unsigned char *reply, size_t cap)
{
    cbor_item_t *map = cbor_new_definite_map(6);
    if (a->get >= 0) {
        put(map, cbor_build_uint8(1), cbor_build_uint16((uint16_t)a->get));
    }
    if (a->set != NULL) {
        put(map, cbor_build_uint8(2), cbor_build_bytestring(a->set, a->set_len));
    }
    if (a->offset >= 0) {
        put(map, cbor_build_uint8(3), cbor_build_uint16((uint16_t)a->offset));
    }
    if (a->length >= 0) {
        put(map, cbor_build_uint8(4), cbor_build_uint16((uint16_t)a->length));
    }
    if (a->token != NULL) {
        unsigned char msg[70], param[32];
        memset(msg, 0xff, 32);
        msg[32] = 0x0c;
        msg[33] = 0;
        const uint32_t off = (uint32_t)a->offset;
        msg[34] = (unsigned char)off;
        msg[35] = (unsigned char)(off >> 8);
        msg[36] = (unsigned char)(off >> 16);
        msg[37] = (unsigned char)(off >> 24);
        assert(EVP_Digest(a->set, a->set_len, msg + 38, NULL, EVP_sha256(), NULL) == 1);
        const size_t len = mac(2, a->token, msg, sizeof msg, param);
        if (a->spoil) {
            param[5] ^= 1;
        }
        put(map, cbor_build_uint8(5), cbor_build_bytestring(param, len));
        if (a->permissions_protocol >= 0) {
            put(map, cbor_build_uint8(6), cbor_build_uint8(2));
        }
    }
    return send_map(0x0c, map, reply, cap);
}

static size_t read_array(unsigned char *out)
{
    unsigned char reply[8192];
    const size_t n = raw_lb(&(lb_args){.get = 7000, .offset = 0, .length = -1}, reply,
                            sizeof reply);
    cbor_item_t *map = reply_map(reply, n);
    const cbor_item_t *data = find(map, 1, NULL);
    const size_t len = cbor_bytestring_length(data);
    memcpy(out, cbor_bytestring_handle(data), len);
    cbor_decref(&map);
    return len;
}

static void test_large_blobs(void)
{
    unsigned char reply[8192], token[32], array[4200], before[4200];
    client c;
    assert(read_array(array) == 17 && memcmp(array, EMPTY_ARRAY, 17) == 0);

    size_t n = raw_lb(&(lb_args){.get = 10, .offset = -1, .length = -1}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_MISSING_PARAMETER);
    n = raw_lb(&(lb_args){.get = 10, .set = array, .set_len = 3, .offset = 0, .length = -1},
               reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    n = raw_lb(&(lb_args){.get = -1, .offset = 0, .length = -1}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    n = raw_lb(&(lb_args){.get = 1, .offset = 18, .length = -1}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    n = raw_lb(&(lb_args){.get = 7546, .offset = 0, .length = -1}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_LENGTH);
    n = raw_lb(&(lb_args){.get = 4, .offset = 0, .length = 4}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    n = raw_lb(&(lb_args){.get = 4, .offset = 5, .length = -1}, reply, sizeof reply);
    cbor_item_t *part = reply_map(reply, n);
    assert(cbor_bytestring_length(find(part, 1, NULL)) == 4 &&
           memcmp(cbor_bytestring_handle(find(part, 1, NULL)), EMPTY_ARRAY + 5, 4) == 0);
    cbor_decref(&part);

    /* One spare byte for the oversized final fragment below. */
    unsigned char blob[3001] = {0};
    const size_t blob_len = 3000;
    for (size_t i = 0; i < blob_len - 16; i++) {
        blob[i] = (unsigned char)(i * 13 + 1);
    }
    unsigned char digest[32];
    assert(EVP_Digest(blob, blob_len - 16, digest, NULL, EVP_sha256(), NULL) == 1);
    memcpy(blob + blob_len - 16, digest, 16);

    lb_args w = {.get = -1, .set = blob, .set_len = 1000, .offset = 0, .length = 3000};
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PUAT_REQUIRED);
    assert(token_request(&c, 2, 0x04, NULL, token) == ST_OK);
    w.token = token;
    w.permissions_protocol = -1;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_MISSING_PARAMETER);
    w.permissions_protocol = 2;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);

    assert(token_request(&c, 2, 0x10, NULL, token) == ST_OK);
    w.spoil = true;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    w.spoil = false;
    w.length = -1;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    w.length = 16;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    w.length = 4097;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_LARGE_BLOB_STORAGE_FULL);
    w.length = 3000;
    w.offset = 1000;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);

    w.offset = 0;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_OK);
    w = (lb_args){.get = -1, .set = blob + 1000, .set_len = 1000, .offset = 999, .length = -1,
                  .token = token, .permissions_protocol = 2};
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_SEQ);
    w.offset = 1000;
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_OK);
    w = (lb_args){.get = -1, .set = blob + 2000, .set_len = 1001, .offset = 2000, .length = -1,
                  .token = token, .permissions_protocol = 2};
    n = raw_lb(&w, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_PARAMETER);
    assert(read_array(array) == 17);

    for (int pass = 0; pass < 2; pass++) {
        const bool corrupt = pass == 0;
        if (corrupt) {
            blob[100] ^= 1;
        }
        w = (lb_args){.get = -1, .set = blob, .set_len = 2000, .offset = 0, .length = 3000,
                      .token = token, .permissions_protocol = 2};
        assert(raw_lb(&w, reply, sizeof reply) == 1 && reply[0] == ST_OK);
        w = (lb_args){.get = -1, .set = blob + 2000, .set_len = 1000, .offset = 2000,
                      .length = -1, .token = token, .permissions_protocol = 2};
        n = raw_lb(&w, reply, sizeof reply);
        assert(n == 1 && reply[0] == (corrupt ? ST_INTEGRITY_FAILURE : ST_OK));
        if (corrupt) {
            blob[100] ^= 1;
            assert(read_array(array) == 17 && memcmp(array, EMPTY_ARRAY, 17) == 0);
        }
    }
    assert(read_array(array) == 3000 && memcmp(array, blob, 3000) == 0);

    assert(token_request(&c, 2, 0x12, "blob.example", token) == ST_OK);
    memcpy(before, EMPTY_ARRAY, 17);
    w = (lb_args){.get = -1, .set = before, .set_len = 17, .offset = 0, .length = 17,
                  .token = token, .permissions_protocol = 2};
    assert(raw_lb(&w, reply, sizeof reply) == 1 && reply[0] == ST_OK);
    assert(read_array(array) == 17 && memcmp(array, EMPTY_ARRAY, 17) == 0);

    n = raw_mc("blob.example", "lena", &(mc_args){.large_blob_key = 1}, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_OPTION);
    n = raw_mc("blob.example", "lena", &(mc_args){.rk = true, .large_blob_key = -1}, reply,
               sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_OPTION);
    n = raw_mc("blob.example", "lena", &(mc_args){.rk = true, .large_blob_key = 1}, reply,
               sizeof reply);
    cbor_item_t *made = reply_map(reply, n);
    const cbor_item_t *made_key = find(made, 5, NULL);
    assert(made_key != NULL && cbor_bytestring_length(made_key) == 32);
    unsigned char key[32], id[600];
    memcpy(key, cbor_bytestring_handle(made_key), 32);
    cbor_decref(&made);
    const size_t id_len = cred_id(reply, n, id);

    ga_args ga = {.id = id, .id_len = id_len, .no_up = true, .large_blob_key = true};
    n = raw_ga("blob.example", &ga, reply, sizeof reply);
    cbor_item_t *got = reply_map(reply, n);
    assert(find(got, 7, NULL) == NULL);
    cbor_decref(&got);
    ga.no_up = false;
    n = raw_ga("blob.example", &ga, reply, sizeof reply);
    got = reply_map(reply, n);
    assert(cbor_bytestring_length(find(got, 7, NULL)) == 32 &&
           memcmp(cbor_bytestring_handle(find(got, 7, NULL)), key, 32) == 0);
    cbor_decref(&got);
    ga.large_blob_key = false;
    n = raw_ga("blob.example", &ga, reply, sizeof reply);
    got = reply_map(reply, n);
    assert(find(got, 7, NULL) == NULL);
    cbor_decref(&got);
}

static void check_certificate(const fido_cred_t *c)
{
    const unsigned char *p = fido_cred_x5c_ptr(c);
    X509 *cert = d2i_X509(NULL, &p, (long)fido_cred_x5c_len(c));
    assert(cert != NULL && p == fido_cred_x5c_ptr(c) + fido_cred_x5c_len(c));
    EVP_PKEY *key = X509_get0_pubkey(cert);
    unsigned char point[65];
    size_t point_len = 0;
    assert(key != NULL && X509_verify(cert, key) == 1);
    assert(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, point,
                                           sizeof point, &point_len) == 1);
    assert(point_len == 65 && point[0] == 0x04 && fido_cred_pubkey_len(c) == 64 &&
           memcmp(point + 1, fido_cred_pubkey_ptr(c), 64) == 0);
    X509_free(cert);
}

static fido_assert_t *lib_assert(const char *rp, const fido_cred_t *cred, fido_opt_t up)
{
    fido_assert_t *a = fido_assert_new();
    CHECK(fido_assert_set_clientdata_hash(a, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_assert_set_rp(a, rp), FIDO_OK);
    CHECK(fido_assert_allow_cred(a, fido_cred_id_ptr(cred), fido_cred_id_len(cred)), FIDO_OK);
    CHECK(fido_assert_set_up(a, up), FIDO_OK);
    CHECK(fido_dev_get_assert(dev, a, NULL), FIDO_OK);
    es256_pk_t *pk = es256_pk_new();
    CHECK(es256_pk_from_ptr(pk, fido_cred_pubkey_ptr(cred), fido_cred_pubkey_len(cred)), FIDO_OK);
    CHECK(fido_assert_verify(a, 0, COSE_ES256, pk), FIDO_OK);
    es256_pk_free(&pk);
    return a;
}

static void test_u2f_libfido2(void)
{
    fido_dev_force_u2f(dev);
    fido_cred_t *c = fido_cred_new();
    CHECK(fido_cred_set_type(c, COSE_ES256), FIDO_OK);
    CHECK(fido_cred_set_clientdata_hash(c, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_cred_set_rp(c, "u2f.example", NULL), FIDO_OK);
    CHECK(fido_cred_set_user(c, (const unsigned char *)"u", 1, "u", NULL, NULL), FIDO_OK);
    CHECK(fido_dev_make_cred(dev, c, NULL), FIDO_OK);
    CHECK(fido_cred_verify(c), FIDO_OK);
    assert(strcmp(fido_cred_fmt(c), "fido-u2f") == 0 && fido_cred_id_len(c) <= 255);
    check_certificate(c);

    fido_assert_t *a = lib_assert("u2f.example", c, FIDO_OPT_TRUE);
    assert(fido_assert_flags(a, 0) == 0x01);
    const uint32_t first = fido_assert_sigcount(a, 0);
    fido_assert_free(&a);

    fido_cred_t *again = fido_cred_new();
    CHECK(fido_cred_set_type(again, COSE_ES256), FIDO_OK);
    CHECK(fido_cred_set_clientdata_hash(again, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_cred_set_rp(again, "u2f.example", NULL), FIDO_OK);
    CHECK(fido_cred_set_user(again, (const unsigned char *)"u", 1, "u", NULL, NULL), FIDO_OK);
    CHECK(fido_cred_exclude(again, fido_cred_id_ptr(c), fido_cred_id_len(c)), FIDO_OK);
    CHECK(fido_dev_make_cred(dev, again, NULL), FIDO_ERR_CREDENTIAL_EXCLUDED);
    fido_cred_free(&again);

    fido_dev_force_fido2(dev);
    a = lib_assert("u2f.example", c, FIDO_OPT_TRUE);
    assert((fido_assert_flags(a, 0) & 0x01) && fido_assert_sigcount(a, 0) > first);
    fido_assert_free(&a);
    fido_cred_free(&c);
}

static void test_u2f_raw(void)
{
    unsigned char reply[1024], data[600];
    size_t n = u2f(0x03, 0, NULL, 0, reply, sizeof reply);
    assert(n == 8 && memcmp(reply, "U2F_V2", 6) == 0 && apdu_sw(reply, n) == 0x9000);
    n = u2f(0x03, 0, data, 1, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6700);
    n = u2f(0x09, 0, NULL, 0, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6d00);
    n = exchange(0x83, (const unsigned char[]){0x80, 0x03, 0, 0}, 4, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6e00);
    n = exchange(0x83, (const unsigned char[]){0x00, 0x03, 0, 0, 0, 0}, 6, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6700);
    n = exchange(0x83, (const unsigned char[]){0x00, 0x03, 0, 0, 0x02, 0xaa}, 6, reply,
                 sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6700);
    n = exchange(0x83, (const unsigned char[]){0x00, 0x03, 0, 0, 0x00}, 5, reply, sizeof reply);
    assert(n == 8 && apdu_sw(reply, n) == 0x9000);
    n = u2f(0x01, 0x03, data, 63, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6700);

    unsigned char app[32] = {0xde, 0xad, 0xbe, 0xef};
    memset(data, 0x42, 32);
    memcpy(data + 32, app, 32);
    n = u2f(0x01, 0x03, data, 64, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6986);

    app[0] = 0x11;
    memcpy(data + 32, app, 32);
    n = u2f(0x01, 0x03, data, 64, reply, sizeof reply);
    assert(apdu_sw(reply, n) == 0x9000 && reply[0] == 0x05 && reply[1] == 0x04);
    unsigned char key[64], handle[255];
    memcpy(key, reply + 2, 64);
    const size_t handle_len = reply[66];
    assert(handle_len > 64 && handle_len <= 255);
    memcpy(handle, reply + 67, handle_len);
    assert(handle[0] == 3);

    memset(data, 0x24, 32);
    memcpy(data + 32, app, 32);
    data[64] = (unsigned char)handle_len;
    memcpy(data + 65, handle, handle_len);
    const size_t auth_len = 65 + handle_len;
    n = u2f(0x02, 0x07, data, auth_len, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6985);
    n = u2f(0x02, 0x05, data, auth_len, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6a80);
    n = u2f(0x02, 0x03, data, auth_len - 1, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6700);
    n = u2f(0x02, 0x03, data, 64, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6700);
    data[64] = 0;
    n = u2f(0x02, 0x07, data, 65, reply, sizeof reply);
    assert(n == 2 && apdu_sw(reply, n) == 0x6a80);
    data[64] = (unsigned char)handle_len;

    for (size_t i = 0; i < 3; i++) {
        const size_t at = i == 0 ? 32 : i == 1 ? 65 + 1 : 65 + handle_len - 1;
        data[at] ^= 0x01;
        n = u2f(0x02, 0x07, data, auth_len, reply, sizeof reply);
        assert(n == 2 && apdu_sw(reply, n) == 0x6a80);
        data[at] ^= 0x01;
    }

    for (int pass = 0; pass < 2; pass++) {
        const unsigned char control = pass == 0 ? 0x08 : 0x03;
        n = u2f(0x02, control, data, auth_len, reply, sizeof reply);
        assert(apdu_sw(reply, n) == 0x9000 && reply[0] == (pass == 0 ? 0x00 : 0x01));
        unsigned char msg[69], digest[32];
        memcpy(msg, app, 32);
        memcpy(msg + 32, reply, 5);
        memcpy(msg + 37, data, 32);
        assert(EVP_Digest(msg, sizeof msg, digest, NULL, EVP_sha256(), NULL) == 1);
        es256_pk_t *pk = es256_pk_new();
        CHECK(es256_pk_from_ptr(pk, key, 64), FIDO_OK);
        EVP_PKEY *evp = es256_pk_to_EVP_PKEY(pk);
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(evp, NULL);
        assert(ctx != NULL && EVP_PKEY_verify_init(ctx) == 1 &&
               EVP_PKEY_verify(ctx, reply + 5, n - 7, digest, 32) == 1);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(evp);
        es256_pk_free(&pk);
    }
}

static size_t raw_cm(int sub, cbor_item_t *params, const unsigned char *token, int protocol,
                     unsigned char *reply, size_t cap)
{
    cbor_item_t *map = cbor_new_definite_map(4);
    put(map, cbor_build_uint8(1), cbor_build_uint8((uint8_t)sub));
    unsigned char msg[1024] = {(unsigned char)sub};
    size_t msg_len = 1;
    if (params != NULL) {
        unsigned char *buf = NULL;
        size_t size = 0;
        const size_t len = cbor_serialize_alloc(params, &buf, &size);
        memcpy(msg + 1, buf, len);
        msg_len += len;
        free(buf);
        put(map, cbor_build_uint8(2), params);
    }
    if (token != NULL) {
        unsigned char param[32];
        const size_t len = mac(protocol, token, msg, msg_len, param);
        put(map, cbor_build_uint8(3), cbor_build_uint8((uint8_t)protocol));
        put(map, cbor_build_uint8(4), cbor_build_bytestring(param, len));
    }
    return send_map(0x0a, map, reply, cap);
}

static void test_cred_mgmt_errors(void)
{
    unsigned char reply[2048], token[32];
    client c;
    size_t n = raw_cm(1, NULL, NULL, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PUAT_REQUIRED);
    n = raw_cm(3, NULL, NULL, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NOT_ALLOWED);
    assert(token_request(&c, 2, 0x04, NULL, token) == ST_OK);
    n = raw_cm(8, NULL, token, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_INVALID_SUBCOMMAND);
    n = raw_cm(1, NULL, token, 2, reply, sizeof reply);
    assert(reply[0] == ST_OK);

    assert(token_request(&c, 2, 0x04, "passkeys.example", token) == ST_OK);
    n = raw_cm(1, NULL, token, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    assert(token_request(&c, 2, 0x02, "passkeys.example", token) == ST_OK);
    n = raw_cm(1, NULL, token, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
    assert(token_request(&c, 1, 0x04, NULL, token) == ST_OK);
    n = raw_cm(1, NULL, token, 1, reply, sizeof reply);
    assert(reply[0] == ST_OK);

    assert(token_request(&c, 2, 0x04, NULL, token) == ST_OK);
    cbor_item_t *params = cbor_new_definite_map(1);
    cbor_item_t *d = cbor_new_definite_map(2);
    put(d, cbor_build_string("id"), cbor_build_bytestring((const unsigned char *)"nope", 4));
    put(d, cbor_build_string("type"), cbor_build_string("public-key"));
    put(params, cbor_build_uint8(2), d);
    n = raw_cm(6, params, token, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NO_CREDENTIALS);
}

static void test_cred_mgmt_channel(void)
{
    unsigned char reply[2048], token[32], first[4];
    client c;
    const mc_args resident = {.rk = true};
    size_t n = raw_mc("channel.example", "olivia", &resident, reply, sizeof reply);
    assert(reply[0] == ST_OK);

    assert(token_request(&c, 2, 0x04, NULL, token) == ST_OK);
    n = raw_cm(2, NULL, token, 2, reply, sizeof reply);
    cbor_item_t *map = reply_map(reply, n);
    assert(cbor_get_int(find(map, 5, NULL)) >= 2);
    cbor_decref(&map);
    memcpy(first, raw_cid, 4);
    raw_open();
    n = raw_cm(3, NULL, NULL, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NOT_ALLOWED);
    memcpy(raw_cid, first, 4);
    n = raw_cm(3, NULL, NULL, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NOT_ALLOWED);

    assert(token_request(&c, 2, 0x04, NULL, token) == ST_OK);
    n = raw_cm(2, NULL, token, 2, reply, sizeof reply);
    assert(reply[0] == ST_OK);
    n = raw_cm(3, NULL, NULL, 2, reply, sizeof reply);
    assert(reply[0] == ST_OK);
}

static void test_expiry(void)
{
    unsigned char reply[2048], token[32];
    client c;
    assert(token_request(&c, 2, 0x04, NULL, token) == ST_OK);
    size_t n = raw_cm(2, NULL, token, 2, reply, sizeof reply);
    assert(reply[0] == ST_OK);
    sleep(31);
    n = raw_cm(3, NULL, NULL, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_NOT_ALLOWED);
    n = raw_cm(1, NULL, token, 2, reply, sizeof reply);
    assert(n == 1 && reply[0] == ST_PIN_AUTH_INVALID);
}

static fido_cred_t *lib_make(const char *rp, const char *user, bool rk, int ext)
{
    fido_cred_t *c = fido_cred_new();
    CHECK(fido_cred_set_type(c, COSE_ES256), FIDO_OK);
    CHECK(fido_cred_set_clientdata_hash(c, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_cred_set_rp(c, rp, NULL), FIDO_OK);
    CHECK(fido_cred_set_user(c, (const unsigned char *)user, strlen(user), user, NULL, NULL),
          FIDO_OK);
    CHECK(fido_cred_set_rk(c, rk ? FIDO_OPT_TRUE : FIDO_OPT_OMIT), FIDO_OK);
    CHECK(fido_cred_set_uv(c, FIDO_OPT_TRUE), FIDO_OK);
    CHECK(fido_cred_set_extensions(c, ext), FIDO_OK);
    CHECK(fido_dev_make_cred(dev, c, NULL), FIDO_OK);
    CHECK(fido_cred_verify_self(c), FIDO_OK);
    assert((fido_cred_flags(c) & 0x45) == 0x45);
    return c;
}

static size_t lib_hmac(const fido_cred_t *cred, const unsigned char *salt, size_t salt_len,
                       fido_opt_t uv, unsigned char out[64])
{
    fido_assert_t *a = fido_assert_new();
    CHECK(fido_assert_set_clientdata_hash(a, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_assert_set_rp(a, "lib.example"), FIDO_OK);
    CHECK(fido_assert_allow_cred(a, fido_cred_id_ptr(cred), fido_cred_id_len(cred)), FIDO_OK);
    CHECK(fido_assert_set_extensions(a, FIDO_EXT_HMAC_SECRET), FIDO_OK);
    CHECK(fido_assert_set_hmac_salt(a, salt, salt_len), FIDO_OK);
    CHECK(fido_assert_set_uv(a, uv), FIDO_OK);
    CHECK(fido_dev_get_assert(dev, a, NULL), FIDO_OK);
    es256_pk_t *pk = es256_pk_new();
    CHECK(es256_pk_from_ptr(pk, fido_cred_pubkey_ptr(cred), fido_cred_pubkey_len(cred)), FIDO_OK);
    CHECK(fido_assert_verify(a, 0, COSE_ES256, pk), FIDO_OK);
    es256_pk_free(&pk);
    const size_t n = fido_assert_hmac_secret_len(a, 0);
    memcpy(out, fido_assert_hmac_secret_ptr(a, 0), n);
    fido_assert_free(&a);
    return n;
}

static void test_lib_credman(void)
{
    fido_cred_t *ivan = lib_make("rk.example", "ivan", true, 0);
    fido_cred_t *judy = lib_make("rk.example", "judy", true, 0);
    fido_credman_metadata_t *meta = fido_credman_metadata_new();
    CHECK(fido_credman_get_dev_metadata(dev, meta, NULL), FIDO_OK);
    const uint64_t existing = fido_credman_rk_existing(meta);
    assert(existing >= 2 && existing + fido_credman_rk_remaining(meta) == 100);
    fido_credman_metadata_free(&meta);

    fido_credman_rp_t *rps = fido_credman_rp_new();
    CHECK(fido_credman_get_dev_rp(dev, rps, NULL), FIDO_OK);
    bool listed = false;
    for (size_t i = 0; i < fido_credman_rp_count(rps); i++) {
        listed |= strcmp(fido_credman_rp_id(rps, i), "rk.example") == 0;
    }
    assert(listed);
    fido_credman_rp_free(&rps);

    fido_credman_rk_t *rk = fido_credman_rk_new();
    CHECK(fido_credman_get_dev_rk(dev, "rk.example", rk, NULL), FIDO_OK);
    assert(fido_credman_rk_count(rk) == 2);
    for (size_t i = 0; i < 2; i++) {
        const fido_cred_t *listed_cred = fido_credman_rk(rk, i);
        const fido_cred_t *mine = fido_cred_user_name(listed_cred) != NULL &&
                                          strcmp(fido_cred_user_name(listed_cred), "ivan") == 0
                                      ? ivan
                                      : judy;
        assert(fido_cred_pubkey_len(listed_cred) == fido_cred_pubkey_len(mine) &&
               memcmp(fido_cred_pubkey_ptr(listed_cred), fido_cred_pubkey_ptr(mine),
                      fido_cred_pubkey_len(mine)) == 0);
    }
    fido_credman_rk_free(&rk);

    fido_cred_t *renamed = fido_cred_new();
    CHECK(fido_cred_set_id(renamed, fido_cred_id_ptr(judy), fido_cred_id_len(judy)), FIDO_OK);
    CHECK(fido_cred_set_user(renamed, (const unsigned char *)"judy", 4, "judy.new", "Judy", NULL),
          FIDO_OK);
    CHECK(fido_credman_set_dev_rk(dev, renamed, NULL), FIDO_OK);
    fido_cred_free(&renamed);
    CHECK(fido_credman_del_dev_rk(dev, fido_cred_id_ptr(ivan), fido_cred_id_len(ivan), NULL),
          FIDO_OK);
    CHECK(fido_credman_del_dev_rk(dev, fido_cred_id_ptr(ivan), fido_cred_id_len(ivan), NULL),
          FIDO_ERR_NO_CREDENTIALS);

    rk = fido_credman_rk_new();
    CHECK(fido_credman_get_dev_rk(dev, "rk.example", rk, NULL), FIDO_OK);
    assert(fido_credman_rk_count(rk) == 1 &&
           strcmp(fido_cred_user_name(fido_credman_rk(rk, 0)), "judy.new") == 0);
    fido_credman_rk_free(&rk);
    fido_cred_free(&ivan);
    fido_cred_free(&judy);
}

static void test_libfido2(void)
{
    fido_cbor_info_t *info = fido_cbor_info_new();
    CHECK(fido_dev_get_cbor_info(dev, info), FIDO_OK);
    bool v21 = false, hmac = false, protect = false, protocol2 = false;
    for (size_t i = 0; i < fido_cbor_info_versions_len(info); i++) {
        v21 |= strcmp(fido_cbor_info_versions_ptr(info)[i], "FIDO_2_1") == 0;
    }
    for (size_t i = 0; i < fido_cbor_info_extensions_len(info); i++) {
        hmac |= strcmp(fido_cbor_info_extensions_ptr(info)[i], "hmac-secret") == 0;
        protect |= strcmp(fido_cbor_info_extensions_ptr(info)[i], "credProtect") == 0;
    }
    for (size_t i = 0; i < fido_cbor_info_protocols_len(info); i++) {
        protocol2 |= fido_cbor_info_protocols_ptr(info)[i] == 2;
    }
    assert(v21 && hmac && protect && protocol2);
    assert(fido_cbor_info_maxlargeblob(info) == 4096);
    fido_cbor_info_free(&info);
    assert(fido_dev_supports_credman(dev) && fido_dev_supports_permissions(dev));

    unsigned char salt[64], a[64], b[64], d[64];
    memset(salt, 0x42, sizeof salt);
    fido_cred_t *cred = lib_make("lib.example", "heidi", false, FIDO_EXT_HMAC_SECRET);
    assert(lib_hmac(cred, salt, 32, FIDO_OPT_TRUE, a) == 32);
    assert(lib_hmac(cred, salt, 32, FIDO_OPT_TRUE, b) == 32 && memcmp(a, b, 32) == 0);
    /* Every touch is a fingerprint check, so UV is set and the UV secret is used. */
    assert(lib_hmac(cred, salt, 32, FIDO_OPT_OMIT, d) == 32 && memcmp(a, d, 32) == 0);
    salt[0] ^= 1;
    assert(lib_hmac(cred, salt, 32, FIDO_OPT_TRUE, b) == 32 && memcmp(a, b, 32) != 0);
    fido_cred_free(&cred);

    if (LIB_CREDMAN) {
        test_lib_credman();
    } else {
        puts("libfido2 older than 1.15 sends only the preview command 0x41: "
             "credential management through libfido2 not tested");
    }

    fido_cred_t *kim = fido_cred_new();
    CHECK(fido_cred_set_type(kim, COSE_ES256), FIDO_OK);
    CHECK(fido_cred_set_clientdata_hash(kim, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_cred_set_rp(kim, "prot.example", NULL), FIDO_OK);
    CHECK(fido_cred_set_user(kim, (const unsigned char *)"kim", 3, "kim", NULL, NULL), FIDO_OK);
    CHECK(fido_cred_set_rk(kim, FIDO_OPT_TRUE), FIDO_OK);
    CHECK(fido_cred_set_uv(kim, FIDO_OPT_TRUE), FIDO_OK);
    CHECK(fido_cred_set_prot(kim, FIDO_CRED_PROT_UV_REQUIRED), FIDO_OK);
    CHECK(fido_dev_make_cred(dev, kim, NULL), FIDO_OK);
    CHECK(fido_cred_verify_self(kim), FIDO_OK);
    assert(fido_cred_prot(kim) == FIDO_CRED_PROT_UV_REQUIRED);
    if (LIB_CREDMAN) {
        fido_credman_rk_t *rk = fido_credman_rk_new();
        CHECK(fido_credman_get_dev_rk(dev, "prot.example", rk, NULL), FIDO_OK);
        assert(fido_credman_rk_count(rk) == 1 &&
               fido_cred_prot(fido_credman_rk(rk, 0)) == FIDO_CRED_PROT_UV_REQUIRED);
        fido_credman_rk_free(&rk);
    }
    fido_cred_free(&kim);

    fido_cred_t *lea = lib_make("blobs.example", "lea", true, FIDO_EXT_LARGEBLOB_KEY);
    assert(fido_cred_largeblob_key_len(lea) == 32);
    const unsigned char *key = fido_cred_largeblob_key_ptr(lea);
    unsigned char data[2000], *out = NULL;
    size_t out_len = 0;
    for (size_t i = 0; i < sizeof data; i++) {
        data[i] = (unsigned char)(i * 31 + 7);
    }
    CHECK(fido_dev_largeblob_set(dev, key, 32, data, sizeof data, NULL), FIDO_OK);
    CHECK(fido_dev_largeblob_get(dev, key, 32, &out, &out_len), FIDO_OK);
    assert(out_len == sizeof data && memcmp(out, data, sizeof data) == 0);
    free(out);

    fido_assert_t *ga = fido_assert_new();
    CHECK(fido_assert_set_clientdata_hash(ga, CDH, sizeof CDH), FIDO_OK);
    CHECK(fido_assert_set_rp(ga, "blobs.example"), FIDO_OK);
    CHECK(fido_assert_allow_cred(ga, fido_cred_id_ptr(lea), fido_cred_id_len(lea)), FIDO_OK);
    CHECK(fido_assert_set_extensions(ga, FIDO_EXT_LARGEBLOB_KEY), FIDO_OK);
    CHECK(fido_dev_get_assert(dev, ga, NULL), FIDO_OK);
    assert(fido_assert_largeblob_key_len(ga, 0) == 32 &&
           memcmp(fido_assert_largeblob_key_ptr(ga, 0), key, 32) == 0);
    fido_assert_free(&ga);

    if (LIB_CREDMAN) {
        fido_credman_rk_t *rk = fido_credman_rk_new();
        CHECK(fido_credman_get_dev_rk(dev, "blobs.example", rk, NULL), FIDO_OK);
        assert(fido_credman_rk_count(rk) == 1 &&
               fido_cred_largeblob_key_len(fido_credman_rk(rk, 0)) == 32 &&
               memcmp(fido_cred_largeblob_key_ptr(fido_credman_rk(rk, 0)), key, 32) == 0);
        fido_credman_rk_free(&rk);
    }

    CHECK(fido_dev_largeblob_remove(dev, key, 32, NULL), FIDO_OK);
    CHECK(fido_dev_largeblob_get(dev, key, 32, &out, &out_len), FIDO_ERR_NOTFOUND);
    fido_cred_free(&lea);
}

int main(int argc, char **argv)
{
    assert(argc == 5);
    fido_init(0);
    start(argv[1], argv[2], argv[3], argv[4]);
    test_libfido2();
    raw_open();
    test_client_pin_errors();
    test_token_errors();
    test_token_use(2);
    test_token_use(1);
    test_zero_length_param();
    test_hmac_secret(2);
    test_hmac_secret(1);
    test_cred_mgmt_errors();
    test_cred_mgmt_channel();
    test_cred_protect();
    test_large_blobs();
    test_u2f_raw();
    test_u2f_libfido2();
    unsigned char reply[8];
    assert(raw(0x0b, NULL, 0, reply, sizeof reply) == 1 && reply[0] == ST_OK);
    test_expiry();
    stop();
    puts("CTAP 2.1 (libfido2 + raw CTAPHID + TPM): all checks passed");
    return 0;
}
