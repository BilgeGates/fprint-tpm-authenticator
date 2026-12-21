/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#include "cbor_util.h"

#include <string.h>

#define CBOR_MAX_DEPTH 8U

static bool head(const uint8_t *p, size_t len, size_t *off, uint8_t *major, uint64_t *value)
{
    if (*off >= len) {
        return false;
    }
    const uint8_t info = p[*off] & 0x1f;
    *major = p[*off] >> 5;
    (*off)++;
    if (info > 27) {
        return false;
    }
    *value = info;
    if (info >= 24) {
        const size_t width = (size_t)1 << (info - 24);
        if (len - *off < width) {
            return false;
        }
        *value = 0;
        for (size_t i = 0; i < width; i++) {
            *value = (*value << 8) | p[(*off)++];
        }
    }
    return true;
}

/* libcbor preallocates containers from declared sizes: bound them by the input. */
bool cb_bounded(const uint8_t *p, size_t len, size_t *off, unsigned depth)
{
    uint8_t major;
    uint64_t value;
    if (depth > CBOR_MAX_DEPTH || !head(p, len, off, &major, &value)) {
        return false;
    }
    switch (major) {
    case 0:
    case 1:
    case 7:
        return true;
    case 2:
    case 3:
        if (value > len - *off) {
            return false;
        }
        *off += (size_t)value;
        return true;
    case 4:
    case 5:
        if (value > (len - *off) / (major == 5 ? 2U : 1U)) {
            return false;
        }
        for (uint64_t i = 0; i < value * (major == 5 ? 2U : 1U); i++) {
            if (!cb_bounded(p, len, off, depth + 1)) {
                return false;
            }
        }
        return true;
    default:
        return false;
    }
}

cbor_item_t *cb_find(const cbor_item_t *map, uint64_t int_key, const char *text_key)
{
    const struct cbor_pair *pairs = cbor_map_handle(map);
    for (size_t i = 0; i < cbor_map_size(map); i++) {
        const cbor_item_t *k = pairs[i].key;
        if (text_key == NULL) {
            if (cbor_isa_uint(k) && cbor_get_int(k) == int_key) {
                return pairs[i].value;
            }
        } else if (cbor_isa_string(k) && cbor_string_is_definite(k) &&
                   cbor_string_length(k) == strlen(text_key) &&
                   memcmp(cbor_string_handle(k), text_key, strlen(text_key)) == 0) {
            return pairs[i].value;
        }
    }
    return NULL;
}

static bool key_equal(const cbor_item_t *a, const cbor_item_t *b)
{
    if (cbor_typeof(a) != cbor_typeof(b)) {
        return false;
    }
    if (cbor_isa_uint(a) || cbor_isa_negint(a)) {
        return cbor_get_int(a) == cbor_get_int(b);
    }
    if (cbor_isa_string(a) && cbor_string_is_definite(a) && cbor_string_is_definite(b)) {
        return cbor_string_length(a) == cbor_string_length(b) &&
               memcmp(cbor_string_handle(a), cbor_string_handle(b), cbor_string_length(a)) == 0;
    }
    if (cbor_isa_bytestring(a) && cbor_bytestring_is_definite(a) &&
        cbor_bytestring_is_definite(b)) {
        return cbor_bytestring_length(a) == cbor_bytestring_length(b) &&
               memcmp(cbor_bytestring_handle(a), cbor_bytestring_handle(b),
                      cbor_bytestring_length(a)) == 0;
    }
    return true;
}

bool cb_unique_keys(const cbor_item_t *item)
{
    if (cbor_isa_array(item)) {
        cbor_item_t **items = cbor_array_handle(item);
        for (size_t i = 0; i < cbor_array_size(item); i++) {
            if (!cb_unique_keys(items[i])) {
                return false;
            }
        }
    } else if (cbor_isa_map(item)) {
        const struct cbor_pair *pairs = cbor_map_handle(item);
        for (size_t i = 0; i < cbor_map_size(item); i++) {
            for (size_t j = 0; j < i; j++) {
                if (key_equal(pairs[i].key, pairs[j].key)) {
                    return false;
                }
            }
            if (!cb_unique_keys(pairs[i].value)) {
                return false;
            }
        }
    }
    return true;
}

bool cb_is_map(const cbor_item_t *item)
{
    return item != NULL && cbor_isa_map(item) && cbor_map_is_definite(item);
}

bool cb_is_array(const cbor_item_t *item)
{
    return item != NULL && cbor_isa_array(item) && cbor_array_is_definite(item);
}

bool cb_is_bytes(const cbor_item_t *item)
{
    return item != NULL && cbor_isa_bytestring(item) && cbor_bytestring_is_definite(item);
}

bool cb_is_text(const cbor_item_t *item)
{
    return item != NULL && cbor_isa_string(item) && cbor_string_is_definite(item);
}

bool cb_text_equals(const cbor_item_t *item, const char *value)
{
    return cb_is_text(item) && cbor_string_length(item) == strlen(value) &&
           memcmp(cbor_string_handle(item), value, strlen(value)) == 0;
}

bool cb_put(cbor_item_t *map, cbor_item_t *key, cbor_item_t *value)
{
    const bool ok = key != NULL && value != NULL &&
                    cbor_map_add(map, (struct cbor_pair){.key = key, .value = value});
    if (key != NULL) {
        cbor_decref(&key);
    }
    if (value != NULL) {
        cbor_decref(&value);
    }
    return ok;
}

cbor_item_t *cb_uint(uint8_t v) { return cbor_build_uint8(v); }
cbor_item_t *cb_negint(uint8_t encoded) { return cbor_build_negint8(encoded); }
cbor_item_t *cb_text(const char *s) { return cbor_build_string(s); }
cbor_item_t *cb_bytes(const uint8_t *p, size_t n) { return cbor_build_bytestring(p, n); }

size_t cb_serialize(cbor_item_t *item, uint8_t *out, size_t cap)
{
    if (item == NULL) {
        return 0;
    }
    const size_t n = cbor_serialize(item, out, cap);
    cbor_decref(&item);
    return n;
}

bool cb_map_value(const uint8_t *p, size_t len, uint64_t key, size_t *start, size_t *value_len)
{
    size_t off = 0;
    uint8_t major;
    uint64_t pairs;
    if (!head(p, len, &off, &major, &pairs) || major != 5) {
        return false;
    }
    for (uint64_t i = 0; i < pairs; i++) {
        const size_t key_start = off;
        uint64_t k;
        if (!head(p, len, &off, &major, &k)) {
            return false;
        }
        const bool match = major == 0 && k == key;
        off = key_start;
        if (!cb_bounded(p, len, &off, 1)) {
            return false;
        }
        const size_t value_start = off;
        if (!cb_bounded(p, len, &off, 1)) {
            return false;
        }
        if (match) {
            *start = value_start;
            *value_len = off - value_start;
            return true;
        }
    }
    return false;
}
