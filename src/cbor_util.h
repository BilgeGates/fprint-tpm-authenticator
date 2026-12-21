/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright (C) 2026 The fprint-tpm-authenticator authors */
#ifndef FPTA_CBOR_UTIL_H
#define FPTA_CBOR_UTIL_H

#include <cbor.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool cb_bounded(const uint8_t *p, size_t len, size_t *off, unsigned depth);
/* Finds the encoded value of an unsigned-integer key in a top-level map. */
bool cb_map_value(const uint8_t *p, size_t len, uint64_t key, size_t *start, size_t *value_len);
bool cb_unique_keys(const cbor_item_t *item);
cbor_item_t *cb_find(const cbor_item_t *map, uint64_t int_key, const char *text_key);

bool cb_is_map(const cbor_item_t *item);
bool cb_is_array(const cbor_item_t *item);
bool cb_is_bytes(const cbor_item_t *item);
bool cb_is_text(const cbor_item_t *item);
bool cb_text_equals(const cbor_item_t *item, const char *value);

/* Takes ownership of key and value, also on failure. */
bool cb_put(cbor_item_t *map, cbor_item_t *key, cbor_item_t *value);
cbor_item_t *cb_uint(uint8_t v);
cbor_item_t *cb_negint(uint8_t encoded);
cbor_item_t *cb_text(const char *s);
cbor_item_t *cb_bytes(const uint8_t *p, size_t n);
/* Serializes and releases item; a NULL item gives 0. */
size_t cb_serialize(cbor_item_t *item, uint8_t *out, size_t cap);

#endif
