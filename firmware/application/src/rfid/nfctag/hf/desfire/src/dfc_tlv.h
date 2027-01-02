/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * The DER subset the binary credential format uses: writing, and strict reading
 * on top of the TLV reader in tiny-crypto-c. Nothing here knows about any card.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tiny_crypto/tlv.h>

#include "dfc_build_config.h"
#include "dfc_file.h"

// Section 2.2.1 bounds every length to two octets. Depth and count limits are
// for the library's tree readers, which are not used.
#define DFC_TLV_LIMITS {DFC_DER_MAX_SIZE, DFC_DER_MAX_SIZE, 1, 1}

typedef struct {
    const uint8_t* p;
    size_t len;
} DfcTlvSlice;

typedef struct {
    uint8_t tag;
    DfcTlvSlice body;
} DfcTlv;

// Takes the next component off the front of `s`.
bool dfc_tlv_next(DfcTlvSlice* s, DfcTlv* out);

#if DFC_ENABLE_DER_ENCODER

// Collects octets, or just counts them when `buf` is NULL. Sticky overflow, so
// one check at the end covers the whole encode.
typedef struct {
    uint8_t* buf;
    size_t cap;
    size_t len;
    bool overflow;
} DfcTlvWriter;

// A constructed component whose body is produced by a callback. Reserve the
// shortest header, emit the body once, then make room for a long-form length if
// needed. This keeps output canonical without recursively probing every body.
typedef void (*DfcTlvBody)(DfcTlvWriter*, const void*);

void dfc_tlv_put_raw(DfcTlvWriter* w, const uint8_t* bytes, size_t n);
void dfc_tlv_put_byte(DfcTlvWriter* w, uint8_t b);
void dfc_tlv_put_length(DfcTlvWriter* w, size_t n);
void dfc_tlv_put(DfcTlvWriter* w, uint8_t tag, const uint8_t* body, size_t n);
void dfc_tlv_put_int(DfcTlvWriter* w, uint8_t tag, int64_t v);
void dfc_tlv_put_bool(DfcTlvWriter* w, uint8_t tag, bool v);
void dfc_tlv_put_constructed(DfcTlvWriter* w, uint8_t tag, DfcTlvBody fn, const void* ctx);

#endif // DFC_ENABLE_DER_ENCODER

#if DFC_ENABLE_DER_DECODER

#define DFC_TLV_FIELDS_MAX   21
#define DFC_TLV_FIELD_ABSENT UINT16_MAX // An offset no field can have

typedef struct {
    const uint8_t* base;
    const uint8_t* order;
    uint16_t encoded_offset[DFC_TLV_FIELDS_MAX];
    uint8_t count;
} DfcTlvFields;

// A field takes two octets or more, so its offset stays below the marker.
_Static_assert(DFC_DER_MAX_SIZE <= DFC_TLV_FIELD_ABSENT, "DER offsets must fit uint16_t");

#if DFC_BUILD_ROLE == DFC_ROLE_TARGET && SIZE_MAX == UINT32_MAX
_Static_assert(sizeof(DfcTlvFields) <= 52, "DER field index must remain stack-bounded");
#endif

// Cuts the extensions off the end of a root component's body, and checks them.
bool dfc_extensions_split(DfcTlvSlice* root, DfcTlvSlice* extensions);

// The number of tags in an array. One too long for DfcTlvFields does not compile,
// because dfc_tlv_fields would refuse every file.
#define DFC_TLV_ORDER_LENGTH(tags) \
    (sizeof(tags) + 0 * sizeof(char[sizeof(tags) <= DFC_TLV_FIELDS_MAX ? 1 : -1]))

bool dfc_tlv_fields(DfcTlvSlice body, const uint8_t* order, size_t order_len, DfcTlvFields* out);
const uint8_t* dfc_tlv_find(const DfcTlvFields* f, uint8_t tag);
DfcTlvSlice dfc_tlv_body(const uint8_t* field);
bool dfc_tlv_get_int(const uint8_t* field, int64_t* out);
bool dfc_tlv_get_uint(const uint8_t* field, uint64_t max, uint64_t* out);
bool dfc_tlv_get_bool(const uint8_t* field, bool* out);
bool dfc_tlv_get_default_false(const DfcTlvFields* f, uint8_t tag, bool* out);
bool dfc_tlv_get_octets(const uint8_t* field, size_t want, uint8_t* out);

#endif // DFC_ENABLE_DER_DECODER
