/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_tlv.h"

#include <string.h>

// Enforces the section 2.2.1 subset: DER framing with one-octet tags.
bool dfc_tlv_next(DfcTlvSlice* s, DfcTlv* out) {
    static const TC_TLV_limits limits = DFC_TLV_LIMITS;
    TC_TLV_element element;
    if(TC_TLV_read((TC_bytes){s->p, s->len}, TC_TLV_DER, &limits, &element) != TC_TLV_OK ||
       element.header.tag_length != 1)
        return false;
    out->tag = element.header.tag[0];
    out->body = (DfcTlvSlice){element.value.data, element.value.length};
    s->p += element.encoded.length;
    s->len -= element.encoded.length;
    return true;
}

#if DFC_ENABLE_DER_ENCODER

// ------------------------------------------------------------------ writer ---

void dfc_tlv_put_raw(DfcTlvWriter* w, const uint8_t* bytes, size_t n) {
    if(w->buf) {
        if(w->len > w->cap || n > w->cap - w->len) {
            w->overflow = true;
            return;
        }
        memcpy(w->buf + w->len, bytes, n);
    } else if(n > SIZE_MAX - w->len) {
        w->overflow = true;
        return;
    }
    w->len += n;
}

void dfc_tlv_put_byte(DfcTlvWriter* w, uint8_t b) {
    dfc_tlv_put_raw(w, &b, 1);
}

void dfc_tlv_put_length(DfcTlvWriter* w, size_t n) {
    if(n < 128) {
        dfc_tlv_put_byte(w, (uint8_t)n);
    } else if(n < 256) {
        dfc_tlv_put_byte(w, 0x81);
        dfc_tlv_put_byte(w, (uint8_t)n);
    } else if(n <= 0xFFFF) {
        dfc_tlv_put_byte(w, 0x82);
        dfc_tlv_put_byte(w, (uint8_t)(n >> 8));
        dfc_tlv_put_byte(w, (uint8_t)(n & 0xFF));
    } else {
        w->overflow = true;
    }
}

void dfc_tlv_put(DfcTlvWriter* w, uint8_t tag, const uint8_t* body, size_t n) {
    dfc_tlv_put_byte(w, tag);
    dfc_tlv_put_length(w, n);
    dfc_tlv_put_raw(w, body, n);
}

// Minimal two's-complement INTEGER, per section 2.2.1.
void dfc_tlv_put_int(DfcTlvWriter* w, uint8_t tag, int64_t v) {
    uint8_t tmp[8];
    size_t n = 0;
    // Emit big-endian, then trim redundant leading octets.
    for(int shift = 56; shift >= 0; shift -= 8) {
        tmp[n++] = (uint8_t)((uint64_t)v >> shift);
    }
    size_t first = 0;
    while(first + 1 < n) {
        bool redundant = (tmp[first] == 0x00 && (tmp[first + 1] & 0x80) == 0) ||
                         (tmp[first] == 0xFF && (tmp[first + 1] & 0x80) != 0);
        if(!redundant) break;
        first++;
    }
    dfc_tlv_put(w, tag, tmp + first, n - first);
}

void dfc_tlv_put_bool(DfcTlvWriter* w, uint8_t tag, bool v) {
    uint8_t b = v ? 0xFF : 0x00;
    dfc_tlv_put(w, tag, &b, 1);
}

void dfc_tlv_put_constructed(DfcTlvWriter* w, uint8_t tag, DfcTlvBody fn, const void* ctx) {
    if(w->overflow) return;
    size_t start = w->len;
    dfc_tlv_put_byte(w, tag);
    dfc_tlv_put_byte(w, 0); // short-form placeholder
    if(w->overflow) return;

    size_t body_start = w->len;
    fn(w, ctx);
    if(w->overflow) return;
    size_t body_len = w->len - body_start;

    size_t extra = 0;
    if(body_len >= 256)
        extra = 2;
    else if(body_len >= 128)
        extra = 1;
    if(body_len > UINT16_MAX || extra > SIZE_MAX - w->len ||
       (w->buf && (w->len > w->cap || extra > w->cap - w->len))) {
        w->overflow = true;
        return;
    }

    if(w->buf) {
        if(extra) memmove(w->buf + body_start + extra, w->buf + body_start, body_len);
        if(extra == 0) {
            w->buf[start + 1] = (uint8_t)body_len;
        } else if(extra == 1) {
            w->buf[start + 1] = 0x81;
            w->buf[start + 2] = (uint8_t)body_len;
        } else {
            w->buf[start + 1] = 0x82;
            w->buf[start + 2] = (uint8_t)(body_len >> 8);
            w->buf[start + 3] = (uint8_t)body_len;
        }
    }
    w->len += extra;
}

#endif // DFC_ENABLE_DER_ENCODER

#if DFC_ENABLE_DER_DECODER

// ------------------------------------------------------------------ reader ---

// Components of one SEQUENCE, keyed by identifier octet, with declaration order
// enforced. `order` lists the identifiers in the order section 2.2.2 declares
// them; anything else, or out of order, is malformed.
bool dfc_tlv_fields(DfcTlvSlice body, const uint8_t* order, size_t order_len, DfcTlvFields* out) {
    memset(out, 0, sizeof(*out));
    if(order_len > DFC_TLV_FIELDS_MAX) return false;
    out->base = body.p;
    out->order = order;
    out->count = (uint8_t)order_len;
    for(size_t i = 0; i < order_len; i++)
        out->encoded_offset[i] = DFC_TLV_FIELD_ABSENT;

    size_t cursor = 0;
    DfcTlv tlv = {0};
    while(body.len > 0) {
        const uint8_t* encoded = body.p;
        if(!dfc_tlv_next(&body, &tlv)) return false;
        size_t idx = order_len;
        for(size_t i = 0; i < order_len; i++) {
            if(order[i] == tlv.tag) {
                idx = i;
                break;
            }
        }
        if(idx == order_len) return false; // unknown tag: no extensions in v3
        if(idx < cursor) return false; // duplicate or out of declaration order
        size_t offset = (size_t)(encoded - out->base);
        if(offset >= DFC_TLV_FIELD_ABSENT) return false;
        cursor = idx + 1;
        out->encoded_offset[idx] = (uint16_t)offset;
    }
    return true;
}

const uint8_t* dfc_tlv_find(const DfcTlvFields* f, uint8_t tag) {
    for(size_t i = 0; i < f->count; i++) {
        if(f->order[i] == tag && f->encoded_offset[i] != DFC_TLV_FIELD_ABSENT)
            return f->base + f->encoded_offset[i];
    }
    return NULL;
}

// `field` points at a TLV already validated by dfc_tlv_fields. Reconstructing its
// body here keeps DfcTlvFields compact without rescanning the parent sequence.
DfcTlvSlice dfc_tlv_body(const uint8_t* field) {
    static const TC_TLV_limits limits = DFC_TLV_LIMITS;
    size_t header_length = 2 + (field[1] & 0x80 ? field[1] & 0x7F : 0);
    TC_TLV_header header;
    if(TC_TLV_header_read((TC_bytes){field, header_length}, TC_TLV_DER, &limits, &header) !=
       TC_TLV_OK)
        return (DfcTlvSlice){0};
    return (DfcTlvSlice){field + header.header_length, header.length};
}

bool dfc_tlv_get_int(const uint8_t* field, int64_t* out) {
    if(!field) return false;
    DfcTlvSlice s = dfc_tlv_body(field);
    if(s.len == 0 || s.len > 8) return false;
    if(s.len > 1) {
        bool redundant = (s.p[0] == 0x00 && (s.p[1] & 0x80) == 0) ||
                         (s.p[0] == 0xFF && (s.p[1] & 0x80) != 0);
        if(redundant) return false;
    }
    // Accumulate in an unsigned value, so shifting a negative integer's sign
    // extension is never undefined, and convert once at the end. The sign
    // extension fills the octets above the encoding with ones, so the two's
    // complement conversion reproduces the encoded value exactly.
    uint64_t v = (s.p[0] & 0x80) ? UINT64_MAX : 0;
    for(size_t i = 0; i < s.len; i++)
        v = (v << 8) | s.p[i];
    *out = (int64_t)v;
    return true;
}

bool dfc_tlv_get_uint(const uint8_t* field, uint64_t max, uint64_t* out) {
    int64_t v;
    if(!dfc_tlv_get_int(field, &v)) return false;
    if(v < 0 || (uint64_t)v > max) return false;
    *out = (uint64_t)v;
    return true;
}

bool dfc_tlv_get_bool(const uint8_t* field, bool* out) {
    if(!field) return false;
    DfcTlvSlice s = dfc_tlv_body(field);
    if(s.len != 1) return false;
    if(s.p[0] != 0x00 && s.p[0] != 0xFF) return false;
    *out = s.p[0] == 0xFF;
    return true;
}

// A DEFAULT FALSE boolean: absent means false, and an explicit false is invalid
// because DER omits a component equal to its default.
bool dfc_tlv_get_default_false(const DfcTlvFields* f, uint8_t tag, bool* out) {
    const uint8_t* field = dfc_tlv_find(f, tag);
    if(!field) {
        *out = false;
        return true;
    }
    bool v;
    if(!dfc_tlv_get_bool(field, &v)) return false;
    if(!v) return false;
    *out = true;
    return true;
}

bool dfc_tlv_get_octets(const uint8_t* field, size_t want, uint8_t* out) {
    if(!field) return false;
    DfcTlvSlice s = dfc_tlv_body(field);
    if(s.len != want) return false;
    memcpy(out, s.p, want);
    return true;
}

#endif // DFC_ENABLE_DER_DECODER
