/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Append-only byte buffer used to assemble DESFire responses.
 *
 * Append-only, fixed-capacity, byte-addressed. The engine never needs
 * sub-byte addressing.
 *
 * Appends never write past the fixed storage. A rejected append records an
 * overflow so the command dispatcher can replace a partial response with an
 * explicit error.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef DFC_BYTEBUF_MAX
#define DFC_BYTEBUF_MAX 256
#endif

#define DFC_BYTEBUF_TRACKS_OVERFLOW 1

typedef struct {
    uint8_t data[DFC_BYTEBUF_MAX];
    size_t size_bytes;
    bool overflowed;
} DfcByteBuf;

DfcByteBuf* dfc_bytebuf_alloc(size_t max_size);
void dfc_bytebuf_free(DfcByteBuf* b);
void dfc_bytebuf_reset(DfcByteBuf* b);
void dfc_bytebuf_append_bytes(DfcByteBuf* b, const uint8_t* data, size_t len);
void dfc_bytebuf_append_byte(DfcByteBuf* b, uint8_t byte);
size_t dfc_bytebuf_get_size_bytes(const DfcByteBuf* b);
const uint8_t* dfc_bytebuf_get_data(const DfcByteBuf* b);
uint8_t dfc_bytebuf_get_byte(const DfcByteBuf* b, size_t index);
bool dfc_bytebuf_overflowed(const DfcByteBuf* b);

#if defined(DFC_BYTEBUF_DEFINE_OPS) && DFC_BYTEBUF_DEFINE_OPS
// Pure in-memory operations shared across ports; unity builds define them inside
// the core translation unit so -fwhole-program resolves every call locally with
// zero relocations while leaving alloc/free to the platform port.
void dfc_bytebuf_reset(DfcByteBuf* b) {
    b->size_bytes = 0;
    b->overflowed = false;
}

void dfc_bytebuf_append_bytes(DfcByteBuf* b, const uint8_t* data, size_t len) {
    if(!b || (!data && len > 0) || b->size_bytes > DFC_BYTEBUF_MAX ||
       len > DFC_BYTEBUF_MAX - b->size_bytes) {
        if(b) b->overflowed = true;
        return;
    }
    if(len == 0) return;
    memcpy(b->data + b->size_bytes, data, len);
    b->size_bytes += len;
}

void dfc_bytebuf_append_byte(DfcByteBuf* b, uint8_t byte) {
    if(!b || b->size_bytes >= DFC_BYTEBUF_MAX) {
        if(b) b->overflowed = true;
        return;
    }
    b->data[b->size_bytes++] = byte;
}

size_t dfc_bytebuf_get_size_bytes(const DfcByteBuf* b) {
    return b->size_bytes;
}

const uint8_t* dfc_bytebuf_get_data(const DfcByteBuf* b) {
    return b->data;
}

uint8_t dfc_bytebuf_get_byte(const DfcByteBuf* b, size_t index) {
    return b && index < b->size_bytes ? b->data[index] : 0;
}

bool dfc_bytebuf_overflowed(const DfcByteBuf* b) {
    return b && b->overflowed;
}
#endif
