/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_base.h"

#include <string.h>

#if defined(DFC_CRYPTO_BACKEND_TINY)
#include <tiny_crypto/common.h>
#include <tiny_crypto/crc.h>
#endif

bool dfc_ct_equal(const uint8_t* left, const uint8_t* right, size_t length) {
    uint8_t difference = 0;
    for(size_t i = 0; i < length; i++)
        difference |= left[i] ^ right[i];
    return difference == 0;
}

void dfc_secure_wipe(void* buffer, size_t length) {
#if defined(DFC_CRYPTO_BACKEND_TINY)
    TC_secure_zero(buffer, length);
#else
    volatile uint8_t* bytes = buffer;
    while(length--)
        *bytes++ = 0;
#endif
}

uint16_t dfc_crc16_iso14443_extend(uint16_t crc, const uint8_t* data, size_t length) {
    if(!data) return crc;
    for(size_t i = 0; i < length; i++) {
        uint8_t byte = data[i] ^ (crc & 0xFF);
        byte ^= byte << 4;
        crc = (uint16_t)((crc >> 8) ^ ((uint16_t)byte << 8) ^ ((uint16_t)byte << 3) ^
                         ((uint16_t)byte >> 4));
    }
    return crc;
}

uint16_t dfc_crc16_iso14443(const uint8_t* data, size_t length) {
    return dfc_crc16_iso14443_extend(DFC_CRC16_INITIAL, data, length);
}

uint32_t dfc_crc32_extend(uint32_t crc, const uint8_t* data, size_t length) {
#if defined(DFC_CRYPTO_BACKEND_TINY)
    (void)TC_CRC32_update(&crc, (TC_bytes){.data = data, .length = length});
    return crc;
#else
    for(size_t i = 0; i < length; i++) {
        crc ^= data[i];
        for(size_t bit = 0; bit < 8; bit++) {
            uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
#endif
}

uint32_t dfc_crc32(const uint8_t* data, size_t length) {
    return dfc_crc32_extend(DFC_CRC32_INITIAL, data, length);
}

void dfc_rotate_left(uint8_t* buffer, size_t len) {
    if(len == 0) return;
    uint8_t first = buffer[0];
    memmove(buffer, buffer + 1, len - 1);
    buffer[len - 1] = first;
}
