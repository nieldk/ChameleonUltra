/* SPDX-License-Identifier: GPL-3.0-only */
/* ST25TB/ISO15693 share CRC-16/X-25 (poly 0x8408, init 0xffff, complemented).
 * Ported from SecLabz/ChameleonUnleashed's iso15693/frame.c; this fork
 * already has the same algorithm as nfcb_crc_b() for ISO14443-B. Reuse it
 * instead of carrying a second copy. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#define ISO15693_CRC_SIZE 2u

/* CRC-16/X-25, identical to nfcb_crc_b(). Inlined so ST25TB emulation needs
 * none of the ISO14443-B reader source (builds with ENABLE_HF14B_SCAN=0). */
static inline uint16_t iso15693_crc16(const uint8_t *data, uint16_t len) {
    uint16_t crc = 0xffff;
    while (len--) {
        crc ^= *data++;
        for (unsigned i = 0; i < 8; i++)
            crc = (crc >> 1) ^ ((crc & 1) ? 0x8408 : 0);
    }
    return (uint16_t)~crc;
}

static inline void iso15693_append_crc(uint8_t *data, uint16_t len) {
    uint16_t crc = iso15693_crc16(data, len);
    data[len] = (uint8_t)crc;
    data[len + 1] = (uint8_t)(crc >> 8);
}

static inline bool iso15693_check_crc(const uint8_t *data, uint16_t len) {
    uint16_t crc = iso15693_crc16(data, len - ISO15693_CRC_SIZE);
    return data[len - 2] == (uint8_t)crc && data[len - 1] == (uint8_t)(crc >> 8);
}
