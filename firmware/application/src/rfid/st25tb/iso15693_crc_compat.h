/* SPDX-License-Identifier: GPL-3.0-only */
/* ST25TB/ISO15693 share CRC-16/X-25 (poly 0x8408, init 0xffff, complemented).
 * Ported from SecLabz/ChameleonUnleashed's iso15693/frame.c; this fork
 * already has the same algorithm as nfcb_crc_b() for ISO14443-B. Reuse it
 * instead of carrying a second copy. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "nfcb_decode.h"

#define ISO15693_CRC_SIZE 2u

static inline uint16_t iso15693_crc16(const uint8_t *data, uint16_t len) {
    return nfcb_crc_b(data, len);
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
