/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * Helpers every card technology uses. Nothing here knows about any card.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Comparison whose duration does not depend on where the buffers differ.
bool dfc_ct_equal(const uint8_t* left, const uint8_t* right, size_t length);
void dfc_secure_wipe(void* buffer, size_t length);
// CRC_A. The one-shot form starts from the ISO/IEC 14443-3 preset, 0x6363.
// What the checksums start from.
#define DFC_CRC16_INITIAL 0x6363u
#define DFC_CRC32_INITIAL 0xFFFFFFFFu
uint16_t dfc_crc16_iso14443_extend(uint16_t crc, const uint8_t* data, size_t length);
uint16_t dfc_crc16_iso14443(const uint8_t* data, size_t length);
uint32_t dfc_crc32_extend(uint32_t crc, const uint8_t* data, size_t length);
uint32_t dfc_crc32(const uint8_t* data, size_t length);

// Rotate a buffer left by one octet, as a challenge handshake does.
void dfc_rotate_left(uint8_t* buffer, size_t len);
