/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * AES session arithmetic shared by every card family that uses it.
 *
 * Each function takes the session values it needs, so either end of the link
 * can call it.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DFC_AES_KEY_LENGTH                16
#define DFC_AES_CMAC_LENGTH               16
#define DFC_WIRE_MAC_LENGTH               8
#define DFC_AES_SESSION_RANDOM_LENGTH     16
#define DFC_AES_SESSION_IDENTIFIER_LENGTH 4

// An AES CMAC keeps its eight odd-indexed octets on the wire.
void dfc_truncate_aes_wire_mac(
    const uint8_t full[DFC_AES_CMAC_LENGTH],
    uint8_t wire[DFC_WIRE_MAC_LENGTH]);
bool dfc_aes_wire_mac(
    const uint8_t key[DFC_AES_KEY_LENGTH],
    const uint8_t* input,
    size_t input_len,
    uint8_t output[DFC_WIRE_MAC_LENGTH]);

// One session key: a CMAC under the static key over
// label || 0001 || 0080 || both challenges mixed. The label selects the key.
// On failure `output` is zeroed.
bool dfc_aes_session_key(
    const uint8_t key[DFC_AES_KEY_LENGTH],
    uint16_t label,
    const uint8_t random_a[DFC_AES_SESSION_RANDOM_LENGTH],
    const uint8_t random_b[DFC_AES_SESSION_RANDOM_LENGTH],
    uint8_t output[DFC_AES_KEY_LENGTH]);

// The MAC over lead || counter || identifier || first || second, where `lead`
// is the instruction for a command and the status for a response. The body is
// taken in two parts so a clear header and an encrypted field need not be
// joined. On failure `output` is zeroed.
bool dfc_aes_session_mac(
    const uint8_t mac_key[DFC_AES_KEY_LENGTH],
    uint8_t lead,
    uint16_t counter,
    const uint8_t identifier[DFC_AES_SESSION_IDENTIFIER_LENGTH],
    const uint8_t* first,
    size_t first_len,
    const uint8_t* second,
    size_t second_len,
    uint8_t output[DFC_WIRE_MAC_LENGTH]);

// The MAC over counter || data, with no identifier: MIFARE Ultralight AES.
bool dfc_aes_counter_mac(
    const uint8_t mac_key[DFC_AES_KEY_LENGTH],
    uint16_t counter,
    const uint8_t* data,
    size_t length,
    uint8_t output[DFC_WIRE_MAC_LENGTH]);
