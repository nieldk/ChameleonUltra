/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 */
#include "dfc_aes_session.h"

#include <string.h>

#include "aes_cmac.h"
#include "dfc_base.h"
#include "dfc_build_config.h"

void dfc_truncate_aes_wire_mac(
    const uint8_t full[DFC_AES_CMAC_LENGTH],
    uint8_t wire[DFC_WIRE_MAC_LENGTH]) {
    for(size_t i = 0; i < DFC_WIRE_MAC_LENGTH; i++)
        wire[i] = full[i * 2 + 1];
}

bool dfc_aes_wire_mac(
    const uint8_t key[DFC_AES_KEY_LENGTH],
    const uint8_t* input,
    size_t input_len,
    uint8_t output[DFC_WIRE_MAC_LENGTH]) {
    if(!output) return false;
    memset(output, 0, DFC_WIRE_MAC_LENGTH);
    if(!key || (input_len != 0 && !input)) return false;

#if DFC_ENABLE_AES_CRYPTO
    uint8_t full[DFC_AES_CMAC_LENGTH] = {0};
    bool success = aes_cmac((uint8_t*)key, DFC_AES_KEY_LENGTH, (uint8_t*)input, input_len, full);
    if(success) dfc_truncate_aes_wire_mac(full, output);
    dfc_secure_wipe(full, sizeof(full));
    return success;
#else
    return false;
#endif
}

#if DFC_ENABLE_AES_SESSION
bool dfc_aes_session_key(
    const uint8_t key[DFC_AES_KEY_LENGTH],
    uint16_t label,
    const uint8_t random_a[DFC_AES_SESSION_RANDOM_LENGTH],
    const uint8_t random_b[DFC_AES_SESSION_RANDOM_LENGTH],
    uint8_t output[DFC_AES_KEY_LENGTH]) {
    if(!output) return false;
    memset(output, 0, DFC_AES_KEY_LENGTH);
    if(!key || !random_a || !random_b) return false;
    uint8_t vector[2 * DFC_AES_SESSION_RANDOM_LENGTH] = {
        (uint8_t)(label >> 8),
        (uint8_t)label,
        0x00, // Derivation counter
        0x01,
        0x00, // Derived key length in bits
        0x80,
    };
    memcpy(vector + 6, random_a, 2);
    for(size_t i = 0; i < 6; i++)
        vector[8 + i] = random_a[2 + i] ^ random_b[i];
    memcpy(vector + 14, random_b + 6, 10);
    memcpy(vector + 24, random_a + 8, 8);
    bool success = aes_cmac((uint8_t*)key, DFC_AES_KEY_LENGTH, vector, sizeof(vector), output);
    if(!success) memset(output, 0, DFC_AES_KEY_LENGTH);
    dfc_secure_wipe(vector, sizeof(vector));
    return success;
}

static bool mac_segments(
    const uint8_t* key,
    const DfcCryptoSegment* segments,
    size_t count,
    uint8_t output[DFC_WIRE_MAC_LENGTH]) {
    uint8_t zero_iv[DFC_AES_CMAC_LENGTH] = {0};
    uint8_t full[DFC_AES_CMAC_LENGTH] = {0};
    bool success = aes_cmac_segments_with_iv(
        (uint8_t*)key, DFC_AES_KEY_LENGTH, segments, count, zero_iv, full);
    if(success) dfc_truncate_aes_wire_mac(full, output);
    dfc_secure_wipe(full, sizeof(full));
    return success;
}

bool dfc_aes_session_mac(
    const uint8_t mac_key[DFC_AES_KEY_LENGTH],
    uint8_t lead,
    uint16_t counter,
    const uint8_t identifier[DFC_AES_SESSION_IDENTIFIER_LENGTH],
    const uint8_t* first,
    size_t first_len,
    const uint8_t* second,
    size_t second_len,
    uint8_t output[DFC_WIRE_MAC_LENGTH]) {
    if(!output) return false;
    memset(output, 0, DFC_WIRE_MAC_LENGTH);
    if(!mac_key || !identifier || (first_len != 0 && !first) || (second_len != 0 && !second))
        return false;
    uint8_t prefix[3 + DFC_AES_SESSION_IDENTIFIER_LENGTH];
    prefix[0] = lead;
    prefix[1] = (uint8_t)counter;
    prefix[2] = (uint8_t)(counter >> 8);
    memcpy(prefix + 3, identifier, DFC_AES_SESSION_IDENTIFIER_LENGTH);
    const DfcCryptoSegment segments[] = {
        {.data = prefix, .length = sizeof(prefix)},
        {.data = first, .length = first_len},
        {.data = second, .length = second_len},
    };
    bool success = mac_segments(mac_key, segments, sizeof(segments) / sizeof(segments[0]), output);
    dfc_secure_wipe(prefix, sizeof(prefix));
    return success;
}

#if DFC_ENABLE_MIFARE_ULTRALIGHT_AES
bool dfc_aes_counter_mac(
    const uint8_t mac_key[DFC_AES_KEY_LENGTH],
    uint16_t counter,
    const uint8_t* data,
    size_t length,
    uint8_t output[DFC_WIRE_MAC_LENGTH]) {
    if(!output) return false;
    memset(output, 0, DFC_WIRE_MAC_LENGTH);
    if(!mac_key || (length != 0 && !data)) return false;
    const uint8_t prefix[2] = {(uint8_t)counter, (uint8_t)(counter >> 8)};
    const DfcCryptoSegment segments[] = {
        {.data = prefix, .length = sizeof(prefix)},
        {.data = data, .length = length},
    };
    return mac_segments(mac_key, segments, sizeof(segments) / sizeof(segments[0]), output);
}
#endif
#endif
