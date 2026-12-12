#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "cmac_internal.h"
#include "dfc_common.h"

static inline void dfc_cmac_xor_in_place(uint8_t* value, const uint8_t* mask, size_t length) {
    for(size_t i = 0; i < length; i++) {
        value[i] ^= mask[i];
    }
}

typedef bool (*DfcCmacBlockCipher)(void* context, const uint8_t* input, uint8_t* output);

static inline void dfc_cmac_shift_left(const uint8_t* input, uint8_t* output, size_t block_size) {
    for(size_t i = 0; i + 1 < block_size; i++)
        output[i] = (uint8_t)((input[i] << 1) | (input[i + 1] >> 7));
    output[block_size - 1] = (uint8_t)(input[block_size - 1] << 1);
}

static inline bool dfc_cmac_generate_subkeys(
    void* cipher,
    DfcCmacBlockCipher encrypt_block,
    size_t block_size,
    uint8_t reduction,
    uint8_t* subkey1,
    uint8_t* subkey2) {
    uint8_t l[16] = {0};
    if(block_size == 0 || block_size > sizeof(l) || !encrypt_block(cipher, l, l)) {
        dfc_secure_wipe(l, sizeof(l));
        return false;
    }
    dfc_cmac_shift_left(l, subkey1, block_size);
    if(l[0] & 0x80) subkey1[block_size - 1] ^= reduction;
    dfc_cmac_shift_left(subkey1, subkey2, block_size);
    if(subkey1[0] & 0x80) subkey2[block_size - 1] ^= reduction;
    dfc_secure_wipe(l, sizeof(l));
    return true;
}

static inline bool dfc_cmac_compute(
    void* cipher,
    DfcCmacBlockCipher encrypt_block,
    const uint8_t* subkey1,
    const uint8_t* subkey2,
    size_t block_size,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    const uint8_t* iv,
    DfcCmacFinalMode final_mode,
    uint8_t* cmac) {
    uint8_t pending[16] = {0};
    uint8_t x[16] = {0};
    size_t pending_len = 0;
    size_t total_len = 0;
    bool success = false;
    if(!cipher || !encrypt_block || !subkey1 || !subkey2 || block_size == 0 ||
       block_size > sizeof(pending) || !iv || !cmac || (segment_count && !segments) ||
       (final_mode != DfcCmacFinalStandard && final_mode != DfcCmacFinalPrePadded)) {
        if(cmac && block_size <= sizeof(pending)) memset(cmac, 0, block_size);
        return false;
    }
    for(size_t i = 0; i < segment_count; i++) {
        if((segments[i].length && !segments[i].data) || segments[i].length > SIZE_MAX - total_len)
            goto cleanup;
        total_len += segments[i].length;
    }
    if(total_len > SIZE_MAX - (block_size - 1)) goto cleanup;
    memcpy(x, iv, block_size);
    for(size_t segment_index = 0; segment_index < segment_count; segment_index++) {
        const uint8_t* input = segments[segment_index].data;
        size_t remaining = segments[segment_index].length;
        while(remaining) {
            if(pending_len == 0 && remaining > block_size) {
                dfc_cmac_xor_in_place(x, input, block_size);
                if(!encrypt_block(cipher, x, x)) goto cleanup;
                input += block_size;
                remaining -= block_size;
                continue;
            }
            if(pending_len == block_size) {
                dfc_cmac_xor_in_place(x, pending, block_size);
                if(!encrypt_block(cipher, x, x)) goto cleanup;
                pending_len = 0;
            }
            size_t take = block_size - pending_len;
            if(take > remaining) take = remaining;
            memcpy(pending + pending_len, input, take);
            pending_len += take;
            input += take;
            remaining -= take;
        }
    }
    if(final_mode == DfcCmacFinalPrePadded) {
        if(!total_len || pending_len != block_size) goto cleanup;
        dfc_cmac_xor_in_place(pending, subkey2, block_size);
    } else if(total_len && pending_len == block_size) {
        dfc_cmac_xor_in_place(pending, subkey1, block_size);
    } else {
        memset(pending + pending_len, 0, block_size - pending_len);
        pending[pending_len] = 0x80;
        dfc_cmac_xor_in_place(pending, subkey2, block_size);
    }
    dfc_cmac_xor_in_place(x, pending, block_size);
    success = encrypt_block(cipher, x, cmac);
cleanup:
    if(!success) memset(cmac, 0, block_size);
    dfc_secure_wipe(pending, sizeof(pending));
    dfc_secure_wipe(x, sizeof(x));
    return success;
}
