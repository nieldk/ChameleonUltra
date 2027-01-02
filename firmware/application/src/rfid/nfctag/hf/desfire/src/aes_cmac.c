#include "aes_cmac.h"

#include "dfc_build_config.h"
#include "dfc_common.h"

#if DFC_ENABLE_AES_CRYPTO
#include "cmac_common.h"
#include "cmac_internal.h"
#if DFC_AES_CMAC_USE_TINY
#include "cmac_tiny.h"
#endif

#define BLOCK_SIZE 16

#define TAG "AESCMAC"

#if DFC_AES_CMAC_USE_TINY
static bool aes_tiny_encrypt_block(void* cipher, const uint8_t* input, uint8_t* output) {
    struct TC_AES_ctx* ctx = cipher;
    memmove(output, input, BLOCK_SIZE);
#if defined(TC_AES_ENABLE_ECB) && TC_AES_ENABLE_ECB
    return TC_AES_ECB_encrypt(&ctx->key, (TC_buffer){output, BLOCK_SIZE}) == TC_OK;
#else
    uint8_t zero_iv[BLOCK_SIZE] = {0};
    if(TC_AES_set_iv(ctx, (TC_bytes){zero_iv, sizeof(zero_iv)}) != TC_OK) return false;
    return TC_AES_CBC_encrypt(ctx, (TC_buffer){output, BLOCK_SIZE}) == TC_OK;
#endif
}

static bool aes_cmac_tiny_pre_padded(
    const DfcAesCmacContext* context,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    const uint8_t iv[BLOCK_SIZE],
    uint8_t cmac[BLOCK_SIZE]) {
    struct TC_AES_ctx cipher;
    uint8_t subkey1[BLOCK_SIZE] = {0};
    uint8_t subkey2[BLOCK_SIZE] = {0};
    bool success = false;
    if(TC_AES_init(&cipher, (TC_bytes){context->key, context->key_len}) == TC_OK &&
       dfc_cmac_generate_subkeys(
           &cipher, aes_tiny_encrypt_block, BLOCK_SIZE, 0x87, subkey1, subkey2)) {
        success = dfc_cmac_compute(
            &cipher,
            aes_tiny_encrypt_block,
            subkey1,
            subkey2,
            BLOCK_SIZE,
            segments,
            segment_count,
            iv,
            DfcCmacFinalPrePadded,
            cmac);
    } else {
        memset(cmac, 0, BLOCK_SIZE);
    }
    TC_AES_ctx_clear(&cipher);
    dfc_secure_wipe(subkey1, sizeof(subkey1));
    dfc_secure_wipe(subkey2, sizeof(subkey2));
    return success;
}
#else
static bool aes_cmac_encrypt_block(void* cipher, const uint8_t* input, uint8_t* output) {
    return dfc_crypto_aes_block_encrypt(cipher, input, output);
}
#endif

bool dfc_aes_cmac_context_init(DfcAesCmacContext* context, const uint8_t* key, size_t key_len) {
    if(!context) return false;
    memset(context, 0, sizeof(*context));
#if DFC_AES_CMAC_USE_TINY
    // compute() expands the schedule and derives the subkeys. Doing it here as
    // well only to validate the key would double that work for every CMAC.
    if(!key || key_len != TC_AES_KEYLEN) return false;
    memcpy(context->key, key, key_len);
    context->key_len = key_len;
#else
    if(!dfc_crypto_aes_block_init(&context->cipher, key, key_len)) {
        dfc_secure_wipe(context, sizeof(*context));
        return false;
    }
    if(!dfc_cmac_generate_subkeys(
           &context->cipher,
           aes_cmac_encrypt_block,
           BLOCK_SIZE,
           0x87,
           context->subkey1,
           context->subkey2)) {
        dfc_aes_cmac_context_clear(context);
        return false;
    }
#endif
    context->initialized = true;
    return true;
}

void dfc_aes_cmac_context_clear(DfcAesCmacContext* context) {
    if(!context) return;
#if !DFC_AES_CMAC_USE_TINY
    dfc_secure_wipe(context->subkey1, sizeof(context->subkey1));
    dfc_secure_wipe(context->subkey2, sizeof(context->subkey2));
    dfc_crypto_aes_block_clear(&context->cipher);
#endif
    dfc_secure_wipe(context, sizeof(*context));
}

bool aes_cmac_with_iv(
    uint8_t* key,
    size_t key_len,
    uint8_t* message,
    size_t message_len,
    uint8_t* iv,
    uint8_t* cmac) {
    DfcCryptoSegment segment = {.data = message, .length = message_len};
    return aes_cmac_segments_with_iv(key, key_len, &segment, 1, iv, cmac);
}

bool aes_cmac_segments_with_iv(
    uint8_t* key,
    size_t key_len,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    uint8_t* iv,
    uint8_t* cmac) {
    DfcAesCmacContext context;
    if(!dfc_aes_cmac_context_init(&context, key, key_len)) {
        if(cmac) memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
    bool success = dfc_aes_cmac_context_compute(
        &context, segments, segment_count, iv, DfcCmacFinalStandard, cmac);
    dfc_aes_cmac_context_clear(&context);
    return success;
}

bool dfc_aes_cmac_context_compute(
    DfcAesCmacContext* context,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    const uint8_t iv[BLOCK_SIZE],
    DfcCmacFinalMode final_mode,
    uint8_t cmac[BLOCK_SIZE]) {
    if(!context || !context->initialized) {
        if(cmac) memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
#if DFC_AES_CMAC_USE_TINY
    if(!iv || !cmac) {
        if(cmac) memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
    if(final_mode == DfcCmacFinalPrePadded) {
        return aes_cmac_tiny_pre_padded(context, segments, segment_count, iv, cmac);
    }
    if(final_mode != DfcCmacFinalStandard ||
       !dfc_cmac_tiny_validate_segments(segments, segment_count, BLOCK_SIZE)) {
        memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
    bool success = false;
    struct TC_AES_CMAC_ctx tiny;
    if(TC_AES_CMAC_init(&tiny, (TC_bytes){context->key, context->key_len}) != TC_OK) goto failed;
    if(TC_AES_CMAC_set_iv(&tiny, (TC_bytes){iv, BLOCK_SIZE}) != TC_OK) goto clear;
    for(size_t i = 0; i < segment_count; i++) {
        if(segments[i].length == 0) continue;
        if(TC_AES_CMAC_update(&tiny, (TC_bytes){segments[i].data, segments[i].length}) != TC_OK)
            goto clear;
    }
    success = TC_AES_CMAC_final(&tiny, (TC_buffer){cmac, BLOCK_SIZE}) == TC_OK;
clear:
    TC_AES_CMAC_ctx_clear(&tiny);
    if(success) return true;
failed:
    memset(cmac, 0, BLOCK_SIZE);
    return false;
#else
    return dfc_cmac_compute(
        &context->cipher,
        aes_cmac_encrypt_block,
        context->subkey1,
        context->subkey2,
        BLOCK_SIZE,
        segments,
        segment_count,
        iv,
        final_mode,
        cmac);
#endif
}

bool aes_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* cmac) {
    uint8_t iv[BLOCK_SIZE] = {0};
    return aes_cmac_with_iv(key, key_len, message, message_len, iv, cmac);
}

#endif
