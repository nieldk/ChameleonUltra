#include "aes_cmac.h"

#include "dfc_build_config.h"

#if DFC_ENABLE_AES_CRYPTO
#include "cmac_internal.h"
#include "cmac_common.h"

#define BLOCK_SIZE 16

#define TAG "AESCMAC"

static bool aes_cmac_encrypt_block(void* cipher, const uint8_t* input, uint8_t* output) {
    return dfc_crypto_aes_block_encrypt(cipher, input, output);
}

bool dfc_aes_cmac_context_init(DfcAesCmacContext* context, const uint8_t* key, size_t key_len) {
    if(!context) return false;
    memset(context, 0, sizeof(*context));
    if(!dfc_crypto_aes_block_init(&context->cipher, key, key_len)) return false;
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
    context->initialized = true;
    return true;
}

void dfc_aes_cmac_context_clear(DfcAesCmacContext* context) {
    if(!context) return;
    dfc_secure_wipe(context->subkey1, sizeof(context->subkey1));
    dfc_secure_wipe(context->subkey2, sizeof(context->subkey2));
    dfc_crypto_aes_block_clear(&context->cipher);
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
}

bool aes_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* cmac) {
    uint8_t iv[BLOCK_SIZE] = {0};
    return aes_cmac_with_iv(key, key_len, message, message_len, iv, cmac);
}

#endif
