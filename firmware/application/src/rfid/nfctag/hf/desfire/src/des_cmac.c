#include "des_cmac.h"

#include "dfc_build_config.h"

#if DFC_ENABLE_DES_CRYPTO
#include "cmac_internal.h"
#include "cmac_common.h"

#define BLOCK_SIZE 8

#define TAG "DESCMAC"

// CMAC's underlying block cipher, selected by key length: 8 bytes = single DES,
// 16 bytes = 2-key 3DES, 24 bytes = 3-key 3DES.
static bool des_cmac_encrypt_block(void* cipher, const uint8_t* input, uint8_t* output) {
    return dfc_crypto_des_block_crypt(cipher, input, output);
}

bool dfc_des_cmac_context_init(DfcDesCmacContext* context, const uint8_t* key, size_t key_len) {
    if(!context) return false;
    memset(context, 0, sizeof(*context));
    if(!dfc_crypto_des_block_init(&context->cipher, true, key, key_len)) return false;
    if(!dfc_cmac_generate_subkeys(
           &context->cipher,
           des_cmac_encrypt_block,
           BLOCK_SIZE,
           0x1b,
           context->subkey1,
           context->subkey2)) {
        dfc_des_cmac_context_clear(context);
        return false;
    }
    context->initialized = true;
    return true;
}

void dfc_des_cmac_context_clear(DfcDesCmacContext* context) {
    if(!context) return;
    dfc_secure_wipe(context->subkey1, sizeof(context->subkey1));
    dfc_secure_wipe(context->subkey2, sizeof(context->subkey2));
    dfc_crypto_des_block_clear(&context->cipher);
    dfc_secure_wipe(context, sizeof(*context));
}

bool des_cmac_with_iv(
    uint8_t* key,
    size_t key_len,
    uint8_t* message,
    size_t message_len,
    uint8_t* iv,
    uint8_t* cmac) {
    DfcCryptoSegment segment = {.data = message, .length = message_len};
    return des_cmac_segments_with_iv(key, key_len, &segment, 1, iv, cmac);
}

bool des_cmac_segments_with_iv(
    uint8_t* key,
    size_t key_len,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    uint8_t* iv,
    uint8_t* cmac) {
    DfcDesCmacContext context;
    if(!dfc_des_cmac_context_init(&context, key, key_len)) {
        if(cmac) memset(cmac, 0, BLOCK_SIZE);
        return false;
    }
    bool success = dfc_des_cmac_context_compute(
        &context, segments, segment_count, iv, DfcCmacFinalStandard, cmac);
    dfc_des_cmac_context_clear(&context);
    return success;
}

bool dfc_des_cmac_context_compute(
    DfcDesCmacContext* context,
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
        des_cmac_encrypt_block,
        context->subkey1,
        context->subkey2,
        BLOCK_SIZE,
        segments,
        segment_count,
        iv,
        final_mode,
        cmac);
}

bool des_cmac(uint8_t* key, size_t key_len, uint8_t* message, size_t message_len, uint8_t* cmac) {
    uint8_t iv[BLOCK_SIZE] = {0};
    return des_cmac_with_iv(key, key_len, message, message_len, iv, cmac);
}

#endif
