#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dfc_crypto.h"
#include "dfc_crypto_internal.h"

// AN10922 pads its fixed-size CMAC input before invoking CMAC. The last block
// must therefore select K2 without adding another padding marker.
typedef enum {
    DfcCmacFinalStandard,
    DfcCmacFinalPrePadded,
} DfcCmacFinalMode;

#if defined(DFC_CRYPTO_BACKEND_TINY) && defined(TC_AES_ENABLE_CMAC) && TC_AES_ENABLE_CMAC && \
    !defined(DFC_CMAC_TEST_BLOCK_HOOKS)
#define DFC_AES_CMAC_USE_TINY 1
#else
#define DFC_AES_CMAC_USE_TINY 0
#endif

#if defined(DFC_CRYPTO_BACKEND_TINY) && defined(TC_DES_ENABLE_CMAC) && TC_DES_ENABLE_CMAC && \
    !defined(DFC_CMAC_TEST_BLOCK_HOOKS)
#define DFC_DES_CMAC_USE_TINY 1
#else
#define DFC_DES_CMAC_USE_TINY 0
#endif

typedef struct {
#if DFC_AES_CMAC_USE_TINY
    uint8_t key[16];
    size_t key_len;
#else
    DfcCryptoAesBlock cipher;
    uint8_t subkey1[16];
    uint8_t subkey2[16];
#endif
    bool initialized;
} DfcAesCmacContext;

typedef struct {
#if DFC_DES_CMAC_USE_TINY
    uint8_t key[24];
    size_t key_len;
#else
    DfcCryptoDesBlock cipher;
    uint8_t subkey1[8];
    uint8_t subkey2[8];
#endif
    bool initialized;
} DfcDesCmacContext;

bool dfc_aes_cmac_context_init(DfcAesCmacContext* context, const uint8_t* key, size_t key_len);
bool dfc_aes_cmac_context_compute(
    DfcAesCmacContext* context,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    const uint8_t iv[16],
    DfcCmacFinalMode final_mode,
    uint8_t cmac[16]);
void dfc_aes_cmac_context_clear(DfcAesCmacContext* context);

bool dfc_des_cmac_context_init(DfcDesCmacContext* context, const uint8_t* key, size_t key_len);
bool dfc_des_cmac_context_compute(
    DfcDesCmacContext* context,
    const DfcCryptoSegment* segments,
    size_t segment_count,
    const uint8_t iv[8],
    DfcCmacFinalMode final_mode,
    uint8_t cmac[8]);
void dfc_des_cmac_context_clear(DfcDesCmacContext* context);
