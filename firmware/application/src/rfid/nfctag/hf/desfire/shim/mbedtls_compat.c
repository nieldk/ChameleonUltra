/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (c) 2026 CinderSocket
 *
 * mbedTLS DES/3DES compatibility over tiny-crypto-c, and mbedTLS AES over the
 * nRF5 SDK's nrf_crypto (CC310 hardware AES). See shim/mbedtls/des.h for the
 * direction convention. In short: no key schedule is ever reversed here. ECB
 * direction comes from `dir` recorded at setkey time; CBC direction comes from
 * the `mode` argument.
 */

#include <string.h>

#include "mbedtls/aes.h"
#include "mbedtls/des.h"

#include "nrf_crypto_init.h"
#include "nrf_crypto_aes.h"
#include "sdk_errors.h"

/* ---------------------------------------------------------------- DES ---- */

/* One TC_DES_ctx serves DES and 2K/3K 3DES; the key length selects. */
static int des_setkey(struct TC_DES_ctx* k, uint8_t* dir, const uint8_t* key, size_t len, uint8_t d) {
    *dir = d;
    return TC_DES_init(k, (TC_bytes){key, len}) == TC_OK ? 0 : -1;
}

static int des_ecb(const struct TC_DES_ctx* k, uint8_t dir, const uint8_t input[8], uint8_t output[8]) {
    if (output != input) memcpy(output, input, TC_DES_BLOCKLEN);
    TC_buffer b = {output, TC_DES_BLOCKLEN};
    TC_status r = dir == MBEDTLS_DES_ENCRYPT ? TC_DES_ECB_encrypt(k, b) : TC_DES_ECB_decrypt(k, b);
    return r == TC_OK ? 0 : -1;
}

/* iv is written back with the trailing ciphertext block, as mbedTLS does. */
static int des_cbc(struct TC_DES_ctx* k, int mode, size_t length, uint8_t iv[8],
                   const uint8_t* input, uint8_t* output) {
    if (length % TC_DES_BLOCKLEN != 0) return MBEDTLS_ERR_DES_INVALID_INPUT_LENGTH;
    if (TC_DES_set_iv(k, (TC_bytes){iv, TC_DES_BLOCKLEN}) != TC_OK) return -1;
    if (output != input) memcpy(output, input, length);

    TC_buffer b = {output, length};
    TC_status r = mode == MBEDTLS_DES_ENCRYPT ? TC_DES_CBC_encrypt(k, b) : TC_DES_CBC_decrypt(k, b);
    if (r != TC_OK) return -1;
    memcpy(iv, k->iv, TC_DES_BLOCKLEN);
    return 0;
}

void mbedtls_des_init(mbedtls_des_context* ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_des_free(mbedtls_des_context* ctx) {
    TC_DES_ctx_clear(&ctx->k);
    memset(ctx, 0, sizeof(*ctx));
}

int mbedtls_des_setkey_enc(mbedtls_des_context* ctx, const uint8_t key[8]) {
    return des_setkey(&ctx->k, &ctx->dir, key, TC_DES_KEYLEN, MBEDTLS_DES_ENCRYPT);
}

int mbedtls_des_setkey_dec(mbedtls_des_context* ctx, const uint8_t key[8]) {
    /* Same schedule as encrypt; direction is held in `dir`. */
    return des_setkey(&ctx->k, &ctx->dir, key, TC_DES_KEYLEN, MBEDTLS_DES_DECRYPT);
}

int mbedtls_des_crypt_ecb(mbedtls_des_context* ctx, const uint8_t input[8], uint8_t output[8]) {
    return des_ecb(&ctx->k, ctx->dir, input, output);
}

int mbedtls_des_crypt_cbc(
    mbedtls_des_context* ctx,
    int mode,
    size_t length,
    uint8_t iv[8],
    const uint8_t *input,
    uint8_t *output) {
    return des_cbc(&ctx->k, mode, length, iv, input, output);
}

/* --------------------------------------------------------------- 3DES ---- */

void mbedtls_des3_init(mbedtls_des3_context* ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_des3_free(mbedtls_des3_context* ctx) {
    TC_DES_ctx_clear(&ctx->k);
    memset(ctx, 0, sizeof(*ctx));
}

int mbedtls_des3_set2key_enc(mbedtls_des3_context* ctx, const uint8_t key[16]) {
    return des_setkey(&ctx->k, &ctx->dir, key, TC_DES_KEYLEN_2KEY, MBEDTLS_DES_ENCRYPT);
}

int mbedtls_des3_set2key_dec(mbedtls_des3_context* ctx, const uint8_t key[16]) {
    return des_setkey(&ctx->k, &ctx->dir, key, TC_DES_KEYLEN_2KEY, MBEDTLS_DES_DECRYPT);
}

int mbedtls_des3_set3key_enc(mbedtls_des3_context* ctx, const uint8_t key[24]) {
    return des_setkey(&ctx->k, &ctx->dir, key, TC_DES_KEYLEN_3KEY, MBEDTLS_DES_ENCRYPT);
}

int mbedtls_des3_set3key_dec(mbedtls_des3_context* ctx, const uint8_t key[24]) {
    return des_setkey(&ctx->k, &ctx->dir, key, TC_DES_KEYLEN_3KEY, MBEDTLS_DES_DECRYPT);
}

int mbedtls_des3_crypt_ecb(mbedtls_des3_context* ctx, const uint8_t input[8], uint8_t output[8]) {
    return des_ecb(&ctx->k, ctx->dir, input, output);
}

int mbedtls_des3_crypt_cbc(
    mbedtls_des3_context* ctx,
    int mode,
    size_t length,
    uint8_t iv[8],
    const uint8_t *input,
    uint8_t *output) {
    return des_cbc(&ctx->k, mode, length, iv, input, output);
}

/* ---------------------------------------------------------------- AES ----
 * AES-128 CBC over nrf_crypto (CC310 hardware). The mbedTLS-style API is what
 * the DESFire engine calls; this backend only stores the key at setkey time and
 * runs the one-shot nrf_crypto_aes_crypt per CBC call, mirroring the pattern in
 * nfc_seos.c. nrf_crypto is initialised lazily and idempotently so DESFire does
 * not depend on any particular boot-time init ordering. */

#define AES_SHIM_BLOCK 16u

static nrf_crypto_aes_context_t s_aes_ctx; /* single card emulated at a time */

static void aes_shim_ensure_init(void) {
    static bool ready = false;
    if (ready) return;
    ret_code_t rc = nrf_crypto_init();
    /* Already initialised elsewhere (e.g. SEOS/boot) is fine. */
    if (rc == NRF_SUCCESS || rc == NRF_ERROR_MODULE_ALREADY_INITIALIZED) {
        ready = true;
    }
}

void mbedtls_aes_init(mbedtls_aes_context* ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_aes_free(mbedtls_aes_context* ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

static int aes_setkey(mbedtls_aes_context* ctx, const uint8_t *key, unsigned int keybits) {
    if (keybits != 128) return MBEDTLS_ERR_AES_INVALID_KEY_LENGTH;
    aes_shim_ensure_init();
    memcpy(ctx->key, key, 16);
    ctx->has_key = 1;
    return 0;
}

int mbedtls_aes_setkey_enc(mbedtls_aes_context* ctx, const uint8_t *key, unsigned int keybits) {
    return aes_setkey(ctx, key, keybits);
}

int mbedtls_aes_setkey_dec(mbedtls_aes_context* ctx, const uint8_t *key, unsigned int keybits) {
    /* Direction is chosen per call in crypt_cbc, so decrypt setup is identical
       to encrypt setup: the key is only stored here. */
    return aes_setkey(ctx, key, keybits);
}

int mbedtls_aes_crypt_cbc(
    mbedtls_aes_context* ctx,
    int mode,
    size_t length,
    uint8_t iv[16],
    const uint8_t *input,
    uint8_t *output) {
    if (length % AES_SHIM_BLOCK != 0) return MBEDTLS_ERR_AES_INVALID_INPUT_LENGTH;
    if (!ctx->has_key) return MBEDTLS_ERR_AES_INVALID_KEY_LENGTH;
    if (length == 0) return 0;

    /* CC310's AES DMA requires non-overlapping input/output (nfc_seos.c always
       passes distinct buffers). dfc-core may call this in place (input == output),
       so never hand nrf_crypto an aliased pair: stage each block-aligned chunk
       through separate local buffers, carrying the CBC IV forward between chunks.
       Chunked CBC with a running IV is identical to a single-shot CBC. */
    uint8_t inbuf[64];   /* up to 4 AES blocks per nrf_crypto call */
    uint8_t outbuf[64];
    uint8_t iv_run[16];
    memcpy(iv_run, iv, 16);

    for (size_t off = 0; off < length; off += sizeof(inbuf)) {
        size_t chunk = length - off;
        if (chunk > sizeof(inbuf)) chunk = sizeof(inbuf);

        memcpy(inbuf, input + off, chunk);  /* read first: input may alias output */
        uint8_t next_iv[16];
        if (mode == MBEDTLS_AES_DECRYPT) {
            memcpy(next_iv, inbuf + chunk - AES_SHIM_BLOCK, AES_SHIM_BLOCK);
        }

        size_t out_len = chunk;
        ret_code_t rc = nrf_crypto_aes_crypt(
                            &s_aes_ctx, &g_nrf_crypto_aes_cbc_128_info,
                            (mode == MBEDTLS_AES_ENCRYPT) ? NRF_CRYPTO_ENCRYPT : NRF_CRYPTO_DECRYPT,
                            ctx->key, iv_run,
                            inbuf, chunk,
                            outbuf, &out_len);
        if (rc != NRF_SUCCESS) return MBEDTLS_ERR_AES_INVALID_INPUT_LENGTH;

        memcpy(output + off, outbuf, chunk);
        if (mode == MBEDTLS_AES_ENCRYPT) {
            memcpy(iv_run, outbuf + chunk - AES_SHIM_BLOCK, AES_SHIM_BLOCK);
        } else {
            memcpy(iv_run, next_iv, AES_SHIM_BLOCK);
        }
    }

    memcpy(iv, iv_run, AES_SHIM_BLOCK);  /* mbedTLS: iv -> trailing ciphertext block */
    return 0;
}

int mbedtls_aes_crypt_ecb(
    mbedtls_aes_context* ctx, int mode, const uint8_t input[16], uint8_t output[16]) {
    uint8_t iv[AES_SHIM_BLOCK] = {0};
    return mbedtls_aes_crypt_cbc(ctx, mode, AES_SHIM_BLOCK, iv, input, output);
}
