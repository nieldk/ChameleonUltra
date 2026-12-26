/* See nfc_emrtd_ec.h. */
#include "nfc_emrtd_ec.h"
#include "nrf_drv_rng.h"
#include "nrf_delay.h"
#include <uECC.h>
#include <uECC_vli.h>
#include <tiny_crypto/ec.h>
#include <string.h>

/* RNG driver directly: uECC's default needs nrf_crypto initialised. */
static int pace_rng(uint8_t *dest, unsigned size) {
    for (unsigned spin = 0; size && spin < 2000; spin++) {
        uint8_t n = 0;
        nrf_drv_rng_bytes_available(&n);
        if (!n) {
            nrf_delay_us(50);
            continue;
        }
        if (n > size) n = (uint8_t)size;
        if (nrf_drv_rng_rand(dest, n) != NRF_SUCCESS) return 0;
        dest += n;
        size -= n;
    }
    return size == 0;
}

/* P-256: affine point addition on uECC's VLI primitives. No doubling; equal
 * inputs fail. */
#define PACE_CURVE_BYTES 32u
#define PACE_CURVE_WORDS (PACE_CURVE_BYTES / sizeof(uECC_word_t))

static bool pace_point_add(const uint8_t *x1, const uint8_t *y1,
                           const uint8_t *x2, const uint8_t *y2,
                           uint8_t *x3, uint8_t *y3, uECC_Curve curve) {
    wordcount_t num_words = (wordcount_t)uECC_curve_num_words(curve);
    int num_bytes = (int)uECC_curve_num_bytes(curve);
    const uECC_word_t *p = uECC_curve_p(curve);

    uECC_word_t X1[PACE_CURVE_WORDS], Y1[PACE_CURVE_WORDS];
    uECC_word_t X2[PACE_CURVE_WORDS], Y2[PACE_CURVE_WORDS];
    uECC_word_t lambda[PACE_CURVE_WORDS], tmp[PACE_CURVE_WORDS];
    uECC_word_t X3[PACE_CURVE_WORDS], Y3[PACE_CURVE_WORDS];

    uECC_vli_bytesToNative(X1, x1, num_bytes);
    uECC_vli_bytesToNative(Y1, y1, num_bytes);
    uECC_vli_bytesToNative(X2, x2, num_bytes);
    uECC_vli_bytesToNative(Y2, y2, num_bytes);

    if (uECC_vli_equal(X1, X2, num_words) && uECC_vli_equal(Y1, Y2, num_words)) {
        return false; /* would need a doubling formula -- caller aborts */
    }

    uECC_vli_modSub(lambda, Y2, Y1, p, num_words);
    uECC_vli_modSub(tmp, X2, X1, p, num_words);
    uECC_vli_modInv(tmp, tmp, p, num_words);
    uECC_vli_modMult_fast(lambda, lambda, tmp, curve);

    uECC_vli_modSquare_fast(X3, lambda, curve);
    uECC_vli_modSub(X3, X3, X1, p, num_words);
    uECC_vli_modSub(X3, X3, X2, p, num_words);

    uECC_vli_modSub(tmp, X1, X3, p, num_words);
    uECC_vli_modMult_fast(Y3, lambda, tmp, curve);
    uECC_vli_modSub(Y3, Y3, Y1, p, num_words);

    uECC_vli_nativeToBytes(x3, num_bytes, X3);
    uECC_vli_nativeToBytes(y3, num_bytes, Y3);
    return true;
}

/* ------------------------------------------------------------------ */

static TC_EC_workspace m_ws;

static bool tc_curve(uint8_t param_id, TC_EC_curve *curve) {
    switch (param_id) {
        case 13: *curve = TC_EC_BRAINPOOL_P256; return true;
        case 15: *curve = TC_EC_P384; return true;
        case 16: *curve = TC_EC_BRAINPOOL_P384; return true;
        default: return false;
    }
}

size_t emrtd_ec_bytes(uint8_t param_id) {
    switch (param_id) {
        case 12: case 13: return 32;
        case 15: case 16: return 48;
        default: return 0;
    }
}

bool emrtd_ec_scalar(uint8_t param_id, uint8_t *scalar) {
    size_t n = emrtd_ec_bytes(param_id);
    if (n == 0) return false;
    /* One byte short of the order, so always in range. */
    scalar[0] = 0;
    return pace_rng(&scalar[1], n - 1) != 0;
}

/* brainpoolP256r1 order; a 32-byte PACE nonce can exceed it. */
static const uint8_t BP256_N[32] = {
    0xA9, 0xFB, 0x57, 0xDB, 0xA1, 0xEE, 0xA9, 0xBC, 0x3E, 0x66, 0x0A, 0x90, 0x9D, 0x83, 0x8D, 0x71,
    0x8C, 0x39, 0x7A, 0xA3, 0xB5, 0x61, 0xA6, 0xF7, 0x90, 0x1E, 0x0E, 0x82, 0x97, 0x48, 0x56, 0xA7,
};

bool emrtd_ec_mul(uint8_t param_id, const uint8_t *scalar, const uint8_t *base, uint8_t *out) {
    size_t n = emrtd_ec_bytes(param_id);
    if (n == 0) return false;
    if (param_id == 12) {
        uECC_Curve curve = uECC_secp256r1();
        uECC_set_rng(pace_rng);
        out[0] = 0x04;
        if (base == NULL) return uECC_compute_public_key(scalar, &out[1], curve);
        return base[0] == 0x04 && uECC_valid_public_key(&base[1], curve)
               && uECC_shared_secret_full(&base[1], scalar, &out[1], curve);
    }

    TC_EC_curve curve;
    if (!tc_curve(param_id, &curve)) return false;
    uint8_t k[EMRTD_EC_MAX_BYTES];
    memcpy(k, scalar, n);
    if (param_id == 13 && memcmp(k, BP256_N, n) >= 0) {
        int borrow = 0;
        for (int i = (int)n - 1; i >= 0; i--) {
            int v = (int)k[i] - BP256_N[i] - borrow;
            borrow = v < 0;
            k[i] = (uint8_t)v;
        }
    }
    TC_work_budget work = { .remaining = UINT32_MAX };
    TC_bytes d = { k, n };
    TC_buffer o = { out, 1 + 2 * n };
    TC_EC_result r;
    if (base == NULL) {
        r = TC_EC_public_key(curve, d, o, &m_ws, &work);
    } else {
        TC_bytes p = { base, 1 + 2 * n };
        r = TC_EC_point_multiply(curve, d, p, o, &m_ws, &work);
    }
    memset(k, 0, sizeof(k));
    return r == TC_EC_OK;
}

bool emrtd_ec_add(uint8_t param_id, const uint8_t *a, const uint8_t *b, uint8_t *out) {
    size_t n = emrtd_ec_bytes(param_id);
    if (n == 0) return false;
    if (param_id == 12) {
        out[0] = 0x04;
        return pace_point_add(&a[1], &a[33], &b[1], &b[33], &out[1], &out[33], uECC_secp256r1());
    }
    TC_EC_curve curve;
    if (!tc_curve(param_id, &curve)) return false;
    TC_work_budget work = { .remaining = UINT32_MAX };
    TC_bytes x = { a, 1 + 2 * n };
    TC_bytes y = { b, 1 + 2 * n };
    TC_buffer o = { out, 1 + 2 * n };
    return TC_EC_point_add(curve, x, y, o, &m_ws, &work) == TC_EC_OK;
}
