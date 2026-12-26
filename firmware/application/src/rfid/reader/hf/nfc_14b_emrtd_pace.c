/*
 * ICAO 9303 PACE-ECDH-GM-AES-CMAC-128 -- see nfc_14b_emrtd_pace.h for the
 * full design rationale (why this whole handshake lives in firmware,
 * unlike BAC's single challenge-dependent step; where every crypto
 * primitive below comes from and how it was validated before this was
 * written).
 *
 * APDU byte layout (MSE:Set AT's data objects, General Authenticate's
 * 7C/8X tag sequence, the CLA=0x10 "more commands follow" convention on
 * steps 1-3) matches PM3's own emrtd_mse_set_at()/emrtd_general_authenticate()
 * (cmdhfemrtd.c) exactly -- read directly from that source, not re-derived
 * from the spec text alone, same "learn from pm3" discipline as the rest
 * of this fork's eMRTD work.
 */
#include "nfc_14b_emrtd_pace.h"
#include "nfc_14b_4.h"
#include "nfcb_reader.h"
#include "nrf_drv_rng.h"
#include "nrf_delay.h"
#include <mbedtls/aes.h>
#include <aes_cmac.h> /* DESFIRE_DIR/src is already on INC_FOLDERS for ChameleonUltra builds */
#include <uECC.h>
#include <uECC_vli.h>
#include <string.h>
#define NRF_LOG_MODULE_NAME nfc14bpace
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

/* uECC's default RNG needs nrf_crypto initialised; use the RNG driver, which
 * returns only what its pool holds. */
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

/* ---------------------------------------------------------------------
 * SHA-1 (FIPS 180-4). Only used for PACE's KDF (ICAO 9303-11 9.7.1.1) --
 * this document's cipher suite is AES-128, which uses SHA-1 (SHA-256 is
 * only for AES-192/256 and is not implemented here, see the file header).
 * Self-contained, same project convention as mode_u2f.c's own SHA-256.
 * Validated in a standalone sandbox build against standard NIST SHA-1
 * test vectors (empty string, "abc", the two/multi-block vectors, and the
 * 1,000,000-repetition vector) and the ICAO 9303-11 Appendix G KDF vector,
 * before being written here.
 */
typedef struct { uint32_t s[5]; uint64_t n; uint8_t b[64]; uint8_t bl; } pace_sha1_ctx_t;

static uint32_t pace_rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static void pace_sha1_block(pace_sha1_ctx_t *c, const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | (uint32_t)p[i*4+3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = pace_rol(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    }

    uint32_t a = c->s[0], b = c->s[1], cc = c->s[2], d = c->s[3], e = c->s[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) { f = (b & cc) | ((~b) & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ cc ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDC; }
        else { f = b ^ cc ^ d; k = 0xCA62C1D6; }

        uint32_t temp = pace_rol(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = pace_rol(b, 30); b = a; a = temp;
    }
    c->s[0] += a; c->s[1] += b; c->s[2] += cc; c->s[3] += d; c->s[4] += e;
}

static void pace_sha1_init(pace_sha1_ctx_t *c) {
    c->s[0] = 0x67452301; c->s[1] = 0xEFCDAB89; c->s[2] = 0x98BADCFE;
    c->s[3] = 0x10325476; c->s[4] = 0xC3D2E1F0;
    c->n = 0; c->bl = 0;
}

static void pace_sha1_update(pace_sha1_ctx_t *c, const uint8_t *p, size_t n) {
    c->n += n;
    while (n--) {
        c->b[c->bl++] = *p++;
        if (c->bl == 64) { pace_sha1_block(c, c->b); c->bl = 0; }
    }
}

static void pace_sha1_final(pace_sha1_ctx_t *c, uint8_t out[20]) {
    uint64_t bits = c->n * 8;
    uint8_t pad = 0x80;
    pace_sha1_update(c, &pad, 1);
    uint8_t z = 0;
    while (c->bl != 56) pace_sha1_update(c, &z, 1);
    uint8_t L[8];
    for (int i = 0; i < 8; i++) L[i] = (uint8_t)(bits >> (56 - 8 * i));
    pace_sha1_update(c, L, 8);
    for (int i = 0; i < 5; i++) {
        out[i*4]   = (uint8_t)(c->s[i] >> 24);
        out[i*4+1] = (uint8_t)(c->s[i] >> 16);
        out[i*4+2] = (uint8_t)(c->s[i] >> 8);
        out[i*4+3] = (uint8_t)(c->s[i]);
    }
}

/* KDF (ICAO 9303-11 9.7.1.1), AES-128 case only: SHA-1(k || counter as
 * 4-byte big-endian), first 16 bytes. Caller-supplied k may be up to 32
 * bytes (the round-2 shared secret X coordinate). */
static void pace_kdf16(const uint8_t *k, size_t klen, uint32_t counter, uint8_t out16[16]) {
    uint8_t buf[32 + 4];
    memcpy(buf, k, klen);
    buf[klen]     = (uint8_t)(counter >> 24);
    buf[klen + 1] = (uint8_t)(counter >> 16);
    buf[klen + 2] = (uint8_t)(counter >> 8);
    buf[klen + 3] = (uint8_t)(counter);

    pace_sha1_ctx_t c;
    uint8_t digest[20];
    pace_sha1_init(&c);
    pace_sha1_update(&c, buf, klen + 4);
    pace_sha1_final(&c, digest);
    memcpy(out16, digest, 16);
}

/* ---------------------------------------------------------------------
 * Affine short-Weierstrass point addition, built only from uECC's own
 * exposed VLI modular-arithmetic primitives (uECC_vli.h, requires
 * uECC_ENABLE_VLI_API=1 -- see the Makefile). Deliberately does not
 * implement point doubling: see the file header and
 * NFCB_PACE_ERR_MAPPING_FAILED's doc comment for why P1==P2 is treated as
 * a protocol abort rather than a case to special-case here. Validated in
 * a standalone sandbox build against NIST P-256 points independently
 * computed via Python's `cryptography` library (including a full
 * both-sides-agree simulation of PACE's own Generic Mapping) before being
 * written here. */
/* uECC_MAX_WORDS is an internal sizing constant private to uECC.c (defined
 * in curve-specific.inc, which only uECC.c itself #includes) -- not part of
 * the public uECC.h/uECC_vli.h API, so it is not visible here. This file
 * only ever uses secp256r1 (NIST P-256, uECC_SUPPORTS_secp256r1=1 is the
 * only curve enabled for this build -- see the Makefile), a fixed 32-byte
 * curve, so its own word count is sized directly from that and from
 * uECC_word_t's own (public) size instead. */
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

/* ---------------------------------------------------------------------
 * Minimal BER-TLV helpers. Short-form length only (< 128) -- every value
 * this file ever encodes or expects is at most a 65-byte EC point, so the
 * long form never occurs; tlv_put defensively refuses a length >= 128
 * rather than silently mis-encoding one.
 */
static size_t tlv_put(uint8_t *out, size_t out_cap, uint8_t tag, const uint8_t *val, size_t vlen) {
    if (vlen >= 128 || 2 + vlen > out_cap) return 0;
    out[0] = tag;
    out[1] = (uint8_t)vlen;
    if (vlen) memcpy(&out[2], val, vlen);
    return 2 + vlen;
}

/* Finds `wanted` as a top-level tag inside buf[0..buflen) -- NOT inside an
 * outer 7C wrapper, caller strips that first. Short-form lengths only
 * (matches tlv_put above; a long-form length here means the document sent
 * something unexpected and this returns false, same as a parse failure). */
static bool tlv_find(const uint8_t *buf, size_t buflen, uint8_t wanted,
                     const uint8_t **out_val, size_t *out_len) {
    size_t pos = 0;
    while (pos + 2 <= buflen) {
        uint8_t tag = buf[pos];
        uint8_t len = buf[pos + 1];
        if (len >= 128 || pos + 2 + len > buflen) return false;
        if (tag == wanted) {
            *out_val = &buf[pos + 2];
            *out_len = len;
            return true;
        }
        pos += 2 + len;
    }
    return false;
}

/* Unwraps the outer 7C and finds `wanted` inside it, in one response
 * buffer that still has its trailing 2-byte SW (nfcb_tcl_apdu()'s own
 * convention, same as BAC's file) -- resp_len must already exclude
 * nothing, this strips the SW itself. */
static bool ga_response_get(const uint8_t *resp, size_t resp_len, uint8_t wanted,
                            const uint8_t **out_val, size_t *out_len) {
    if (resp_len < 2) return false;
    size_t data_len = resp_len - 2; /* drop SW */
    const uint8_t *outer_val;
    size_t outer_len;
    if (!tlv_find(resp, data_len, 0x7C, &outer_val, &outer_len)) return false;
    return tlv_find(outer_val, outer_len, wanted, out_val, out_len);
}

/* ---------------------------------------------------------------------
 * AES-128-CBC decrypt, zero IV (the encrypted nonce, ICAO 9303-11 4.4.3.1).
 * Same shim BAC's sibling file would use for AES; mbedtls_aes_crypt_cbc
 * updates its iv argument in place, so each call gets a fresh zeroed copy.
 */
static void pace_aes_cbc_decrypt(const uint8_t *key16, const uint8_t *in, size_t len, uint8_t *out) {
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_dec(&ctx, key16, 128);
    uint8_t iv[16] = { 0 };
    mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, len, iv, in, out);
    mbedtls_aes_free(&ctx);
}

/* Authentication token (ICAO 9303-11 4.4.3.4): T = CMAC-AES128(ks_mac,
 * 7F49 || 06<oidlen><oid> || 86<pubkeylen><pubkey>), truncated to 8 bytes.
 * Built on the existing, already-tested aes_cmac() from the DESFire
 * engine (full 16-byte CMAC; only the first 8 bytes are kept here, per
 * spec). */
static void pace_token(const uint8_t *ks_mac16, const uint8_t *oid, size_t oid_len,
                      const uint8_t *pubkey, size_t pubkey_len, uint8_t out8[8]) {
    uint8_t inner[2 + 20 + 2 + 65]; /* 06<len><oid up to 20> 86<len><point up to 65> */
    size_t ilen = 0;
    ilen += tlv_put(inner + ilen, sizeof(inner) - ilen, 0x06, oid, oid_len);
    ilen += tlv_put(inner + ilen, sizeof(inner) - ilen, 0x86, pubkey, pubkey_len);

    /* 0x7F49 is a two-byte tag (0x7F class-continuation, 0x49 number) --
     * tlv_put only writes a one-byte tag, so this one outer TLV is built
     * by hand instead. */
    uint8_t data[3 + sizeof(inner)];
    if (ilen >= 128 || 3 + ilen > sizeof(data)) {
        memset(out8, 0, 8);
        return;
    }
    data[0] = 0x7F;
    data[1] = 0x49;
    data[2] = (uint8_t)ilen;
    memcpy(&data[3], inner, ilen);
    size_t dlen = 3 + ilen;

    uint8_t cmac[16];
    uint8_t key_copy[16];
    memcpy(key_copy, ks_mac16, 16); /* aes_cmac()'s key argument is non-const */
    if (!aes_cmac(key_copy, 16, data, dlen, cmac)) {
        memset(out8, 0, 8); /* caller's comparison then simply fails closed */
        return;
    }
    memcpy(out8, cmac, 8);
}

/* ---------------------------------------------------------------------
 * Largest reply this file needs: GA steps 2/3, a 65-byte point wrapped as
 * 7C<len>8X<len><point> (69 bytes) + 2-byte SW = 71. 80 leaves slack. */
#define NFCB_PACE_RESP_BYTES 80u
/* Largest command: same shape outbound, CLA/INS/P1/P2/Lc(5) + 69 = 74. */
#define NFCB_PACE_CMD_BYTES 80u

static bool mse_set_at(const uint8_t *oid, size_t oid_len, uint8_t password_ref,
                       bool has_param, uint8_t param_id, nfcb_pace_outcome_t *out) {
    uint8_t data[6 + 32 + 3];
    size_t o = 0;
    o += tlv_put(data + o, sizeof(data) - o, 0x80, oid, oid_len);
    uint8_t pwd_ref_byte = password_ref;
    o += tlv_put(data + o, sizeof(data) - o, 0x83, &pwd_ref_byte, 1);
    if (has_param) {
        o += tlv_put(data + o, sizeof(data) - o, 0x84, &param_id, 1);
    }

    uint8_t cmd[5 + sizeof(data)];
    cmd[0] = 0x00; cmd[1] = 0x22; cmd[2] = 0xC1; cmd[3] = 0xA4; cmd[4] = (uint8_t)o;
    memcpy(&cmd[5], data, o);

    uint8_t resp[16];
    size_t resp_len = 0;
    if (!nfcb_tcl_apdu(cmd, 5 + o, resp, sizeof(resp), &resp_len) || resp_len < 2) {
        NRF_LOG_INFO("pace: MSE:Set AT transport failed");
        out->result = NFCB_PACE_ERR_MSE_SET_AT_TRANSPORT;
        return false;
    }
    memcpy(out->mse_set_at_sw, &resp[resp_len - 2], 2);
    if (out->mse_set_at_sw[0] != 0x90 || out->mse_set_at_sw[1] != 0x00) {
        NRF_LOG_INFO("pace: MSE:Set AT SW=%02x%02x", out->mse_set_at_sw[0], out->mse_set_at_sw[1]);
        out->result = NFCB_PACE_ERR_MSE_SET_AT_SW;
        return false;
    }
    return true;
}

/* Runs one General Authenticate step: wraps payload (if inner_tag != 0)
 * as 7C<len><inner_tag><len><payload>, or an empty 7C 00 if inner_tag==0
 * (step 1's nonce request). `more`=true sets CLA=0x10 (ISO7816-4 command
 * chaining -- an unrelated protocol layer from T=CL's own PCB chaining
 * bit, which nfcb_tcl_apdu() already handles transparently; see the file
 * header). Returns the step's expected response tag's value via
 * out_val/out_len (pointing into resp_buf, valid only until the next
 * call). */
static bool ga_step(const char *name, bool more, uint8_t inner_tag,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t expect_tag, uint8_t *resp_buf, size_t resp_cap,
                    const uint8_t **out_val, size_t *out_len, uint8_t sw_out[2]) {
    uint8_t inner[2 + 65];
    size_t ilen = inner_tag ? tlv_put(inner, sizeof(inner), inner_tag, payload, payload_len) : 0;

    uint8_t data[2 + sizeof(inner)];
    data[0] = 0x7C;
    data[1] = (uint8_t)ilen;
    if (ilen) memcpy(&data[2], inner, ilen);
    size_t dlen = 2 + ilen;

    /* +1 for the trailing Le -- this is a case-4 APDU (Lc, data, AND Le):
     * every GA step returns data, so Le must be present. Confirmed on
     * hardware 2026-12-25: omitting Le (case 3, Lc+data only) made the
     * card answer step 1 with SW=6C14 ("wrong Le, resend with Le=0x14")
     * instead of the nonce -- ISO 7816-4 case 3 declares no response data
     * at all, so a card that has data to return must reject it rather
     * than send it unsolicited. Le=0x00 (wildcard, "up to 256 bytes") is
     * sent rather than echoing SW2 from a 6Cxx, since the card tells us
     * the exact expected length up front this way and a single round
     * trip suffices. */
    uint8_t cmd[5 + sizeof(data) + 1];
    cmd[0] = more ? 0x10 : 0x00;
    cmd[1] = 0x86; /* EMRTD_INS_GENERAL_AUTHENTICATE */
    cmd[2] = 0x00;
    cmd[3] = 0x00;
    cmd[4] = (uint8_t)dlen;
    memcpy(&cmd[5], data, dlen);
    cmd[5 + dlen] = 0x00; /* Le */

    size_t resp_len = 0;
    if (!nfcb_tcl_apdu(cmd, 5 + dlen + 1, resp_buf, resp_cap, &resp_len) || resp_len < 2) {
        NRF_LOG_INFO("pace: %s transport failed", name);
        return false;
    }
    memcpy(sw_out, &resp_buf[resp_len - 2], 2);
    if (sw_out[0] != 0x90 || sw_out[1] != 0x00) {
        NRF_LOG_INFO("pace: %s SW=%02x%02x", name, sw_out[0], sw_out[1]);
        return false;
    }
    if (!ga_response_get(resp_buf, resp_len, expect_tag, out_val, out_len)) {
        NRF_LOG_INFO("pace: %s response missing tag %02x", name, expect_tag);
        return false;
    }
    return true;
}

bool nfcb_emrtd_pace(const uint8_t *kpi16, const uint8_t *oid, size_t oid_len,
        uint8_t password_ref, bool has_param, uint8_t param_id,
        nfcb_pace_outcome_t *out) {
    memset(out, 0, sizeof(*out));
    uECC_Curve curve = uECC_secp256r1();
    uECC_set_rng(pace_rng);

    if (!mse_set_at(oid, oid_len, password_ref, has_param, param_id, out)) {
        return false; /* result already set by mse_set_at() */
    }

    uint8_t resp[NFCB_PACE_RESP_BYTES];
    const uint8_t *val;
    size_t vlen;

    /* Step 1: encrypted nonce (empty 7C request, tag 0x80 in the reply). */
    if (!ga_step("GA step 1 (nonce)", true, 0x00, NULL, 0, 0x80,
                resp, sizeof(resp), &val, &vlen, out->ga_sw[0])) {
        out->result = (out->ga_sw[0][0] == 0 && out->ga_sw[0][1] == 0)
                ? NFCB_PACE_ERR_GA1_TRANSPORT : NFCB_PACE_ERR_GA1_SW;
        return false;
    }
    uint8_t z[16];
    size_t zlen = vlen;
    if (zlen != 16 || zlen > sizeof(z)) {
        NRF_LOG_INFO("pace: step 1 nonce length %u unexpected", (unsigned)zlen);
        out->result = NFCB_PACE_ERR_GA1_SW;
        return false;
    }
    memcpy(z, val, zlen);
    uint8_t s[16];
    pace_aes_cbc_decrypt(kpi16, z, zlen, s);

    /* Step 2: mapping keypair over the standard generator, send our
     * public key, read the card's; H = priv1 * PK.Map.IC, G' = [s]G + H. */
    uint8_t priv1[32], pub1[64];
    if (!uECC_make_key(pub1, priv1, curve)) {
        NRF_LOG_INFO("pace: step 2 mapping keygen failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }
    uint8_t pub1_point[65];
    pub1_point[0] = 0x04;
    memcpy(&pub1_point[1], pub1, 64);

    if (!ga_step("GA step 2 (map nonce)", true, 0x81, pub1_point, sizeof(pub1_point), 0x82,
                resp, sizeof(resp), &val, &vlen, out->ga_sw[1])) {
        out->result = (out->ga_sw[1][0] == 0 && out->ga_sw[1][1] == 0)
                ? NFCB_PACE_ERR_GA2_TRANSPORT : NFCB_PACE_ERR_GA2_SW;
        return false;
    }
    if (vlen != 65 || val[0] != 0x04) {
        NRF_LOG_INFO("pace: step 2 PK.Map.IC malformed (len=%u)", (unsigned)vlen);
        out->result = NFCB_PACE_ERR_GA2_SW;
        return false;
    }
    uint8_t pk_map_ic[64];
    memcpy(pk_map_ic, &val[1], 64);

    uint8_t h_full[64];
    if (!uECC_shared_secret_full(pk_map_ic, priv1, h_full, curve)) {
        NRF_LOG_INFO("pace: step 2 H=priv1*PK.Map.IC failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }
    uint8_t sg[64];
    uint8_t s_scalar[PACE_CURVE_BYTES] = { 0 }; /* uECC reads 32 bytes, s is 16 */
    memcpy(&s_scalar[PACE_CURVE_BYTES - sizeof(s)], s, sizeof(s));
    if (!uECC_compute_public_key(s_scalar, sg, curve)) {
        NRF_LOG_INFO("pace: step 2 s*G failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }
    uint8_t mapped[64];
    if (!pace_point_add(sg, sg + 32, h_full, h_full + 32, mapped, mapped + 32, curve)) {
        NRF_LOG_INFO("pace: step 2 G'=[s]G+H failed (equal points?)");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }

    /* Step 3: agreement keypair over the mapped generator G'; send our
     * public key, read the card's; shared = X of priv2 * PK.DH.IC.
     *
     * uECC has no "keygen over an arbitrary base point" entry point of its
     * own (uECC_make_key always uses the fixed standard generator G, not
     * G') -- but it IS the right place to get a properly-generated random
     * scalar mod the curve order from. So priv2 is drawn from an ordinary
     * uECC_make_key() call and its accompanying public key (over G) is
     * discarded unused; the actual public key this protocol needs, priv2
     * * G', is then computed with uECC_shared_secret_full() against the
     * mapped generator, the same way step 2 used it for H. */
    uint8_t priv2[32], throwaway_pub[64];
    if (!uECC_make_key(throwaway_pub, priv2, curve)) {
        NRF_LOG_INFO("pace: step 3 round-2 keygen failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }
    uint8_t pub2_full[64];
    if (!uECC_shared_secret_full(mapped, priv2, pub2_full, curve)) {
        NRF_LOG_INFO("pace: step 3 PK.DH.IFD=priv2*G' failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }
    uint8_t pub2_point[65];
    pub2_point[0] = 0x04;
    memcpy(&pub2_point[1], pub2_full, 64);

    if (!ga_step("GA step 3 (key agreement)", true, 0x83, pub2_point, sizeof(pub2_point), 0x84,
                resp, sizeof(resp), &val, &vlen, out->ga_sw[2])) {
        out->result = (out->ga_sw[2][0] == 0 && out->ga_sw[2][1] == 0)
                ? NFCB_PACE_ERR_GA3_TRANSPORT : NFCB_PACE_ERR_GA3_SW;
        return false;
    }
    if (vlen != 65 || val[0] != 0x04) {
        NRF_LOG_INFO("pace: step 3 PK.DH.IC malformed (len=%u)", (unsigned)vlen);
        out->result = NFCB_PACE_ERR_GA3_SW;
        return false;
    }
    uint8_t pk_dh_ic_point[65];
    memcpy(pk_dh_ic_point, val, 65);

    /* ICAO 9303-11 4.4.3.3: the two round-2 ephemeral public keys must
     * differ -- a document echoing ours back is a protocol violation,
     * not something to silently proceed past. */
    if (memcmp(pk_dh_ic_point, pub2_point, 65) == 0) {
        NRF_LOG_INFO("pace: step 3 document echoed our own PK.DH.IFD back");
        out->result = NFCB_PACE_ERR_EPHEMERAL_KEYS_EQUAL;
        return false;
    }

    uint8_t shared_x[32];
    if (!uECC_shared_secret(&pk_dh_ic_point[1], priv2, shared_x, curve)) {
        NRF_LOG_INFO("pace: step 3 shared secret failed");
        out->result = NFCB_PACE_ERR_SHARED_SECRET_FAILED;
        return false;
    }

    uint8_t ks_enc[16], ks_mac[16];
    pace_kdf16(shared_x, sizeof(shared_x), 1, ks_enc);
    pace_kdf16(shared_x, sizeof(shared_x), 2, ks_mac);

    /* Step 4: mutual authentication tokens. T_IFD (ours, sent to the
     * document) is computed over the DOCUMENT's PK.DH.IC; the expected
     * T_IC (the document's, verified here) is computed over OUR OWN
     * PK.DH.IFD -- each side's token authenticates the OTHER side's
     * round-2 ephemeral public key. Verified against the ICAO 9303-11
     * Appendix G worked example (which token uses which key) before this
     * was written, not assumed from the spec text alone. */
    uint8_t t_ifd[8];
    pace_token(ks_mac, oid, oid_len, pk_dh_ic_point, sizeof(pk_dh_ic_point), t_ifd);

    if (!ga_step("GA step 4 (mutual auth)", false, 0x85, t_ifd, sizeof(t_ifd), 0x86,
                resp, sizeof(resp), &val, &vlen, out->ga_sw[3])) {
        out->result = (out->ga_sw[3][0] == 0 && out->ga_sw[3][1] == 0)
                ? NFCB_PACE_ERR_GA4_TRANSPORT : NFCB_PACE_ERR_GA4_SW;
        return false;
    }
    if (vlen != 8) {
        NRF_LOG_INFO("pace: step 4 T_IC length %u unexpected", (unsigned)vlen);
        out->result = NFCB_PACE_ERR_GA4_SW;
        return false;
    }

    uint8_t t_ic_expected[8];
    pace_token(ks_mac, oid, oid_len, pub2_point, sizeof(pub2_point), t_ic_expected);
    if (memcmp(val, t_ic_expected, 8) != 0) {
        NRF_LOG_INFO("pace: step 4 T_IC mismatch -- wrong password, most likely");
        out->result = NFCB_PACE_ERR_TOKEN_MISMATCH;
        return false;
    }

    memcpy(out->ks_enc, ks_enc, 16);
    memcpy(out->ks_mac, ks_mac, 16);
    out->result = NFCB_PACE_OK;
    return true;
}

bool nfcb_emrtd_pace_probe_ga1(const uint8_t *oid, size_t oid_len,
        uint8_t password_ref, bool has_param, uint8_t param_id,
        unsigned skip_us, uint8_t mse_sw[2], uint8_t *out_chunks, unsigned *out_chunk_us) {
    nfcb_pace_outcome_t tmp;
    if (!mse_set_at(oid, oid_len, password_ref, has_param, param_id, &tmp)) {
        memcpy(mse_sw, tmp.mse_set_at_sw, 2);
        return false;
    }
    memcpy(mse_sw, tmp.mse_set_at_sw, 2);

    /* GA step 1's exact bytes (see the ga_step() call for it above): CLA
     * 0x10 (chaining -- matches every non-final GA step, confirmed against
     * PM3's own emrtd_general_authenticate(), 2026-12-25), INS 0x86, empty
     * 7C 00 dynamic auth data, Le 0x00. Built by hand since this bypasses
     * ga_step()/nfcb_tcl_apdu() entirely for a raw, undecoded capture. */
    uint8_t apdu[] = {0x10, 0x86, 0x00, 0x00, 0x02, 0x7C, 0x00, 0x00};
    uint8_t tx[1 + sizeof(apdu)];
    tx[0] = nfcb_tcl_next_pcb();
    memcpy(&tx[1], apdu, sizeof(apdu));
    return nfcb_pcd_probe_timing(tx, sizeof(tx), skip_us, out_chunks, out_chunk_us);
}
