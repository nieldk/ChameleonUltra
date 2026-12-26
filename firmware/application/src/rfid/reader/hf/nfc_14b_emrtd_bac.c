/*
 * ICAO 9303 Basic Access Control, challenge-dependent half -- see
 * nfc_14b_emrtd_bac.h for why this (and only this) piece of BAC lives in
 * firmware rather than cli_hf_14b_emrtd.py alongside the rest of it.
 *
 * APDU bytes (SELECT AID, GET CHALLENGE) are the exact ones already
 * proven on hardware this session from Python via hf14b_4_reader_apdu()
 * -- not re-derived here.
 */
#include "nfc_14b_emrtd_bac.h"
#include "nfc_14b_4.h"
#include "emrtd_link.h"
#include <mbedtls/des.h>
#include <string.h>
#define NRF_LOG_MODULE_NAME nfc14bbac
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

static const uint8_t SELECT_AID_MRTD[] = {
    0x00, 0xA4, 0x04, 0x0C, 0x07, 0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01
};
static const uint8_t GET_CHALLENGE[] = { 0x00, 0x84, 0x00, 0x00, 0x08 };

/* Largest reply this file needs to reassemble: EXTERNAL AUTHENTICATE's
 * 32-byte E.ICC + 8-byte M.ICC + 2-byte SW = 42. 48 leaves slack. */
#define NFCB_BAC_RESP_BYTES 48u

/* Largest input this file ever MACs (E.IFD/E.ICC, 32 bytes) plus ISO/IEC
 * 9797-1 padding method 2's worst case (a full extra 8-byte block when
 * len is already a multiple of 8, see below) -- 40. Raise this if a
 * future caller needs to MAC something longer. */
#define NFCB_BAC_MAC_MAX_PADDED 40u

/* ISO/IEC 9797-1 MAC algorithm 3, zero IV, padding method 2, 8-byte MAC
 * (ICAO 9303-11 4.3.3.2) -- single-DES CBC-MAC with k0 over every padded
 * block, then one decrypt-with-k1/encrypt-with-k0 pass on the final
 * chaining value. key16 = k0 (bytes 0-7) || k1 (bytes 8-15).
 *
 * Padding method 2 ALWAYS appends at least the 0x80 marker byte, then
 * zero-pads to the next 8-byte boundary -- even when len is already a
 * multiple of 8, which is the case for every call here (len=32): that
 * still means one entire extra all-but-one-zero block gets MACed, not
 * zero extra blocks. An earlier version of this function skipped padding
 * on the (wrong) assumption that an already-block-aligned input needed
 * none, which silently produced a MAC over the wrong number of blocks --
 * caught by checking the result against the ICAO 9303 Part 11 Appendix D
 * worked example (M.IFD=5F1448EEA8AD90A7) rather than trusting the
 * untested code. */
static void retail_mac_8(const uint8_t *key16, const uint8_t *data, size_t len, uint8_t out[8]) {
    uint8_t padded[NFCB_BAC_MAC_MAX_PADDED];
    if (len + 1 > NFCB_BAC_MAC_MAX_PADDED) {
        NRF_LOG_INFO("bac: retail_mac_8 len=%u exceeds padded buffer", (unsigned)len);
        memset(out, 0, 8);
        return;
    }
    size_t padded_len = len + 1;
    while (padded_len % 8 != 0) padded_len++;
    memcpy(padded, data, len);
    padded[len] = 0x80;
    memset(padded + len + 1, 0, padded_len - len - 1);

    mbedtls_des_context k0ctx, k1ctx;
    mbedtls_des_init(&k0ctx);
    mbedtls_des_init(&k1ctx);
    mbedtls_des_setkey_enc(&k0ctx, key16);
    mbedtls_des_setkey_dec(&k1ctx, key16 + 8);

    uint8_t h[8] = { 0 };
    for (size_t i = 0; i < padded_len; i += 8) {
        uint8_t block[8];
        for (unsigned b = 0; b < 8; b++) block[b] = (uint8_t)(h[b] ^ padded[i + b]);
        mbedtls_des_crypt_ecb(&k0ctx, block, h);
    }
    uint8_t d[8];
    mbedtls_des_crypt_ecb(&k1ctx, h, d);   /* k1ctx is decrypt-keyed */
    mbedtls_des_crypt_ecb(&k0ctx, d, out);

    mbedtls_des_free(&k0ctx);
    mbedtls_des_free(&k1ctx);
}

bool nfcb_emrtd_bac(const uint8_t *kenc16, const uint8_t *kmac16,
        const uint8_t *rnd_ifd8, const uint8_t *k_ifd16,
        nfcb_bac_outcome_t *out) {
    memset(out, 0, sizeof(*out));

    uint8_t resp[NFCB_BAC_RESP_BYTES];
    size_t resp_len = 0;

    if (!emrtd_link_apdu(SELECT_AID_MRTD, sizeof(SELECT_AID_MRTD), resp, sizeof(resp), &resp_len)
            || resp_len < 2) {
        NRF_LOG_INFO("bac: SELECT AID transport failed");
        out->result = NFCB_BAC_ERR_SELECT_AID_TRANSPORT;
        return false;
    }
    memcpy(out->select_aid_sw, &resp[resp_len - 2], 2);
    if (out->select_aid_sw[0] != 0x90 || out->select_aid_sw[1] != 0x00) {
        NRF_LOG_INFO("bac: SELECT AID SW=%02x%02x", out->select_aid_sw[0], out->select_aid_sw[1]);
        out->result = NFCB_BAC_ERR_SELECT_AID_SW;
        return false;
    }

    if (!emrtd_link_apdu(GET_CHALLENGE, sizeof(GET_CHALLENGE), resp, sizeof(resp), &resp_len)) {
        NRF_LOG_INFO("bac: GET CHALLENGE transport failed");
        out->result = NFCB_BAC_ERR_GET_CHALLENGE_TRANSPORT;
        return false;
    }
    if (resp_len >= 2) memcpy(out->get_challenge_sw, &resp[resp_len - 2], 2);
    if (resp_len != 10 || out->get_challenge_sw[0] != 0x90 || out->get_challenge_sw[1] != 0x00) {
        NRF_LOG_INFO("bac: GET CHALLENGE len=%u SW=%02x%02x", (unsigned)resp_len,
                      out->get_challenge_sw[0], out->get_challenge_sw[1]);
        out->result = NFCB_BAC_ERR_GET_CHALLENGE_SW;
        return false;
    }
    memcpy(out->rnd_ic, resp, 8);

    /* S = RND.IFD || RND.IC || K.IFD (8+8+16 = 32 bytes), E.IFD = 3DES-CBC
     * encrypt with Kenc, zero IV; M.IFD = retail MAC of E.IFD with Kmac
     * (ICAO 9303-11 4.3.1/4.3.3). */
    uint8_t s[32];
    memcpy(s, rnd_ifd8, 8);
    memcpy(s + 8, out->rnd_ic, 8);
    memcpy(s + 16, k_ifd16, 16);

    uint8_t iv[8] = { 0 };
    mbedtls_des3_context enc_ctx;
    mbedtls_des3_init(&enc_ctx);
    mbedtls_des3_set2key_enc(&enc_ctx, kenc16);
    uint8_t e_ifd[32];
    mbedtls_des3_crypt_cbc(&enc_ctx, MBEDTLS_DES_ENCRYPT, sizeof(s), iv, s, e_ifd);
    mbedtls_des3_free(&enc_ctx);

    uint8_t m_ifd[8];
    retail_mac_8(kmac16, e_ifd, sizeof(e_ifd), m_ifd);

    /* EXTERNAL AUTHENTICATE: CLA INS P1 P2 Lc=40 E.IFD(32) M.IFD(8) Le=40
     * -- explicit Le (not 0x00), matching the one other place this
     * fork/pm3 both send a card-auth command with a known exact reply
     * length (GET CHALLENGE's own Le=8 above). */
    uint8_t cmd[5 + 40 + 1];
    cmd[0] = 0x00; cmd[1] = 0x82; cmd[2] = 0x00; cmd[3] = 0x00; cmd[4] = 40;
    memcpy(&cmd[5], e_ifd, 32);
    memcpy(&cmd[5 + 32], m_ifd, 8);
    cmd[5 + 40] = 40;

    if (!emrtd_link_apdu(cmd, sizeof(cmd), resp, sizeof(resp), &resp_len)) {
        NRF_LOG_INFO("bac: EXTERNAL AUTHENTICATE transport failed");
        out->result = NFCB_BAC_ERR_EXT_AUTH_TRANSPORT;
        return false;
    }
    if (resp_len >= 2) memcpy(out->ext_auth_sw, &resp[resp_len - 2], 2);
    if (resp_len != 42 || out->ext_auth_sw[0] != 0x90 || out->ext_auth_sw[1] != 0x00) {
        NRF_LOG_INFO("bac: EXTERNAL AUTHENTICATE len=%u SW=%02x%02x", (unsigned)resp_len,
                      out->ext_auth_sw[0], out->ext_auth_sw[1]);
        out->result = NFCB_BAC_ERR_EXT_AUTH_SW;
        return false;
    }

    /* Verify M.ICC against the received E.ICC with Kmac BEFORE decrypting
     * anything (ICAO 9303-11 4.3.1 step 7) -- pm3's own reference
     * (emrtd_do_bac(), cmdhfemrtd.c) skips this and decrypts unconditionally,
     * trusting SW=9000 alone; a corrupted or malicious reply could still
     * decrypt to something that happens to pass the RND.IFD echo check
     * below by chance, so check the MAC first rather than loosen the one
     * real integrity check this exchange has. */
    uint8_t m_icc_calc[8];
    retail_mac_8(kmac16, resp, 32, m_icc_calc);
    if (memcmp(m_icc_calc, &resp[32], 8) != 0) {
        NRF_LOG_INFO("bac: M.ICC mismatch");
        out->result = NFCB_BAC_ERR_EXT_AUTH_MAC;
        return false;
    }

    /* Decrypt R.ICC = RND.IC || RND.IFD || K.ICC; verify the echoed
     * RND.IFD (bytes 8-15) before trusting K.ICC at all -- a card that
     * decrypts to garbage (wrong keys, desync) could still have answered
     * SW=9000 with unrelated bytes. */
    uint8_t dec[32];
    mbedtls_des3_context dec_ctx;
    mbedtls_des3_init(&dec_ctx);
    mbedtls_des3_set2key_dec(&dec_ctx, kenc16);
    uint8_t iv2[8] = { 0 };
    mbedtls_des3_crypt_cbc(&dec_ctx, MBEDTLS_DES_DECRYPT, 32, iv2, resp, dec);
    mbedtls_des3_free(&dec_ctx);

    if (memcmp(dec + 8, rnd_ifd8, 8) != 0) {
        NRF_LOG_INFO("bac: RND.IFD echo mismatch");
        out->result = NFCB_BAC_ERR_RND_IFD_MISMATCH;
        return false;
    }

    memcpy(out->k_icc, dec + 16, 16);
    out->result = NFCB_BAC_OK;
    return true;
}
