/*
 * ICAO 9303 PACE-ECDH-GM-AES-CMAC -- see nfc_14b_emrtd_pace.h for the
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
#include "emrtd_link.h"
#include "nfcb_reader.h"
#include "nfc_emrtd_ec.h"
#include <ocrypto_aes_cbc.h>
#include <ocrypto_aes_cmac.h>
#include <ocrypto_sha1.h>
#include <ocrypto_sha256.h>
#include <string.h>
#define NRF_LOG_MODULE_NAME nfc14bpace
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

/* KDF (ICAO 9303-11 9.7.1.1): H(k || 32-bit counter) truncated to the AES key
 * size; SHA-1 for AES-128, SHA-256 for AES-192/256. */
static void pace_kdf(const uint8_t *k, size_t klen, uint32_t counter,
                     uint8_t *out, size_t keylen) {
    uint8_t buf[EMRTD_EC_MAX_BYTES + 4];
    memcpy(buf, k, klen);
    buf[klen]     = (uint8_t)(counter >> 24);
    buf[klen + 1] = (uint8_t)(counter >> 16);
    buf[klen + 2] = (uint8_t)(counter >> 8);
    buf[klen + 3] = (uint8_t)(counter);

    uint8_t digest[32];
    if (keylen == 16) {
        ocrypto_sha1(digest, buf, klen + 4);
    } else {
        ocrypto_sha256(digest, buf, klen + 4);
    }
    memcpy(out, digest, keylen);
}

size_t nfcb_pace_key_len(const uint8_t *oid, size_t oid_len) {
    /* id-PACE-ECDH-GM-AES-CBC-CMAC-{128,192,256} */
    static const uint8_t prefix[9] = {0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02};
    if (oid_len != 10 || memcmp(oid, prefix, sizeof(prefix)) != 0) return 0;
    switch (oid[9]) {
        case 2: return 16;
        case 3: return 24;
        case 4: return 32;
        default: return 0;
    }
}

/* ---------------------------------------------------------------------
 * Minimal BER-TLV helpers. Short-form length only (< 128) -- every value
 * this file ever encodes or expects is at most a 97-byte EC point, so the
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
 * buffer that still has its trailing 2-byte SW (emrtd_link_apdu()'s own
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

/* Authentication token (ICAO 9303-11 4.4.3.4): AES-CMAC(ks_mac,
 * 7F49 || 06<len><oid> || 86<len><point>), first 8 bytes. */
static void pace_token(const uint8_t *ks_mac, size_t keylen, const uint8_t *oid, size_t oid_len,
                       const uint8_t *pubkey, size_t pubkey_len, uint8_t out8[8]) {
    uint8_t data[3 + 2 + 20 + 2 + EMRTD_EC_MAX_POINT];
    size_t o = 3;
    o += tlv_put(data + o, sizeof(data) - o, 0x06, oid, oid_len);
    o += tlv_put(data + o, sizeof(data) - o, 0x86, pubkey, pubkey_len);
    data[0] = 0x7F;
    data[1] = 0x49;
    data[2] = (uint8_t)(o - 3);
    ocrypto_aes_cmac_authenticate(out8, 8, data, o, ks_mac, keylen);
}

/* ---------------------------------------------------------------------
 * Largest reply: GA steps 2/3, 7C<len>8X<len><97-byte point> + SW = 103.
 * Largest command: the same plus header, Lc and Le = 107. */
#define NFCB_PACE_RESP_BYTES 112u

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
    if (!emrtd_link_apdu(cmd, 5 + o, resp, sizeof(resp), &resp_len) || resp_len < 2) {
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
 * bit, which emrtd_link_apdu() already handles transparently; see the file
 * header). Returns the step's expected response tag's value via
 * out_val/out_len (pointing into resp_buf, valid only until the next
 * call). */
static bool ga_step(const char *name, bool more, uint8_t inner_tag,
                    const uint8_t *payload, size_t payload_len,
                    uint8_t expect_tag, uint8_t *resp_buf, size_t resp_cap,
                    const uint8_t **out_val, size_t *out_len, uint8_t sw_out[2]) {
    uint8_t inner[2 + EMRTD_EC_MAX_POINT];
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
    if (!emrtd_link_apdu(cmd, 5 + dlen + 1, resp_buf, resp_cap, &resp_len) || resp_len < 2) {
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

bool nfcb_emrtd_pace(const uint8_t *kpi, const uint8_t *oid, size_t oid_len,
        uint8_t password_ref, bool has_param, uint8_t param_id,
        nfcb_pace_outcome_t *out) {
    memset(out, 0, sizeof(*out));
    size_t keylen = nfcb_pace_key_len(oid, oid_len);
    uint8_t curve = has_param ? param_id : 12;
    size_t n = emrtd_ec_bytes(curve);
    if (keylen == 0 || n == 0) {
        out->result = NFCB_PACE_ERR_UNSUPPORTED;
        return false;
    }
    size_t plen = 1 + 2 * n;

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
    size_t zlen = vlen;
    if ((zlen != 16 && zlen != 32) || zlen > n) {
        NRF_LOG_INFO("pace: step 1 nonce length %u unexpected", (unsigned)zlen);
        out->result = NFCB_PACE_ERR_GA1_SW;
        return false;
    }
    /* s is the nonce as an integer, left-padded to the scalar size. */
    uint8_t s[EMRTD_EC_MAX_BYTES] = { 0 };
    static const uint8_t zero_iv[16] = { 0 };
    ocrypto_aes_cbc_decrypt(&s[n - zlen], val, zlen, kpi, keylen, zero_iv);

    /* Step 2: H = priv1 * PK.Map.IC, G' = [s]G + H. */
    uint8_t priv[EMRTD_EC_MAX_BYTES];
    uint8_t pub[EMRTD_EC_MAX_POINT];
    if (!emrtd_ec_scalar(curve, priv) || !emrtd_ec_mul(curve, priv, NULL, pub)) {
        NRF_LOG_INFO("pace: step 2 mapping keygen failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }

    if (!ga_step("GA step 2 (map nonce)", true, 0x81, pub, plen, 0x82,
                resp, sizeof(resp), &val, &vlen, out->ga_sw[1])) {
        out->result = (out->ga_sw[1][0] == 0 && out->ga_sw[1][1] == 0)
                ? NFCB_PACE_ERR_GA2_TRANSPORT : NFCB_PACE_ERR_GA2_SW;
        return false;
    }
    if (vlen != plen || val[0] != 0x04) {
        NRF_LOG_INFO("pace: step 2 PK.Map.IC malformed (len=%u)", (unsigned)vlen);
        out->result = NFCB_PACE_ERR_GA2_SW;
        return false;
    }

    uint8_t h[EMRTD_EC_MAX_POINT];
    uint8_t sg[EMRTD_EC_MAX_POINT];
    uint8_t mapped[EMRTD_EC_MAX_POINT];
    if (!emrtd_ec_mul(curve, priv, val, h)
            || !emrtd_ec_mul(curve, s, NULL, sg)
            || !emrtd_ec_add(curve, sg, h, mapped)) {
        NRF_LOG_INFO("pace: step 2 G'=[s]G+H failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }

    /* Step 3: key agreement over the mapped generator G'. */
    if (!emrtd_ec_scalar(curve, priv) || !emrtd_ec_mul(curve, priv, mapped, pub)) {
        NRF_LOG_INFO("pace: step 3 PK.DH.IFD=priv2*G' failed");
        out->result = NFCB_PACE_ERR_MAPPING_FAILED;
        return false;
    }

    if (!ga_step("GA step 3 (key agreement)", true, 0x83, pub, plen, 0x84,
                resp, sizeof(resp), &val, &vlen, out->ga_sw[2])) {
        out->result = (out->ga_sw[2][0] == 0 && out->ga_sw[2][1] == 0)
                ? NFCB_PACE_ERR_GA3_TRANSPORT : NFCB_PACE_ERR_GA3_SW;
        return false;
    }
    if (vlen != plen || val[0] != 0x04) {
        NRF_LOG_INFO("pace: step 3 PK.DH.IC malformed (len=%u)", (unsigned)vlen);
        out->result = NFCB_PACE_ERR_GA3_SW;
        return false;
    }
    uint8_t pk_ic[EMRTD_EC_MAX_POINT];
    memcpy(pk_ic, val, plen);

    /* ICAO 9303-11 4.4.3.3: the two ephemeral public keys must differ. */
    if (memcmp(pk_ic, pub, plen) == 0) {
        NRF_LOG_INFO("pace: step 3 document echoed our own PK.DH.IFD back");
        out->result = NFCB_PACE_ERR_EPHEMERAL_KEYS_EQUAL;
        return false;
    }

    uint8_t shared[EMRTD_EC_MAX_POINT];
    if (!emrtd_ec_mul(curve, priv, pk_ic, shared)) {
        NRF_LOG_INFO("pace: step 3 shared secret failed");
        out->result = NFCB_PACE_ERR_SHARED_SECRET_FAILED;
        return false;
    }

    uint8_t ks_enc[32], ks_mac[32];
    pace_kdf(&shared[1], n, 1, ks_enc, keylen);
    pace_kdf(&shared[1], n, 2, ks_mac, keylen);

    /* Step 4: each side's token covers the other side's ephemeral public key
     * (ICAO 9303-11 Appendix G). */
    uint8_t t_ifd[8];
    pace_token(ks_mac, keylen, oid, oid_len, pk_ic, plen, t_ifd);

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
    pace_token(ks_mac, keylen, oid, oid_len, pub, plen, t_ic_expected);
    if (memcmp(val, t_ic_expected, 8) != 0) {
        NRF_LOG_INFO("pace: step 4 T_IC mismatch -- wrong password, most likely");
        out->result = NFCB_PACE_ERR_TOKEN_MISMATCH;
        return false;
    }

    memcpy(out->ks_enc, ks_enc, keylen);
    memcpy(out->ks_mac, ks_mac, keylen);
    out->result = NFCB_PACE_OK;
    return true;
}
