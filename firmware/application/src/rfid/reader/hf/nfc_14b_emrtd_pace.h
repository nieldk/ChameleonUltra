#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* ICAO 9303 PACE-ECDH-GM-AES-CMAC-128/192/256 (ICAO 9303-11 4.4, BSI
 * TR-03110 part 3): MSE:Set AT then General Authenticate steps 1-4 on an
 * already selected emrtd_link session; does not select or close.
 *
 * The whole handshake runs in firmware because every command depends on the
 * previous reply and a new host command would restart the RF session. The host
 * only derives K_pi = KDF(K, 3) from the MRZ or CAN.
 *
 * Primitives: AES, AES-CMAC and SHA from nrf_oberon; curves in nfc_emrtd_ec.c.
 *
 * On ISO14443-B commands above NFCB_TCL_MAX_APDU_BYTES are rejected (no
 * outgoing chaining), so 384-bit curves work on ISO14443-A only. */

typedef enum {
    NFCB_PACE_ERR_MSE_SET_AT_TRANSPORT = 0,
    NFCB_PACE_ERR_MSE_SET_AT_SW        = 1,
    NFCB_PACE_ERR_GA1_TRANSPORT        = 2,  /* step 1: encrypted nonce request */
    NFCB_PACE_ERR_GA1_SW               = 3,
    NFCB_PACE_ERR_GA2_TRANSPORT        = 4,  /* step 2: map nonce */
    NFCB_PACE_ERR_GA2_SW               = 5,
    NFCB_PACE_ERR_MAPPING_FAILED       = 6,  /* keygen or G'=[s]G+H failed (crypto-internal, not a card reply) */
    NFCB_PACE_ERR_GA3_TRANSPORT        = 7,  /* step 3: key agreement */
    NFCB_PACE_ERR_GA3_SW               = 8,
    NFCB_PACE_ERR_EPHEMERAL_KEYS_EQUAL = 9,  /* ICAO 9303-11 4.4.3.3: PK.DH.IC echoed our own PK.DH.IFD back */
    NFCB_PACE_ERR_SHARED_SECRET_FAILED = 10, /* round-2 ECDH failed (crypto-internal) */
    NFCB_PACE_ERR_GA4_TRANSPORT        = 11, /* step 4: mutual authentication */
    NFCB_PACE_ERR_GA4_SW               = 12,
    NFCB_PACE_ERR_TOKEN_MISMATCH       = 13, /* the document's T_IC didn't verify -- wrong password, most likely */
    NFCB_PACE_OK                       = 14,
    NFCB_PACE_ERR_UNSUPPORTED          = 15, /* cipher suite or curve */
} nfcb_pace_result_t;

typedef struct {
    nfcb_pace_result_t result;
    uint8_t mse_set_at_sw[2];  /* valid once result > NFCB_PACE_ERR_MSE_SET_AT_TRANSPORT */
    uint8_t ga_sw[4][2];       /* [0]=step1 [1]=step2 [2]=step3 [3]=step4, valid as far as reached */
    uint8_t ks_enc[32];        /* valid only when result == NFCB_PACE_OK */
    uint8_t ks_mac[32];        /* valid only when result == NFCB_PACE_OK */
} nfcb_pace_outcome_t;

/* AES key size for a PACEInfo OID (raw DER body), 0 if unsupported. */
size_t nfcb_pace_key_len(const uint8_t *oid, size_t oid_len);

/* kpi: nfcb_pace_key_len() bytes. password_ref: 1 = MRZ, 2 = CAN. param_id:
 * standardized domain parameter, see nfc_emrtd_ec.h; 12 if !has_param. out is
 * always filled; ks_enc/ks_mac are valid only when result is NFCB_PACE_OK. */
bool nfcb_emrtd_pace(const uint8_t *kpi, const uint8_t *oid, size_t oid_len,
        uint8_t password_ref, bool has_param, uint8_t param_id,
        nfcb_pace_outcome_t *out);
