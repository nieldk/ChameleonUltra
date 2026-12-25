#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* ICAO 9303 Basic Access Control over the nfc_14b_4.c T=CL transceive
 * layer: SELECT AID -> GET CHALLENGE -> EXTERNAL AUTHENTICATE, all within
 * one already-open session (caller must have called nfcb_tcl_select()
 * first, same contract as nfcb_tcl_apdu() -- this does not select or
 * close).
 *
 * WHY THIS HALF OF BAC LIVES IN FIRMWARE. Every other eMRTD feature in
 * this fork (hf 14b emrtd info, the GET CHALLENGE work) keeps all crypto
 * and parsing client-side, with firmware as a dumb APDU transport -- that
 * is deliberate and stays the default. BAC's MUTUAL AUTHENTICATE cannot
 * follow it: EXTERNAL AUTHENTICATE's command data is 3DES-CBC(Kenc,
 * RND.IFD || RND.IC || K.IFD) plus a retail MAC, and RND.IC only exists
 * after GET CHALLENGE's own over-the-air round trip. Computing it
 * client-side would mean leaving the T=CL session (REQB/ATTRIB'd, field
 * on) open across a host USB round trip while Python does the SHA-1/3DES
 * work, then resuming -- undocumented territory for this hardware and a
 * new failure mode (a host that stalls mid-session leaves the field on
 * indefinitely) for every other hf 14b command, not just this one. Doing
 * the two challenge-dependent crypto steps (3DES-CBC encrypt of S,
 * ISO/IEC 9797-1 retail MAC over it, then the matching decrypt of the
 * card's reply) here instead keeps the whole exchange inside one
 * nfcb_tcl_select()...close() bracket, same shape as every other command.
 *
 * Everything that does NOT depend on the card's own RND.IC -- the MRZ
 * check-digit string, SHA-1 key derivation, DES parity adjustment, KEnc/
 * KMac themselves, RND.IFD and K.IFD generation, and (after this call
 * returns) the session KSenc/KSmac/SSC derivation from K.ICC -- stays in
 * Python exactly as before (cli_hf_14b_emrtd.py), verified there against
 * the ICAO 9303 Appendix D worked example. This function only does the
 * two steps that structurally cannot: it reuses the mbedTLS-shaped
 * DES/3DES shim already in the firmware image for DESFire emulation
 * (rfid/nfctag/hf/desfire/shim/mbedtls/des.h, tiny-crypto-c underneath,
 * not a new crypto implementation) rather than hand-rolling DES. */

typedef enum {
    NFCB_BAC_ERR_SELECT_AID_TRANSPORT = 0,  /* no reply / desync sending SELECT AID */
    NFCB_BAC_ERR_SELECT_AID_SW        = 1,  /* SELECT AID answered, SW != 9000 */
    NFCB_BAC_ERR_GET_CHALLENGE_TRANSPORT = 2,
    NFCB_BAC_ERR_GET_CHALLENGE_SW     = 3,  /* also used for a reply of the wrong length */
    NFCB_BAC_ERR_EXT_AUTH_TRANSPORT   = 4,
    NFCB_BAC_ERR_EXT_AUTH_SW          = 5,  /* card rejected the auth attempt, e.g. wrong keys or PACE-only */
    NFCB_BAC_ERR_EXT_AUTH_MAC         = 6,  /* M.ICC didn't verify against E.ICC -- checked before decrypting at all (pm3's own reference skips this; ICAO 9303-11 4.3.1 step 7 requires it) */
    NFCB_BAC_ERR_RND_IFD_MISMATCH     = 7,  /* decrypted reply doesn't echo our own RND.IFD -- desync, not a key problem */
    NFCB_BAC_OK                       = 8,
} nfcb_bac_result_t;

typedef struct {
    nfcb_bac_result_t result;
    uint8_t select_aid_sw[2];   /* valid once result > NFCB_BAC_ERR_SELECT_AID_TRANSPORT */
    uint8_t get_challenge_sw[2];
    uint8_t ext_auth_sw[2];
    uint8_t rnd_ic[8];          /* valid once result > NFCB_BAC_ERR_GET_CHALLENGE_SW */
    uint8_t k_icc[16];          /* valid only when result == NFCB_BAC_OK */
} nfcb_bac_outcome_t;

/* kenc16/kmac16/rnd_ifd8/k_ifd16: host-derived BAC keys and nonces (see
 * file header). out is zeroed and filled regardless of outcome; check
 * out->result (or the bool return, equivalent) before trusting k_icc. */
bool nfcb_emrtd_bac(const uint8_t *kenc16, const uint8_t *kmac16,
        const uint8_t *rnd_ifd8, const uint8_t *k_ifd16,
        nfcb_bac_outcome_t *out);
