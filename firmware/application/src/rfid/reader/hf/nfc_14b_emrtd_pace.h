#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

/* ICAO 9303 PACE (Password Authenticated Connection Establishment), the
 * PACE-ECDH-GM-AES-CMAC-128 profile (ICAO 9303-11 4.4, BSI TR-03110 part 3
 * 3.2) over the nfc_14b_4.c T=CL transceive layer: MSE:Set AT -> General
 * Authenticate steps 1-4, all within one already-open session (caller must
 * have called nfcb_tcl_select() first, same contract as nfcb_tcl_apdu()
 * and nfcb_emrtd_bac() -- this does not select or close).
 *
 * WHY THE WHOLE HANDSHAKE LIVES IN FIRMWARE, UNLIKE BAC. BAC
 * (nfc_14b_emrtd_bac.h) only needed ONE challenge-dependent crypto step in
 * firmware, because only EXTERNAL AUTHENTICATE's command data depends on
 * the card's own prior reply (GET CHALLENGE's RND.IC). PACE's General
 * Authenticate chain is the same problem five times over: MSE:Set AT, then
 * four GA steps, where EVERY step's command depends on crypto computed
 * from the PREVIOUS step's response (the nonce, the mapping keys, the
 * agreement keys, the auth tokens) -- and cmd_processor_hf14b_4_reader_apdu()
 * (app_cmd.c) opens and closes a fresh nfcb_tcl_select()...nfcb_close()
 * session on EVERY separate host round trip, confirmed by reading it
 * directly, not assumed. Splitting PACE's steps across separate host calls
 * the way BAC's OWN file explicitly avoided doing for just one step would
 * mean reopening the RF session mid-handshake, which loses the card's PACE
 * protocol state entirely (it is tied to one continuous ISO14443-4
 * session) -- not a smaller version of BAC's problem, a worse one. So
 * every step below runs here, back to back, inside one nfcb_tcl_select()
 * bracket, same shape as BAC's own file, just five exchanges instead of
 * one.
 *
 * WHAT STAYS IN PYTHON. Exactly the same split principle as BAC: anything
 * that does NOT depend on a live card response stays client-side. That is
 * K_pi's own derivation (MRZ/CAN check-digit string, SHA-1, KDF counter=3)
 * -- passed in here as kpi16, already computed, same as BAC's kenc16/
 * kmac16. Everything from the encrypted nonce onward depends on this
 * exchange's own live responses and so lives here.
 *
 * CRYPTO PRIMITIVES USED, AND WHERE THEY COME FROM.
 *   - AES-128-CBC decrypt (the encrypted nonce): the existing mbedTLS-
 *     shaped shim (rfid/nfctag/hf/desfire/shim/mbedtls/aes.h), same one
 *     BAC's sibling file would use for AES, already proven by the DESFire
 *     engine.
 *   - AES-CMAC-128 (the two mutual-authentication tokens): the existing,
 *     already-tested aes_cmac() from the DESFire engine
 *     (rfid/nfctag/hf/desfire/src/aes_cmac.c) -- cross-directory reuse of
 *     DESFire crypto helpers from reader/hf code is the same precedent
 *     BAC's own file set for the DES/3DES shim.
 *   - NIST P-256 (secp256r1) scalar multiplication: micro-ecc (uECC),
 *     vendored at crypto/micro-ecc/, already built and proven elsewhere in
 *     this firmware (mode_u2f.c's FIDO U2F ECDSA) -- now compiled whenever
 *     ENABLE_HF14B_SCAN is set, not only for STANDALONE_U2F (see the
 *     Makefile). uECC_shared_secret_full() (uECC.c, added alongside this
 *     file) is the one addition to that vendored library: identical to
 *     its existing uECC_shared_secret() except it returns the full result
 *     point (X and Y) instead of only X, needed for Generic Mapping's H =
 *     priv*PK_IC, which feeds a point ADDITION and so needs both
 *     coordinates, not just the one uECC_shared_secret() already gives
 *     (correctly) for a plain ECDH shared secret.
 *   - EC point addition (G' = [s]G + H): a new, minimal affine short-
 *     Weierstrass addition built only from uECC's own exposed modular-
 *     arithmetic primitives (uECC_vli.h, uECC_ENABLE_VLI_API=1) -- it does
 *     NOT implement point doubling, so it cannot add a point to itself;
 *     ICAO 9303-11 4.4.3.3 already requires checking the two round-2
 *     ephemeral public keys differ as an anti-replay measure, so a
 *     coincidental equality is treated as a protocol abort here rather
 *     than a case needing a doubling formula.
 *   - SHA-1 (PACE's KDF, ICAO 9303-11 9.7.1.1 -- this document's cipher
 *     suite is AES-128, which uses SHA-1; SHA-256 is only for AES-192/256
 *     and is not implemented here since this document doesn't need it): a
 *     small self-contained implementation, same project convention as the
 *     self-contained SHA-256 already in standalone_modes/mode_u2f.c (a
 *     hash primitive not available via the hardware crypto peripheral,
 *     kept local to the one file that needs it).
 *
 * All of the above -- the point-add formula, uECC_shared_secret_full(),
 * and the SHA-1 implementation -- were validated in a standalone sandbox
 * build (not this firmware, no ARM toolchain involved) against: NIST
 * P-256 test vectors independently computed via Python's `cryptography`
 * library; standard NIST SHA-1 test vectors; and the full ICAO 9303-11
 * Appendix G PACE-ECDH-GM-AES-CMAC-128 worked example (KDF, nonce decrypt,
 * and token values, which are curve-independent) -- before any of it was
 * written here, same discipline BAC's own file describes for its MAC.
 *
 * SIZING. General Authenticate steps 2 and 3 each carry one 65-byte
 * uncompressed EC point (0x04 || X(32) || Y(32)) each way, wrapped as
 * 7C<len>8X<len><point> -- 69 bytes of APDU data, the longest command/
 * reply this reader now builds (see nfc_14b_4.h's NFCB_TCL_MAX_APDU_BYTES/
 * NFCB_TCL_MAX_FRAME_BYTES, both raised for this). This document's
 * declared FSC=256 (FSCI=8, read off its real ATQB) covers an unchained
 * 74-byte command comfortably, so real outgoing I-block chaining (still
 * unimplemented, see nfc_14b_4.h) is not needed for this document; a
 * document with a smaller declared FSC would need it, same caveat BAC's
 * own file already carries for EXTERNAL AUTHENTICATE.
 */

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
} nfcb_pace_result_t;

typedef struct {
    nfcb_pace_result_t result;
    uint8_t mse_set_at_sw[2];  /* valid once result > NFCB_PACE_ERR_MSE_SET_AT_TRANSPORT */
    uint8_t ga_sw[4][2];       /* [0]=step1 [1]=step2 [2]=step3 [3]=step4, valid as far as reached */
    uint8_t ks_enc[16];        /* valid only when result == NFCB_PACE_OK */
    uint8_t ks_mac[16];        /* valid only when result == NFCB_PACE_OK */
} nfcb_pace_outcome_t;

/* kpi16: host-derived PACE password key (K_pi = KDF(K, 3), AES-128 -- see
 * file header). oid/oid_len: the PACEInfo's raw DER OID bytes, as parsed
 * from EF.CardAccess (e.g. 04 00 7F 00 07 02 02 04 02 02 for PACE-ECDH-GM-
 * AES-CMAC-128). password_ref: 1 = MRZ, 2 = CAN (ICAO 9303-11 Table 7).
 * has_param/param_id: the PACEInfo's optional parameterId (e.g. 12 for
 * NIST P-256); only NIST P-256 (secp256r1) is implemented -- a document
 * whose PACEInfo names a different curve is rejected by the caller before
 * this is ever called, this function does not itself check param_id
 * against the curve it uses. out is zeroed and filled regardless of
 * outcome; check out->result (or the bool return, equivalent) before
 * trusting ks_enc/ks_mac. */
bool nfcb_emrtd_pace(const uint8_t *kpi16, const uint8_t *oid, size_t oid_len,
        uint8_t password_ref, bool has_param, uint8_t param_id,
        nfcb_pace_outcome_t *out);

/* Diagnostic only, not part of the normal PACE flow: runs MSE:Set AT
 * normally, then raw-probes (nfcb_pcd_probe_timing() -- amplitude sweep,
 * no decode) GA step 1's reply instead of the usual ~29ms decode-capable
 * nfcb_tcl_apdu() exchange, to measure how long this step actually takes
 * when that exchange sees no reply at all within its window. Added
 * 2026-12-25 after GA step 1 reproducibly got no reply on hardware right
 * after a correctly-answered MSE:Set AT (same document, same symptom
 * twice). mse_sw gets MSE:Set AT's status (set regardless of outcome);
 * if MSE:Set AT itself fails this returns false without probing anything
 * (GA step 1's timing is meaningless without it) -- check mse_sw for why.
 * A false return with mse_sw == 90 00 instead means the raw probe capture
 * itself faulted (timeslot/SPI trouble), not a card-side timeout -- a
 * timeout is all-quiet chunks with this returning true, same as
 * nfcb_pcd_probe_timing() itself. skip_us/out_chunks/out_chunk_us are
 * passed straight through to/from nfcb_pcd_probe_timing() (see its own
 * doc comment, nfcb_reader.c, and NFCB_PROBE_MAX_SKIP_US's cap,
 * nfcb_reader.h, for what skip_us is for and its limit). Caller brackets
 * this with nfcb_tcl_select()/nfcb_close() exactly like nfcb_emrtd_pace(). */
bool nfcb_emrtd_pace_probe_ga1(const uint8_t *oid, size_t oid_len,
        uint8_t password_ref, bool has_param, uint8_t param_id,
        unsigned skip_us, uint8_t mse_sw[2], uint8_t *out_chunks, unsigned *out_chunk_us);
