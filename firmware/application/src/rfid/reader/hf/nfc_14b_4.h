#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ISO14443-4 Type B (nfc_14b) T=CL transceive layer: REQB/WUPB -> ATQB ->
 * ATTRIB (select, keeping the card powered and T=CL-active), then one or
 * more I-block APDU exchanges without returning to idle between them. This
 * is the Type-B analogue of the Type A tcl_apdu_()/cmd_processor_hf14a_4_*
 * path in app_cmd.c -- same I-block PCB/chaining/WTX handling, different
 * physical layer underneath (see nfcb_reader.c's file header).
 *
 * CAPTURE-WINDOW / FSDI SIZING. The BPSK software receiver
 * (nfcb_decode.c) has to decode at one exact candidate frame length per
 * attempt -- it anchors on an exact SOF..EOF bit count -- so a response of
 * unknown length is recovered by brute-forcing candidate lengths against a
 * single capture (nfcb_pcd_exchange_var() in nfcb_reader.c). To keep that
 * brute force (and the chance of a too-long response outrunning the capture
 * window) bounded, ATTRIB tells the card the reader's own receive buffer is
 * small (NFCB_TCL_FSDI, the ISO14443-4 ATTRIB Param 2 FSDI nibble), so the
 * card itself chains any longer response into blocks no bigger than
 * NFCB_TCL_MAX_FRAME_BYTES; this code then reassembles the chain via
 * R(ACK), the same way the Type A path already does.
 *
 * NFCB_TCL_FSDI=1 -> FSD=24 data bytes; NFCB_TCL_MAX_FRAME_BYTES=26 covers
 * PCB+INF+CRC-B for one block at that FSD. The capture window
 * (NFCB_TCL_IQ_SAMPLES=6000) sits well under the ~7167-sample window
 * nfcb_reader.c's ATQB path already proved on hardware (same shared PSK PWM
 * pool, same layout -- see nfcb_open()/hf_iq_prepare() -- so 6000 is safe by
 * construction, just a smaller slice of the same buffer), leaving roughly
 * 2.7ms of search slack beyond a 26-byte frame's own ~2.5ms span for FDT
 * jitter. UNVERIFIED ON HARDWARE: a passport fresh out of ATTRIB may answer
 * with more timing jitter than this budget assumes. If real exchanges come
 * back STATUS_HF_TAG_NO where a scope/trace shows the card did reply, raise
 * NFCB_TCL_IQ_SAMPLES first (headroom exists up to ~7167) before shrinking
 * FSDI further; if an EXCHANGE legitimately times out because the card is
 * still thinking, that is what WTX (S(WTX), handled in nfcb_tcl_apdu()) is
 * for -- raising the capture window does not help that case.
 *
 * OUTGOING (reader-to-card) CHAINING IS NOT IMPLEMENTED: a command APDU
 * longer than NFCB_TCL_MAX_APDU_BYTES is rejected outright. That is enough
 * for GET CHALLENGE / SELECT but not yet for BAC's EXTERNAL AUTHENTICATE
 * (~48-byte command field) -- add reader-side chaining (0x10 chaining bit,
 * wait for R(ACK) between blocks) before attempting that step.
 *
 * SLOW REPLIES (confirmed on hardware, 2026-12-25): SELECT answers inside
 * one capture every time against Niel's passport. GET CHALLENGE never does
 * -- hf14b scan's own ATQB decode against the same card reads FWI=9,
 * FWT~154.6ms, far past what one capture can hold (see above). A follow-up
 * attempt chained several more request_timeslot() calls (each a full radio
 * session open+close, nfcb_reader.c) back-to-back with no delay to keep
 * listening -- this is the exact pattern lf_hitag2_data.c already warns
 * about and avoids ("cold-starts its own power-up ... to avoid the
 * field-held timeslot reset seen on this hardware"), and it reproduced that
 * same reset: the device dropped off USB entirely, worse the longer the
 * loop ran. Reverted.
 *
 * PM3's armsrc/iso14443b.c (Get14443bAnswerFromTag) handles this correctly:
 * one continuous circular-DMA acquisition, timed against elapsed ticks vs
 * the FWT, with samples demodulated INCREMENTALLY as they arrive
 * (Handle14443bSamplesFromTag, O(1) state per sample) -- never store-then-
 * decode. That is the actual fix, not more retries. It cannot be ported
 * directly: nfcb_decode.c is a batch decoder needing ~5 bytes of scratch
 * per sample (the pool math above, 5*(N+1)+800 <= 36864), so one capture
 * spanning 150ms at 1MSa/s would need ~750KB, not the 36KB pool available.
 * A real fix needs an incremental Type-B BPSK demodulator (O(1) state, PM3
 * as the design reference) running inside one held timeslot, replacing
 * nfcb_decode.c's batch approach for this path -- not yet done.
 */
#define NFCB_TCL_FSDI 1u
#define NFCB_TCL_MAX_FRAME_BYTES 26u /* PCB + INF + CRC-B, one block */
#define NFCB_TCL_IQ_SAMPLES 6000u
/* One I-block PCB(1) + APDU + CRC-B(2) must fit in NFCB_TCL_MAX_FRAME_BYTES. */
#define NFCB_TCL_MAX_APDU_BYTES (NFCB_TCL_MAX_FRAME_BYTES - 3u)

/* REQB/WUPB + ATQB + ATTRIB(FSDI=NFCB_TCL_FSDI), leaving the card selected
 * and powered -- does NOT call nfcb_close(); the caller must do that once
 * done with the session, success or not (mirrors nfcb_open()'s own
 * contract). out_atqb/out_atqb_len as nfcb_reader_scan()'s (always 14 bytes
 * on success). Returns STATUS_HF_TAG_OK only if the card both answered ATQB
 * AND accepted ATTRIB as an ISO14443-4 (T=CL) tag -- a plain Type-B-only
 * card (no CL bit set in ATQB byte 11) returns STATUS_HF_ERR_STAT even
 * though the ATQB itself was read fine, since this layer has nothing to
 * offer a card with no T=CL to speak. */
uint16_t nfcb_tcl_select(uint8_t *out_atqb, uint8_t *out_atqb_len);

/* Send one APDU (no PCB wrapping needed -- added here) over the T=CL
 * session nfcb_tcl_select() opened, reassembling any chained response via
 * R(ACK)/S(WTX) the same way the Type A path (tcl_apdu_ in app_cmd.c)
 * does. apdu_len must be <= NFCB_TCL_MAX_APDU_BYTES (see file header -- no
 * outgoing chaining yet). out_cap is the caller's buffer capacity; *out_len
 * is set to the reassembled response length (0 is a valid, if useless,
 * result -- check the return value for transport success). Returns false
 * on any transport failure (desync, bad CRC-B, no reply, response did not
 * fit out_cap). Block-number state is kept in this file (module-static,
 * reset by nfcb_tcl_select()) exactly like m_rdr/blk in the Type A path. */
bool nfcb_tcl_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len);
