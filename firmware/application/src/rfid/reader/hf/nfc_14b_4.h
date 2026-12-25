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
 * single capture (nfcb_pcd_exchange_var() in nfcb_reader.c). ATTRIB still
 * declares a small receive buffer to the card (NFCB_TCL_FSDI, the
 * ISO14443-4 ATTRIB Param 2 FSDI nibble: FSDI=1 -> FSD=24, a 21-byte INF
 * budget per block), asking it to chain any longer response; this code
 * reassembles such a chain via R(ACK), same as the Type A path.
 *
 * NFCB_TCL_MAX_FRAME_BYTES is the brute-force search ceiling (PCB+INF+
 * CRC-B for one decoded block) and is NOT ~24 bytes as FSD=24 would
 * suggest: BAC's EXTERNAL AUTHENTICATE (42 bytes of application data) is
 * the first command whose reply exceeds that, and on real hardware
 * (2026-12-25, Niel's passport) it came back as one frame
 * nfcb_pcd_exchange_locate() found an onset for but could not decode at
 * ANY length in the old 3-26 range (crc_error_seen=0 throughout -- never
 * even an SOF/EOF match, not a late CRC failure: see the comment on
 * "onset found but no candidate length decoded" in nfcb_reader.c). That
 * is the signature of a true frame length outside the search range, not
 * a chaining or timing problem -- this card is not observed to honor the
 * declared FSD here, it answers unchained. NFCB_TCL_MAX_FRAME_BYTES=45
 * covers that full unchained reply (PCB(1)+42+CRC-B(2)); a card that DOES
 * chain to FSD=24 still decodes fine, via a shorter first block inside
 * this same wider ceiling. The capture windows (NFCB_TCL_IQ_SAMPLES=6000,
 * NFCB_ATQB_IQ_SAMPLES=7167) already hold a 45-byte frame's ~4.5ms span
 * with margin, so neither needed to grow for this. UNVERIFIED ON HARDWARE
 * as of writing (no ARM toolchain here) -- if EXTERNAL AUTHENTICATE still
 * desyncs after this, get a trace rather than guess again: the brute-force
 * range was the one blind spot static analysis could still find here.
 *
 * OUTGOING (reader-to-card) CHAINING IS STILL NOT IMPLEMENTED: a command
 * APDU longer than NFCB_TCL_MAX_APDU_BYTES is rejected outright, same as
 * before. What changed (2026-12-25) is which commands fit under that cap
 * without needing chaining at all: NFCB_TCL_MAX_APDU_BYTES is no longer
 * derived from the RX decode window (NFCB_TCL_MAX_FRAME_BYTES), which has
 * nothing to do with how much we can transmit -- it is now sized to fit
 * BAC's EXTERNAL AUTHENTICATE (46-byte raw APDU) in one unchained frame,
 * which nfcb_reader.c's enlarged NFCB_PCD_FRAME_BYTES TX buffer and
 * Niel's own test document's declared FSC (256 bytes, FSCI=8 read off its
 * real ATQB) both support. A document with a smaller declared FSC, or a
 * future command longer than this cap, would still need real reader-side
 * chaining (0x10 chaining bit, wait for R(ACK) between blocks) -- that
 * remains unwritten. The RECEIVE side has no equivalent gap: a reply
 * longer than one NFCB_TCL_MAX_FRAME_BYTES block already chains via
 * R(ACK) in nfcb_tcl_apdu() (below), reassembled up to the caller's
 * out_cap -- BAC's own EXTERNAL AUTHENTICATE response (40 bytes of data,
 * over FSD=24's ~21-byte-per-frame limit) was expected to be the first
 * real exercise of that path on hardware, but the first real test
 * (2026-12-25) shows the card answering unchained instead -- see the
 * FSDI sizing note above. The chain-reassembly code below remains
 * otherwise untested on real hardware.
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
 * PM3's armsrc/iso14443b.c (Get14443bAnswerFromTag) handles this correctly
 * in general: one continuous circular-DMA acquisition, timed against
 * elapsed ticks vs the FWT, with samples demodulated INCREMENTALLY as they
 * arrive (Handle14443bSamplesFromTag, O(1) state per sample) -- never
 * store-then-decode. That full approach cannot be ported directly here:
 * nfcb_decode.c is a batch decoder needing ~5 bytes of scratch per sample
 * (the pool math above, 5*(N+1)+800 <= 36864), so one capture spanning the
 * full ~154.6ms worst case at 1MSa/s would need ~750KB, not the 36KB pool
 * available.
 *
 * A real measurement changed what's actually needed, though:
 * nfcb_pcd_probe_timing() (one-shot ~37ms raw amplitude sweep, no decode,
 * added to answer this without a scope) found GET CHALLENGE answering
 * around 15ms after TX against Niel's passport (2026-12-25), nowhere near
 * the 154.6ms worst case -- just past the ~7ms the batch decoder's RAM
 * budget allows in one window. That gap is coverable without the full
 * incremental rewrite: nfcb_pcd_exchange_locate() captures a longer
 * raw-only window (cheap, 1 byte/sample, same trick as the probe), scans
 * it coarsely by amplitude for where reply energy starts, then shifts just
 * the needed ~7167-sample slice down to the pool's start and decodes it
 * with the SAME unmodified nfcb_decode_iq_checked() every other exchange
 * here uses. nfcb_tcl_apdu() tries this as a fallback after
 * nfcb_pcd_exchange_var()'s fast path comes back empty. One TX, one
 * capture, one timeslot -- not the reverted retry pattern.
 *
 * This still has a ceiling: a reply arriving past NFCB_LOCATE_SAMPLES
 * (~20ms, nfcb_reader.c) is still missed, and WTX is the correct tool for
 * a card that is still thinking rather than this fallback. If a real card
 * needs noticeably more than ~20ms without sending WTX, the full
 * incremental demodulator (PM3 as the design reference) is still the
 * eventual answer for that case -- just not needed for GET CHALLENGE as
 * measured so far.
 *
 * REDUNDANT RETRANSMISSION WAS THE ACTUAL BUG, not a capture-window size
 * problem (confirmed on hardware, 2026-12-25, with the log instrumentation
 * added alongside the locate fallback above): nfcb_pcd_exchange_var() used
 * to retry at both ASK depths on every call, on the theory that depth was
 * still unknown at the APDU stage. It isn't -- nfcb_tcl_select()'s own
 * REQB/WUPB loop already resolves it, and ATTRIB's single nfcb_pcd_exchange()
 * call already reuses it without retrying. For GET CHALLENGE this meant:
 * shallow TX (card never received it, depth already known wrong), deep TX
 * (valid, card starts processing -- this is the command whose real reply
 * was due ~15ms later), then locate's OWN deep TX only ~6ms after that,
 * a SECOND valid GET CHALLENGE delivered while the card was still mid-reply
 * to the first. Three overlapping, out-of-sequence T=CL frames reached the
 * card within about 20ms; the resulting locate capture found no reply
 * energy at all anywhere in its 20ms window, consistent with the card
 * going silent rather than answering either command. Removing the depth
 * retry (so nfcb_pcd_exchange_var() sends once, same as ATTRIB and the
 * probe) cut this from three transmissions to two -- but a second
 * hardware run (2026-12-25, same day) showed the two-transmission case
 * fails exactly the same way: one fast-path TX, then locate's own TX
 * ~6ms later, still finds zero reply energy. So the fast-path-first
 * structure itself was the remaining bug, not just the depth retry inside
 * it: ANY second valid command reaching the card before its first reply
 * arrives breaks this exchange, not just a specifically wrong-depth one.
 * The probe is the only configuration that has ever worked cleanly, and
 * the one thing it never does is send more than one command. Fixed by
 * making nfcb_tcl_apdu() call nfcb_pcd_exchange_locate() directly for the
 * command's own first exchange -- no fast path tried first, one
 * transmission total, same decoder either way (a fast reply still shows
 * up fine near the start of the bigger window). WTX/R(ACK) follow-ups
 * still use the fast path: those answer something the card already sent,
 * not a race against an in-flight reply, so they are not implicated by
 * either hardware run so far. UNVERIFIED ON HARDWARE as of this note.
 */
#define NFCB_TCL_FSDI 1u
/* PCB + INF + CRC-B, one RECEIVED block -- raised 45->74 (2026-12-25) for
 * PACE's General Authenticate steps 2/3 (nfc_14b_emrtd_pace.c): each reply
 * wraps a 65-byte uncompressed EC point as 7C<len>8X<len><point>, which is
 * 69 bytes of response data; +2-byte SW = 71; +PCB(1)+CRC-B(2) = 74. Exact
 * fit, no added margin, same convention the 45 this replaces was sized
 * with (see the removed comment this replaced, and nfcb_pcd_exchange_var()'s
 * own doc comment on decode_samples vs frame bytes being unrelated
 * quantities -- this is a byte-length change only, it does not touch any
 * capture-window/sample-count constant). BAC's own 42-byte-INF need (45
 * total) stays comfortably covered. UNVERIFIED ON HARDWARE as of writing:
 * whether this specific document answers GA2/GA3 unchained (like it does
 * EXTERNAL AUTHENTICATE) or honors the declared FSD and chains via R(ACK)
 * is not yet known -- the chain-reassembly path below already exists for
 * either case, so no further change is needed if it does chain. */
#define NFCB_TCL_MAX_FRAME_BYTES 74u
#define NFCB_TCL_IQ_SAMPLES 6000u
/* Outgoing (reader-to-card) command cap -- a literal constant, not derived
 * from NFCB_TCL_MAX_FRAME_BYTES above: that one bounds a REPLY we decode
 * (nfcb_decode.c's batch-decoder budget); sending has no such limit, only
 * nfcb_reader.c's own NFCB_PCD_FRAME_BYTES TX buffer. This still is NOT
 * general outgoing chaining -- see the note below -- it is sized to fit
 * PACE's General Authenticate steps 2/3 (nfc_14b_emrtd_pace.c), now the
 * longest command this reader builds: CLA/INS/P1/P2/Lc(5) + 7C<len>8X<len>
 * <65-byte point>(69) = 74 raw bytes, plus the same ~7-byte margin BAC's
 * EXTERNAL AUTHENTICATE (46 bytes) was given when this constant was 53.
 * This document's declared FSC=256 (FSCI=8, read off its real ATQB) is
 * comfortably past this, so an unchained command still fits the card's
 * own stated receive budget -- see nfc_14b_emrtd_pace.c's file header for
 * why real outgoing chaining stays deferred rather than built now. */
#define NFCB_TCL_MAX_APDU_BYTES 81u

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

/* Returns the PCB byte nfcb_tcl_apdu() would use for the next I-block in
 * the current session, without sending anything or changing state -- for
 * a caller that needs to build its own raw I-block by hand (bypassing
 * nfcb_tcl_apdu()'s decode-capable exchange) as a later command in a
 * session where an earlier command already ran normally, e.g. a raw
 * timing probe for one specific APDU after an unrelated setup APDU. */
uint8_t nfcb_tcl_next_pcb(void);
