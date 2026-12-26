#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ISO14443-4 Type B T=CL: REQB/WUPB, ATTRIB, then I-block APDU exchanges
 * with R(ACK) chaining and S(WTX). Each reply is awaited for the card's FWT.
 * No reader-to-card chaining: longer APDUs are rejected. */
#define NFCB_TCL_FSDI 1u
/* One received block: PCB + INF + CRC-B. Fits a PACE GA point reply.
 * nfcb_decode.c still caps decoding at NFCB_DECODE_MAX_FRAME_BYTES. */
#define NFCB_TCL_MAX_FRAME_BYTES 74u
/* Fits a PACE GA step 2/3 command (74 bytes). */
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
