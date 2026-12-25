#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Stage logging for 14b/ST25TB bring-up; also gates nfcb_probe()'s per-open
 * antenna/ADC calibration dump and pcd_capture_probe()'s per-exchange i_pp/
 * q_pp dump (both nfcb_reader.c) -- together ~40+ NRF_LOG_INFO calls for one
 * "hf 14b emrtd info -m ..." run, which on real hardware (2026-12-25) was
 * overflowing the logflash RAM ring and dropping the BAC decode diagnostics
 * that actually mattered for that investigation (confirmed: drop counts
 * matched this volume closely). Defaulted off for that reason -- REQB/ATTRIB
 * retry behavior and antenna health are already well-established from
 * earlier captures, not currently in question. Build with -DNFCB_DEBUG=1
 * (no Makefile hook for this yet -- add to CFLAGS by hand) to get it back
 * for actual 14b/ST25TB RF bring-up work. */
#ifndef NFCB_DEBUG
#define NFCB_DEBUG 0
#endif
#if NFCB_DEBUG
#define NFCB_LOG(...) NRF_LOG_INFO(__VA_ARGS__)
#else
#define NFCB_LOG(...) do {} while (0)
#endif

/* IQ capture window proven on hardware for the fixed-length REQB/WUPB->ATQB
 * and ATTRIB exchanges (nfcb_reader.c); nfc_14b_4.c reuses it for its own
 * select step, which rides the same fixed-length frames. */
#define NFCB_ATQB_IQ_SAMPLES 7167u

/* REQB/WUPB + ATQB, single blocking exchange. Returns STATUS_HF_TAG_OK with
 * *out_len (always 14, NFCB_ATQB_BYTES) bytes of ATQB in out_atqb, or
 * STATUS_HF_TAG_NO / STATUS_HF_ERR_STAT. Caller must hold DEVICE_MODE_READER
 * the same way hf14a scan does; this takes the SPI bus away from the normal
 * pcd_14a_reader driver for the duration and hands it back before returning. */
/* If the ATQB says ISO14443-4, an ATTRIB follows: *out_has_attrib tells
 * whether it was answered, *out_attrib is the MBLI|CID byte of the answer. */
uint16_t nfcb_reader_scan(uint8_t *out_atqb, uint8_t *out_len, uint8_t *out_attrib, bool *out_has_attrib);

/* Raw ISO14443-B PCD primitives, shared with st25tb_reader.c: ST25TB's
 * INITIATE/SELECT/GET_UID/READ_BLOCK ride the exact same physical layer as
 * REQB/WUPB/ATQB (CRC-B framing, ASK10% bit-banged TX, BPSK-subcarrier
 * software RX) -- see nfcb_reader.c's file header. nfcb_open() must precede
 * one or more nfcb_pcd_exchange() calls; nfcb_close() always follows, success
 * or not. nfcb_spi_ok() tells a caller whether a failed exchange was "no tag"
 * or "lost the SPI bus" after the fact. */
bool nfcb_open(void);
/* TX modulation depth for the following exchanges: shallow (default, reset by
 * nfcb_open) or deeper. ST25TB reads try deeper first. */
void nfcb_depth(bool deeper);
void nfcb_close(void);
bool nfcb_spi_ok(void);
/* Appends the 2 CRC-B bytes to payload (payload_len + 2 must fit in an
 * internal 11-byte frame buffer -- the longest frame is ATTRIB's 9-byte
 * payload), bit-bangs it, captures iq_samples, and
 * recovers expected_bytes (CRC-B checked) into out. expected_bytes must be
 * one of decode_iq's fixed set: 3, 6, 10 or 14. */
bool nfcb_pcd_exchange(const uint8_t *payload, size_t payload_len,
        unsigned iq_samples, size_t expected_bytes, uint8_t *out);
/* CTS (ASK C-ticket) variant: same CRC-B framed ASK TX, SOF-less 4-byte reply
 * (2 data + 2 CRC-B) in out. See cts_reader.c. */
bool nfcb_pcd_exchange_cts(const uint8_t *payload, size_t payload_len,
        unsigned iq_samples, uint8_t *out);
/* Variable-length T=CL I-block exchange, for when expected_bytes isn't known
 * up front: captures iq_samples once, then tries nfcb_decode_iq_checked at
 * every candidate length from max_len down to min_len (inclusive, data+CRC-B
 * bytes), accepting the first whose CRC-B matches. Tries both ASK depths
 * (shallow then deep) since there is no earlier exchange in the same
 * mid-session call to have learned which one this card answers to. On
 * success, *out_len is the accepted length and out holds that many
 * CRC-B-checked bytes (the caller's buffer must hold at least max_len).
 * See nfc_14b_4.h for how a caller sizes iq_samples/min_len/max_len. */
bool nfcb_pcd_exchange_var(const uint8_t *payload, size_t payload_len,
        unsigned iq_samples, size_t min_len, size_t max_len,
        uint8_t *out, size_t *out_len);

/* One-shot hardware timing probe (NOT a normal exchange -- see the big
 * comment above its definition in nfcb_reader.c for what it does and the
 * two hardware limits it works around). TX payload+CRC-B once, then --
 * after an optional silent skip_us delay -- capture ~36.9ms raw
 * (NFCB_TIMING_PROBE_SAMPLES) in one timeslot, chunk it into
 * NFCB_PROBE_CHUNKS pieces of *out_chunk_us each and report each chunk's
 * peak-to-peak I/Q swing in out_chunks (caller allocates NFCB_PROBE_CHUNKS
 * bytes). Chunk 0 starts skip_us after TX, not at TX -- add skip_us to
 * (chunk index * *out_chunk_us) to get each chunk's true time since TX.
 * Returns false only on timeslot/SPI failure, or skip_us over
 * NFCB_PROBE_MAX_SKIP_US; all-quiet chunks is a valid result (no reply
 * within the capture), not a failure.
 *
 * skip_us exists to slide this ~37ms window out further than one timeslot
 * could otherwise see, for a card whose FWT (ATQB) is much longer than
 * ~37ms -- confirmed necessary on hardware 2026-12-25 (PACE GA step 1,
 * this document's FWI=9 => ~154.66ms declared FWT, dead silence across
 * the un-skipped 0-37ms window). It is NOT a way to reach that whole
 * budget in one shot: NFCB_PROBE_MAX_SKIP_US is capped so skip_us plus
 * this capture plus TX/settle overhead stays safely under
 * NRF_RADIO_LENGTH_MAX_US (100ms, nrf_soc.h) -- the SoftDevice's own
 * documented ceiling on a single radio timeslot request, independent of
 * and tighter than this pool's buffer-size ceiling. Covering a card's
 * full FWT when it's well past that would need chaining multiple
 * back-to-back timeslot requests (NRF_RADIO_SIGNAL_CALLBACK_ACTION_
 * REQUEST/_EXTEND), not implemented here. */
#define NFCB_PROBE_CHUNKS 64u
/* 50ms: leaves ~5ms margin under NRF_RADIO_LENGTH_MAX_US (100ms) once this
 * capture's own ~37ms and TX/settle overhead (~8ms, same margin the
 * un-skipped probe already runs with) are added on top. */
#define NFCB_PROBE_MAX_SKIP_US 50000u
bool nfcb_pcd_probe_timing(const uint8_t *payload, size_t payload_len,
        unsigned skip_us, uint8_t *out_chunks, unsigned *out_chunk_us);

/* Locate-then-decode: for an I-block reply that answers well after
 * nfcb_pcd_exchange_var()'s ~7ms decode-capable window, but far under the
 * card's declared worst-case FWT (built from a real measurement -- see the
 * big comment above its definition in nfcb_reader.c). Captures a longer
 * raw-only window in one timeslot (not a retry loop), coarsely scans it
 * for where reply energy first appears, then shifts the needed slice down
 * to the pool's start and decodes it with the SAME nfcb_decode_iq_checked()
 * every other exchange here uses -- nothing about the decoder itself
 * changes. decode_samples is the raw capture window handed to the decoder
 * (thousands of samples, e.g. NFCB_ATQB_IQ_SAMPLES -- same role as
 * nfcb_pcd_exchange_var()'s iq_samples), NOT the decoded frame's byte
 * length; min_len/max_len is that length's search range, same as
 * nfcb_pcd_exchange_var(). UNVERIFIED ON HARDWARE as of writing. */
bool nfcb_pcd_exchange_locate(const uint8_t *payload, size_t payload_len,
        unsigned decode_samples, size_t min_len, size_t max_len,
        uint8_t *out, size_t *out_len);
