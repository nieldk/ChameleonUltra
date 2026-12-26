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
/* Samples of the last reply capture, NFCB_LONG_IQ_SAMPLES bytes. */
const uint8_t *nfcb_last_capture(void);

/* T=CL reply window; decoder limit is 8192. */
#define NFCB_LONG_IQ_SAMPLES 8191u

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
/* Send once and wait up to wait_us for a reply to start, then decode the
 * onset window. min_len/max_len: decoded frame length incl. CRC-B. */
bool nfcb_pcd_exchange_locate(const uint8_t *payload, size_t payload_len,
        uint32_t wait_us, size_t min_len, size_t max_len,
        uint8_t *out, size_t *out_len);
