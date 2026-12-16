#pragma once
#include <stdint.h>

/* Dump an ASK CTS / C-ticket (CTS256B / CTS512B). Returns STATUS_HF_TAG_OK with
 * *out_len bytes in out: pc(1) fc(1) uid(4) block_count(1) then block_count*2
 * block bytes (fewer if a block read failed; the dump stops at the first).
 * Caller must hold DEVICE_MODE_READER, same as the 14B/ST25TB scans.
 * Read-only; needs a real CTS card to validate the SOF-less reply decode. */
uint16_t cts_reader_dump(uint8_t *out, uint16_t *out_len);
