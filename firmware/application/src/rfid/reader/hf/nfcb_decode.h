#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

uint16_t nfcb_crc_b(const uint8_t *bytes, size_t size);
bool nfcb_decode_iq(const uint8_t *samples, size_t count, size_t expected,
                    uint8_t *out, unsigned *offset);
bool nfcb_decode_iq_checked(const uint8_t *samples, size_t count, size_t expected,
    uint8_t *out, unsigned *offset, bool *crc_error);
/* Unknown length: returns it (CRC-B checked), 0 on failure. */
size_t nfcb_decode_iq_var(const uint8_t *samples, size_t count, size_t min_len, size_t max_len,
    uint8_t *out, unsigned *offset, bool *crc_error);
/* CTS (ASK C-ticket) reply: 4 bytes (2 data + 2 CRC-B), no SOF/EOF. */
bool nfcb_decode_cts(const uint8_t *samples, size_t count, uint8_t *out, unsigned *offset);
