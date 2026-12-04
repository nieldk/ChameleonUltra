#pragma once
#include <stdint.h>

/* SELECT + UID + block dump for ST25TB512-AT / SRI512, read-only. Ported
 * from SecLabz/ChameleonUnleashed's st25tb_reader.c; out of scope here:
 * write, tearoff, the anti-tear repair database, and ChameleonUnleashed's
 * anticollision retry-with-reset-inventory (single tag in the field only).
 *
 * out layout: uid[8] | chip_id[1] | known_product[1] | blocks[n*4]. blocks
 * is empty when known_product is 0 (UID doesn't match a known ST25TB
 * product -- no block layout to assume). Otherwise it's blocks 0..15 then
 * the system block, in order, stopping at the first failed read; *out_len
 * is 10 + however many were read, so a short read is visible without a
 * separate status field.
 */
uint16_t st25tb_reader_scan(uint8_t *out, uint8_t *out_len);
