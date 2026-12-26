#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* T=CL link for the eMRTD code: Type A first, then Type B. */

/* atqb/atqb_len are set for Type B only (len 0 for Type A). Returns a
 * STATUS_* code; call emrtd_link_close() in every case. */
uint16_t emrtd_link_select(uint8_t *atqb, uint8_t *atqb_len);
bool emrtd_link_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len);
void emrtd_link_close(void);
