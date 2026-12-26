#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ISO14443-4 Type A T=CL on the RC522: chaining both ways, S(WTX), R-block
 * recovery. No CID, no NAD, 106 kbit/s. */

/* Power-cycle the field, select, RATS. False if no T=CL card answers. */
bool nfc_14a_tcl_select(void);
void nfc_14a_tcl_close(void);
bool nfc_14a_tcl_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len);
