/* See emrtd_link.h. */
#include "emrtd_link.h"
#include "nfc_14a_tcl.h"
#include "nfc_14b_4.h"
#include "nfcb_reader.h"
#include "app_status.h"
#include "bsp_delay.h"

static bool m_type_a;

uint16_t emrtd_link_select(uint8_t *atqb, uint8_t *atqb_len) {
    *atqb_len = 0;
    m_type_a = nfc_14a_tcl_select();
    if (m_type_a) return STATUS_HF_TAG_OK;
    bsp_delay_ms(10); /* field off: reset a 14B card after the 14A poll */
    return nfcb_tcl_select(atqb, atqb_len);
}

bool emrtd_link_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len) {
    return m_type_a ? nfc_14a_tcl_apdu(apdu, apdu_len, out, out_cap, out_len)
                    : nfcb_tcl_apdu(apdu, apdu_len, out, out_cap, out_len);
}

void emrtd_link_close(void) {
    if (m_type_a) {
        nfc_14a_tcl_close();
    } else {
        nfcb_close();
    }
}
