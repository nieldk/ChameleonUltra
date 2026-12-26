/* See emrtd_link.h. */
#include "emrtd_link.h"
#include "nfc_14a_tcl.h"
#include "nfc_14b_4.h"
#include "nfcb_reader.h"
#include "app_status.h"

static bool m_type_a;
static bool m_type_b_open; /* nfcb_close() must run only once per open */

uint16_t emrtd_link_select(uint8_t *atqb, uint8_t *atqb_len) {
    *atqb_len = 0;
    m_type_a = false;
    uint16_t status = nfcb_tcl_select(atqb, atqb_len);
    m_type_b_open = true;
    if (status == STATUS_HF_TAG_OK) return status;

    emrtd_link_close();
    m_type_a = nfc_14a_tcl_select();
    return m_type_a ? STATUS_HF_TAG_OK : status;
}

bool emrtd_link_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len) {
    return m_type_a ? nfc_14a_tcl_apdu(apdu, apdu_len, out, out_cap, out_len)
                    : nfcb_tcl_apdu(apdu, apdu_len, out, out_cap, out_len);
}

void emrtd_link_close(void) {
    if (m_type_a) {
        nfc_14a_tcl_close();
    } else if (m_type_b_open) {
        nfcb_close();
        m_type_b_open = false;
    }
}
