/* See emrtd_link.h. */
#include "emrtd_link.h"
#include "nfc_14a_tcl.h"
#include "nfc_14b_4.h"
#include "nfcb_reader.h"
#include "app_status.h"

static bool m_type_a;
static bool m_type_b_open; /* nfcb_close() must run only once per open */

uint16_t emrtd_link_select(uint8_t *atqb, uint8_t *atqb_len) {
    // Type A first, then Type B (see header) -- not just for speed. Type B's
    // nfcb_open()/nfcb_close() reach past the normal pcd_14a_reader_* driver
    // and poke the RC522's SPI peripheral registers directly for its
    // software-BPSK receiver (NRF_SPI0/NRF_SPIM0 PSEL/FREQUENCY/ENABLE),
    // restoring Type A afterwards via pcd_14a_reader_init()/_reset(). A
    // genuinely Type-A-only document (most passports, incl. Danish ones)
    // always took the Type-B branch first when that ran first here, then
    // failed it (expected -- no ATQB), and the Type A fallback that followed
    // would then fail too even though a standalone `hf 14a scan` -- which
    // never goes near nfcb_open/close -- finds the same document fine. Root
    // cause not fully isolated without a hardware capture, but trying
    // whichever type is actually the common case first means a genuine
    // Type-A document never touches the Type-B code at all, so it can't be
    // affected by however nfcb_open/close leaves the SPI peripheral.
    *atqb_len = 0;
    m_type_b_open = false;
    m_type_a = nfc_14a_tcl_select();
    if (m_type_a) return STATUS_HF_TAG_OK;

    uint16_t status = nfcb_tcl_select(atqb, atqb_len);
    m_type_b_open = true;
    return status;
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
