/* See nfc_14a_tcl.h. */
#include "nfc_14a_tcl.h"
#include "rc522.h"
#include "bsp_delay.h"
#include "bsp_wdt.h"
#include "app_status.h"
#include "rfid_main.h"
#include <string.h>
#define NRF_LOG_MODULE_NAME nfc14atcl
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

#define TCL_RETRIES     2
#define TCL_WTX_MAX     20
#define TCL_FWT_MAX_MS  1300u /* keeps WTX within the client timeout */

#define PCB_I           0x02u
#define PCB_I_CHAIN     0x10u
#define PCB_R_ACK       0xA2u
#define PCB_R_NAK       0xB2u
#define PCB_S_WTX       0xF2u

static uint8_t m_blk;
static uint8_t m_inf_max;    /* bytes of INF per block we send */
static uint16_t m_fwt_ms;
static uint8_t m_rx[DEF_FIFO_LENGTH];
static size_t m_rx_len;      /* PCB + INF */

static bool xfer(const uint8_t *tx, size_t tx_len, uint8_t wtxm) {
    uint8_t frame[DEF_FIFO_LENGTH];
    memcpy(frame, tx, tx_len);
    crc_14a_append(frame, tx_len);

    uint32_t wait = (uint32_t)m_fwt_ms * (wtxm ? wtxm : 1u);
    if (wait > TCL_FWT_MAX_MS) wait = TCL_FWT_MAX_MS;
    pcd_14a_reader_timeout_set((uint16_t)wait);

    /* A stale RxIRq ends the wait at once: clear all flags first. */
    write_register_single(ComIrqReg, 0x7F);
    uint16_t bits = 0;
    uint8_t status = pcd_14a_reader_bytes_transfer(PCD_TRANSCEIVE, frame, (uint8_t)(tx_len + 2u),
                     m_rx, &bits, U8ARR_BIT_LEN(m_rx));
    bsp_wdt_feed();
    if (status != STATUS_HF_TAG_OK || bits < 24u || (bits % 8u) != 0u) return false;

    size_t len = bits / 8u;
    uint8_t crc[2];
    crc_14a_calculate(m_rx, len - 2u, crc);
    if (crc[0] != m_rx[len - 2u] || crc[1] != m_rx[len - 1u]) return false;
    m_rx_len = len - 2u;
    return true;
}

/* One block out, one block in. A lost reply is asked for again with `again`,
 * and S(WTX) requests are granted. */
static bool exchange(const uint8_t *tx, size_t tx_len, uint8_t again) {
    bool ok = xfer(tx, tx_len, 0);
    int retries = 0, wtx = 0;
    uint8_t wtxm = 0;
    while (true) {
        if (!ok) {
            if (retries++ >= TCL_RETRIES) return false;
            NRF_LOG_INFO("14a tcl: retry %02x", again);
            ok = xfer(&again, 1, wtxm);
        } else if ((m_rx[0] & 0xF7u) == PCB_S_WTX && m_rx_len >= 2u) {
            if (wtx++ >= TCL_WTX_MAX) return false;
            wtxm = m_rx[1] & 0x3Fu;
            const uint8_t ack[2] = {PCB_S_WTX, wtxm};
            ok = xfer(ack, sizeof(ack), wtxm);
        } else {
            return true;
        }
    }
}

static bool is_rack(uint8_t pcb) {
    return (pcb & 0xF6u) == PCB_R_ACK;
}

bool nfc_14a_tcl_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len) {
    uint8_t tx[DEF_FIFO_LENGTH];
    size_t off = 0;
    int resend = 0;
    *out_len = 0;

    /* Command, chained to fit the card's FSC. */
    while (true) {
        size_t n = apdu_len - off;
        bool more = n > m_inf_max;
        if (more) n = m_inf_max;
        tx[0] = (uint8_t)(PCB_I | (more ? PCB_I_CHAIN : 0u) | m_blk);
        memcpy(&tx[1], &apdu[off], n);
        if (!exchange(tx, n + 1u, (uint8_t)(PCB_R_NAK | m_blk))) return false;

        if (is_rack(m_rx[0])) {
            if ((m_rx[0] & 1u) != m_blk) {
                /* card missed the block */
                if (resend++ >= TCL_RETRIES) return false;
                continue;
            }
            if (!more) return false;
            m_blk ^= 1u;
            off += n;
            resend = 0;
            continue;
        }
        if (more) return false;
        break;
    }

    /* Response, chained by the card. */
    size_t len = 0;
    while (true) {
        if ((m_rx[0] & 0xE2u) != PCB_I || (m_rx[0] & 1u) != m_blk) return false;
        bool more = (m_rx[0] & PCB_I_CHAIN) != 0u;
        size_t n = m_rx_len - 1u;
        if (len + n > out_cap) return false;
        memcpy(&out[len], &m_rx[1], n);
        len += n;
        m_blk ^= 1u;
        if (!more) break;
        const uint8_t rack = (uint8_t)(PCB_R_ACK | m_blk);
        if (!exchange(&rack, 1, rack)) return false;
    }
    *out_len = len;
    return true;
}

bool nfc_14a_tcl_select(void) {
    static const uint16_t fsc_table[] = {16, 24, 32, 40, 48, 64, 96, 128, 256};
    picc_14a_tag_t tag;

    pcd_14a_reader_antenna_off();
    bsp_delay_ms(10);
    pcd_14a_reader_reset();
    pcd_14a_reader_antenna_on();
    bsp_delay_ms(8);
    if (pcd_14a_reader_scan_auto(&tag) != STATUS_HF_TAG_OK || tag.ats_len < 2u) {
        pcd_14a_reader_antenna_off();
        return false;
    }

    /* ATS: TL T0 [TA1] [TB1] [TC1] ... */
    uint8_t t0 = tag.ats[1];
    uint8_t fsci = t0 & 0x0Fu;
    uint16_t fsc = fsc_table[fsci > 8u ? 8u : fsci];
    if (fsc > DEF_FIFO_LENGTH) fsc = DEF_FIFO_LENGTH;
    m_inf_max = (uint8_t)(fsc - 3u); /* PCB + CRC */

    uint8_t fwi = 4;
    size_t tb = 2u + ((t0 & 0x10u) ? 1u : 0u);
    if ((t0 & 0x20u) && tb < tag.ats_len) fwi = tag.ats[tb] >> 4;
    if (fwi == 15u) fwi = 4;
    m_fwt_ms = (uint16_t)((302u << fwi) / 1000u + 5u);

    m_blk = 0;
    bsp_delay_ms(5); /* SFGT */
    return true;
}

void nfc_14a_tcl_close(void) {
    pcd_14a_reader_antenna_off();
}
