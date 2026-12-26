/*
 * ISO14443-4 Type B T=CL transceive layer -- see nfc_14b_4.h for the design
 * rationale (capture-window/FSDI sizing, what is and isn't implemented yet).
 * Built entirely on nfcb_reader.c's public nfcb_open/nfcb_pcd_exchange(_var)
 * primitives; does not touch its internals.
 */
#include "nfc_14b_4.h"
#include "nfcb_reader.h"
#include "app_status.h"
#include <string.h>
#define NRF_LOG_MODULE_NAME nfc14b4
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

/* Alternating I-block number for the current T=CL session; reset by
 * nfcb_tcl_select(), updated by nfcb_tcl_apdu() -- mirrors `blk` in the
 * Type A path (app_cmd.c's tcl_apdu_/cmd_processor_hf14a_4_*). */
static uint8_t m_blk;

/* Frame waiting time from ATQB FWI; spec default until selected. */
static uint32_t m_fwt_us = 4833;

#define NFCB_FWT_MARGIN_US 5000u
#define NFCB_FWT_MAX_US    1300000u /* keeps WTX within the client timeout */

static bool tcl_exchange(const uint8_t *tx, size_t tx_len, uint8_t wtxm,
        uint8_t *rx, size_t *rx_len) {
    uint32_t wait = m_fwt_us * (wtxm ? wtxm : 1u);
    if (wait > NFCB_FWT_MAX_US) wait = NFCB_FWT_MAX_US;
    return nfcb_pcd_exchange_locate(tx, tx_len, wait + NFCB_FWT_MARGIN_US,
            3, NFCB_TCL_MAX_FRAME_BYTES, rx, rx_len);
}

#define NFCB_TCL_RETRIES 2

/* ISO14443-4 error recovery: after a lost reply, send `again` (the same
 * R(ACK) while the card chains, R(NAK) otherwise). */
static bool tcl_exchange_retry(const uint8_t *tx, size_t tx_len, uint8_t wtxm,
        uint8_t again, uint8_t *rx, size_t *rx_len) {
    if (tcl_exchange(tx, tx_len, wtxm, rx, rx_len)) return true;
    for (int i = 0; i < NFCB_TCL_RETRIES && nfcb_spi_ok(); i++) {
        NRF_LOG_INFO("14b-4: retry %02x", again);
        if (tcl_exchange(&again, 1, wtxm, rx, rx_len)) return true;
    }
    return false;
}

uint16_t nfcb_tcl_select(uint8_t *out_atqb, uint8_t *out_atqb_len) {
    m_blk = 0;
    if (!nfcb_open()) {
        return STATUS_HF_ERR_STAT;
    }

    static const uint8_t params[2] = {0x00, 0x08}; /* REQB, WUPB */
    uint8_t atqb[14];
    bool found = false;
    uint8_t frame[3] = {0x05, 0x00, 0x00}; /* APf, AFI, PARAM */
    for (unsigned i = 0; i < 4 && !found && nfcb_spi_ok(); i++) {
        nfcb_depth(i >= 2); /* shallow first (i=0,1), then deep (i=2,3) */
        frame[2] = params[i % 2];
        found = nfcb_pcd_exchange(frame, sizeof(frame), NFCB_ATQB_IQ_SAMPLES, 14, atqb)
                && atqb[0] == 0x50;
    }
    if (!found) {
        NRF_LOG_INFO("14b-4: select no ATQB spi_ok=%d", nfcb_spi_ok());
        return nfcb_spi_ok() ? STATUS_HF_TAG_NO : STATUS_HF_ERR_STAT;
    }

    if (!(atqb[10] & 0x01)) {
        /* Protocol_Type bit clear: Type-B-only card, no ISO14443-4/T=CL --
         * nothing this layer can do with it. */
        NRF_LOG_INFO("14b-4: card has no ISO14443-4 (ATQB byte10=%02x)", atqb[10]);
        return STATUS_HF_ERR_STAT;
    }

    /* ATTRIB: NFCID(4) + Param1(TR0/TR1 defaults=0) + Param2(DSI/DRI=106k
     * both ways, FSDI=NFCB_TCL_FSDI) + Param3(protocol=0) + Param4(CID=0). */
    uint8_t attrib[9] = {
        0x1D, atqb[1], atqb[2], atqb[3], atqb[4],
        0x00, NFCB_TCL_FSDI, (uint8_t)(atqb[10] & 0x0F), 0x00
    };
    uint8_t reply[3]; /* MBLI|CID + CRC-B */
    if (!nfcb_pcd_exchange(attrib, sizeof(attrib), NFCB_ATQB_IQ_SAMPLES, sizeof(reply), reply)) {
        NRF_LOG_INFO("14b-4: ATTRIB failed");
        return STATUS_HF_ERR_STAT;
    }

    uint8_t fwi = atqb[11] >> 4;
    if (fwi == 15) fwi = 4; /* RFU */
    m_fwt_us = 302u << fwi;

    memcpy(out_atqb, atqb, 14);
    *out_atqb_len = 14;
    return STATUS_HF_TAG_OK;
}

bool nfcb_tcl_apdu(const uint8_t *apdu, size_t apdu_len,
        uint8_t *out, size_t out_cap, size_t *out_len) {
    if (apdu_len > NFCB_TCL_MAX_APDU_BYTES) {
        NRF_LOG_INFO("14b-4: apdu_len=%u exceeds NFCB_TCL_MAX_APDU_BYTES (no outgoing chaining)",
                      (unsigned)apdu_len);
        return false;
    }

    uint8_t tx[1 + NFCB_TCL_MAX_APDU_BYTES];
    tx[0] = (uint8_t)(0x02 | (m_blk & 0x01));
    memcpy(&tx[1], apdu, apdu_len);
    size_t tx_len = 1 + apdu_len;

    uint8_t rx[NFCB_TCL_MAX_FRAME_BYTES];
    size_t rx_len = 0;
    /* Never repeat the I-block: some cards go silent. R(NAK) asks again. */
    uint8_t again = (uint8_t)(0xB2u | (m_blk & 0x01u));
    if (!tcl_exchange_retry(tx, tx_len, 0, again, rx, &rx_len)) {
        NRF_LOG_INFO("14b-4: apdu exchange failed (no reply / desync)");
        return false;
    }

    uint8_t resp_pcb = rx[0];
    size_t dlen = rx_len - 3u; /* PCB(1) + CRC-B(2) */
    size_t chain_len = 0;
    if (dlen > 0u) {
        if (dlen > out_cap) return false;
        memcpy(out, &rx[1], dlen);
        chain_len = dlen;
    }

    /* ISO14443-4 chaining bit is 0x10 (b5); also set on S(WTX) (0xF2),
     * handled below -- same convention as the Type A path. */
    while (resp_pcb & 0x10u) {
        if ((resp_pcb & 0xC0u) != 0x00u) {
            /* S-block. Only S(WTX) is handled; anything else (e.g.
             * S(DESELECT)) ends the exchange here, same as Type A. */
            if ((resp_pcb & 0xF0u) != 0xF0u) break;

            if (dlen > 0u) chain_len -= dlen; /* undo the spurious WTXM byte */
            uint8_t wtxm = rx[1] & 0x3Fu;
            uint8_t wtx_ack[2] = { resp_pcb, wtxm };
            if (!tcl_exchange_retry(wtx_ack, sizeof(wtx_ack), wtxm, again, rx, &rx_len)) {
                return false;
            }
            resp_pcb = rx[0];
            dlen = rx_len - 3u;
            if (dlen > 0u) {
                if (chain_len + dlen > out_cap) return false;
                memcpy(&out[chain_len], &rx[1], dlen);
                chain_len += dlen;
            }
            continue; /* re-check while with the new resp_pcb */
        }

        /* R(ACK): block number is the received I-block's number TOGGLED --
         * mirroring it would make the card retransmit the same block
         * forever (same reasoning as the Type A path). */
        uint8_t rack[1] = { (uint8_t)(0xA2u | ((resp_pcb & 0x01u) ^ 1u)) };
        again = rack[0];
        if (!tcl_exchange_retry(rack, sizeof(rack), 0, again, rx, &rx_len)) {
            return false;
        }
        resp_pcb = rx[0];
        dlen = rx_len - 3u;
        if (dlen > 0u) {
            if (chain_len + dlen > out_cap) return false;
            memcpy(&out[chain_len], &rx[1], dlen);
            chain_len += dlen;
        }
    }

    if ((resp_pcb & 0xC0u) == 0x80u) return false; /* R-block: no data */

    /* Next block number = the FINAL I-block's number toggled. Only an
     * I-block sets it -- skip if the loop ended on an S-block (DESELECT). */
    if ((resp_pcb & 0xC0u) == 0x00u) m_blk = (uint8_t)((resp_pcb & 0x01u) ^ 1u);

    *out_len = chain_len;
    return true;
}

uint8_t nfcb_tcl_next_pcb(void) {
    return (uint8_t)(0x02 | (m_blk & 0x01u));
}
