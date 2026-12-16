/*
 * ASK CTS / C-ticket (ST CTS256B-AS / CTS512B) reader, ported from
 * RfidResearchGroup/proxmark3 armsrc/iso14443b.c (iso14443b_select_cts_card,
 * read_cts_block). CTS rides the exact 14B physical layer nfcb_reader.c already
 * drives: CRC-B framed ASK10% TX, BPSK-on-847.5kHz software RX. The only
 * difference is the reply has no SOF/EOF (see nfcb_decode.c's try_frame_cts).
 *
 * Read-only, single tag in the field (no anticollision retry). Untested on real
 * hardware: needs a CTS256B/CTS512B ticket to validate the SOF-less decode.
 */
#include "cts_reader.h"
#include "nfcb_reader.h"
#include "app_status.h"
#include "bsp_delay.h"
#include <string.h>
#define NRF_LOG_MODULE_NAME cts
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

/* include/protocols.h in proxmark3: the ASK C-ticket command set. */
#define ASK_REQT                 0x10
#define ASK_SELECT               0x9F
#define ASK_LSB_SELECT           0xC4
#define ASK_READ                 (0x6u << 5)   /* 110 AAAAA */
#define ASK_BLOCK_ADDRESS_MASK   0x1F
#define ASK_CTS_PRODUCT_CODE_CTS256B 0x50
#define ASK_CTS_PRODUCT_CODE_CTS512B 0x60

#define CTS_BLOCK_SIZE           2u
#define CTS256_BLOCK_COUNT       16u
#define CTS512_BLOCK_COUNT       32u
/* CTS512B accepts the first reader frame 500 us after RF power-on. */
#define CTS_POWER_ON_DELAY_US    500u
#define CTS_IQ_SAMPLES           2048u

static uint16_t failure_status(void) {
    return nfcb_spi_ok() ? STATUS_HF_TAG_NO : STATUS_HF_ERR_STAT;
}

static uint8_t block_count_for(uint8_t pc) {
    if (pc == ASK_CTS_PRODUCT_CODE_CTS512B) return CTS512_BLOCK_COUNT;
    return CTS256_BLOCK_COUNT;  /* CTS256B and unknown codes */
}

uint16_t cts_reader_dump(uint8_t *out, uint16_t *out_len) {
    *out_len = 0;
    if (!nfcb_open()) return STATUS_HF_ERR_STAT;
    nfcb_depth(true);  /* CTS reads use the deeper ASK, as the pm3 reader does */
    bsp_delay_us(CTS_POWER_ON_DELAY_US);

    uint8_t reply[4] = {0};

    /* REQT: wake the tag; reply is product code + fab code (+ CRC-B). */
    const uint8_t req[] = {ASK_REQT};
    if (!nfcb_pcd_exchange_cts(req, sizeof(req), CTS_IQ_SAMPLES, reply)) {
        uint16_t s = failure_status();
        nfcb_close();
        return s;
    }
    uint8_t pc = reply[0], fc = reply[1];

    /* SELECT, MSB half of the UID. */
    const uint8_t sel_msb[] = {ASK_SELECT, 0xFF, 0xFF};
    uint8_t uid[4];
    if (!nfcb_pcd_exchange_cts(sel_msb, sizeof(sel_msb), CTS_IQ_SAMPLES, reply)) {
        uint16_t s = failure_status();
        nfcb_close();
        return s;
    }
    memcpy(uid, reply, 2);

    /* LSB half of the UID. */
    const uint8_t sel_lsb[] = {ASK_LSB_SELECT};
    if (!nfcb_pcd_exchange_cts(sel_lsb, sizeof(sel_lsb), CTS_IQ_SAMPLES, reply)) {
        uint16_t s = failure_status();
        nfcb_close();
        return s;
    }
    memcpy(uid + 2, reply, 2);

    uint8_t blocks = block_count_for(pc);

    /* payload: pc(1) fc(1) uid(4) block_count(1) then block_count*2 block bytes. */
    out[0] = pc;
    out[1] = fc;
    memcpy(out + 2, uid, 4);
    out[6] = blocks;
    uint16_t n = 7;

    for (uint8_t b = 0; b < blocks; b++) {
        const uint8_t rd[] = {(uint8_t)(ASK_READ | (b & ASK_BLOCK_ADDRESS_MASK))};
        bool got = false;
        for (uint8_t tries = 0; tries < 3 && !got; tries++) {
            got = nfcb_pcd_exchange_cts(rd, sizeof(rd), CTS_IQ_SAMPLES, reply);
        }
        if (!got) {
            /* Stop at the first unreadable block; report what we have. */
            break;
        }
        out[n++] = reply[0];
        out[n++] = reply[1];
    }

    nfcb_close();
    *out_len = n;
    return STATUS_HF_TAG_OK;
}
