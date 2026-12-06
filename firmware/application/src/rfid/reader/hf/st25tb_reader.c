/*
 * ST25TB reader (INITIATE/SELECT/GET_UID/READ_BLOCK), ported from
 * SecLabz/ChameleonUnleashed (firmware/application/src/rfid/reader/hf/
 * st25tb_reader.c). Rides the exact same ISO14443-B physical layer as
 * nfcb_reader_scan()'s REQB/WUPB -> ATQB (CRC-B framing, ASK10% bit-banged
 * TX, BPSK-subcarrier software RX): see nfcb_reader.c's file header for how
 * that works, and nfcb_pcd_exchange() for the shared primitive both ride.
 *
 * Scope cut on the way in: no write, no tearoff, no anti-tear repair
 * database, and no anticollision retry-with-reset-inventory -- single tag
 * in the field only.
 */
#include "st25tb_reader.h"
#include "nfcb_reader.h"
#include "app_status.h"
#include <stdbool.h>
#include <string.h>
#define NRF_LOG_MODULE_NAME st25tb
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

enum {
    ST25TB_INITIATE = 0x06,
    ST25TB_SELECT = 0x0e,
    ST25TB_GET_UID = 0x0b,
    ST25TB_RESET_INVENTORY = 0x0c,
    ST25TB_READ_BLOCK = 0x08,
};

enum {
    ST25TB_UID_BYTES = 8,
    ST25TB_UID_FAMILY = 0xd0,
    ST25TB_UID_MANUFACTURER = 2,
    /* SRI512 uses a six-bit product code; 0x1b also identifies
     * ST25TB512-AC. These and ST25TB512-AT read blocks 0..15 and system
     * block 255; anything else gets a UID but no block dump. */
    ST25TB_PRODUCT_512_AT = 0x33,
    ST25TB_PRODUCT_SRI512 = 6,
    ST25TB_BLOCK_COUNT = 16,
    ST25TB_BLOCK_BYTES = 4,
    ST25TB_SYSTEM_BLOCK = 255,
    ST25TB_CHIP_ID_REPLY_BYTES = 3,
    ST25TB_BLOCK_REPLY_BYTES = 6,
    ST25TB_UID_REPLY_BYTES = 10,
};

/* Software bit-banged TX only (no hardware-DMA-accelerated path, same cut
 * as nfcb_reader.c), so these match ChameleonUnleashed's non-hardware-TX
 * capture windows in st25tb_capture_samples(). */
#define ST25TB_SHORT_IQ_SAMPLES 2048u
#define ST25TB_UID_IQ_SAMPLES 3072u

static uint16_t failure_status(void) {
    return nfcb_spi_ok() ? STATUS_HF_TAG_NO : STATUS_HF_ERR_STAT;
}

uint16_t st25tb_reader_scan(uint8_t *out, uint8_t *out_len) {
    if (!nfcb_open()) {
        nfcb_close();
        return STATUS_HF_ERR_STAT;
    }
    uint8_t frame[2], reply[ST25TB_UID_REPLY_BYTES];
    frame[0] = ST25TB_INITIATE;
    frame[1] = 0;
    /* Deeper ASK first, as the original does for reads; on a miss reset the
     * tag to Inventory and retry shallow. */
    nfcb_depth(true);
    bool found = nfcb_pcd_exchange(frame, 2, ST25TB_SHORT_IQ_SAMPLES, ST25TB_CHIP_ID_REPLY_BYTES, reply);
    if (!found && nfcb_spi_ok()) {
        uint8_t reset = ST25TB_RESET_INVENTORY;
        nfcb_pcd_exchange(&reset, 1, ST25TB_SHORT_IQ_SAMPLES, ST25TB_CHIP_ID_REPLY_BYTES, reply);
        nfcb_depth(false);
        found = nfcb_pcd_exchange(frame, 2, ST25TB_SHORT_IQ_SAMPLES, ST25TB_CHIP_ID_REPLY_BYTES, reply);
    }
    if (!found) {
        NFCB_LOG("st25tb: initiate failed");
        uint16_t status = failure_status();
        nfcb_close();
        return status;
    }
    uint8_t chip_id = reply[0];
    frame[0] = ST25TB_SELECT;
    frame[1] = chip_id;
    if (!nfcb_pcd_exchange(frame, 2, ST25TB_SHORT_IQ_SAMPLES, ST25TB_CHIP_ID_REPLY_BYTES, reply) ||
            reply[0] != chip_id) {
        NFCB_LOG("st25tb: select failed chip=0x%02x", chip_id);
        uint16_t status = failure_status();
        nfcb_close();
        return status;
    }
    frame[0] = ST25TB_GET_UID;
    if (!nfcb_pcd_exchange(frame, 1, ST25TB_UID_IQ_SAMPLES, ST25TB_UID_REPLY_BYTES, reply)) {
        NFCB_LOG("st25tb: get_uid failed");
        uint16_t status = failure_status();
        nfcb_close();
        return status;
    }
    uint8_t uid[ST25TB_UID_BYTES];
    for (unsigned i = 0; i < ST25TB_UID_BYTES; i++)
        uid[i] = reply[ST25TB_UID_BYTES - 1 - i];
    bool known = uid[0] == ST25TB_UID_FAMILY && uid[1] == ST25TB_UID_MANUFACTURER &&
        (uid[2] == ST25TB_PRODUCT_512_AT || (uid[2] >> 2) == ST25TB_PRODUCT_SRI512);
    memcpy(out, uid, ST25TB_UID_BYTES);
    NFCB_LOG("st25tb: uid ok chip=0x%02x known=%d", chip_id, known);
    out[ST25TB_UID_BYTES] = chip_id;
    out[ST25TB_UID_BYTES + 1] = known;
    unsigned n = 0;
    uint8_t block_reply[ST25TB_BLOCK_REPLY_BYTES];
    for (unsigned block = 0; known && block <= ST25TB_BLOCK_COUNT && nfcb_spi_ok(); block++) {
        frame[0] = ST25TB_READ_BLOCK;
        frame[1] = block == ST25TB_BLOCK_COUNT ? ST25TB_SYSTEM_BLOCK : (uint8_t)block;
        if (!nfcb_pcd_exchange(frame, 2, ST25TB_SHORT_IQ_SAMPLES, ST25TB_BLOCK_REPLY_BYTES,
                block_reply))
            break;
        memcpy(out + ST25TB_UID_BYTES + 2 + n * ST25TB_BLOCK_BYTES, block_reply, ST25TB_BLOCK_BYTES);
        n++;
    }
    nfcb_close();
    *out_len = ST25TB_UID_BYTES + 2 + n * ST25TB_BLOCK_BYTES;
    return STATUS_HF_TAG_OK;
}
