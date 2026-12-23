#include "flasher.h"

#include <string.h>

#include "bsp_wdt.h"
#include "flasher_layout.h"
#include "logflash.h"
#include "logring.h"
#include "nrf.h"
#include "nrf_delay.h"
#include "nrf_fstorage.h"
#include "nrf_fstorage_sd.h"
#include "nrf_sdm.h"

_Static_assert(FLASHER_BASE == LOGRING_BASE && FLASHER_AREA <= LOGRING_SIZE,
               "flasher must stay inside the log ring");

#define WAIT_US     5000000UL

extern const uint8_t flasher_blob[];
extern const uint8_t flasher_blob_end[];

static void fl_evt(nrf_fstorage_evt_t *p_evt);

NRF_FSTORAGE_DEF(nrf_fstorage_t m_fl_fs) = {
    .evt_handler = fl_evt,
    .start_addr  = FLASHER_BASE,
    .end_addr    = FLASHER_BASE + FLASHER_AREA,
};

static volatile bool       m_done;
static volatile ret_code_t m_res;
static bool                m_inited;

static void fl_evt(nrf_fstorage_evt_t *p_evt) {
    m_res = p_evt->result;
    m_done = true;
}

static bool wait_done(void) {
    for (uint32_t t = 0; !m_done; t += 100) {
        if (t >= WAIT_US) {
            return false;
        }
        bsp_wdt_feed();
        nrf_delay_us(100);
    }
    return m_res == NRF_SUCCESS;
}

static bool write_words(uint32_t addr, const void *src, uint32_t len) {
    m_done = false;
    return nrf_fstorage_write(&m_fl_fs, addr, src, len, NULL) == NRF_SUCCESS && wait_done();
}

static uint32_t blob_len(void) {
    return (uint32_t)(flasher_blob_end - flasher_blob);
}

bool flasher_prepare(void) {
    static uint32_t buf[64];
    uint32_t len = blob_len();
    if (len > FLASHER_MAX || (len & 3u)) {
        return false;
    }
    logflash_stop();
    if (!m_inited) {
        if (nrf_fstorage_init(&m_fl_fs, &nrf_fstorage_sd, NULL) != NRF_SUCCESS) {
            return false;
        }
        m_inited = true;
    }
    m_done = false;
    if (nrf_fstorage_erase(&m_fl_fs, FLASHER_BASE, FLASHER_AREA / 4096u, NULL) != NRF_SUCCESS || !wait_done()) {
        return false;
    }
    for (uint32_t off = 0; off < len; off += sizeof(buf)) {
        uint32_t n = len - off < sizeof(buf) ? len - off : sizeof(buf);
        memcpy(buf, flasher_blob + off, n);
        if (!write_words(FLASHER_BASE + off, buf, n)) {
            return false;
        }
    }
    if (memcmp((const void *)FLASHER_BASE, flasher_blob, len)) {
        return false;
    }
    buf[0] = FLASHER_FLAG_MAGIC;
    return write_words(FLASHER_FLAG_ADDR, buf, 4);
}

__attribute__((naked, noreturn)) static void jump(uint32_t sp, uint32_t entry) {
    __asm volatile("msr msp, r0 \n bx r1 \n");
}

void flasher_boot_check(void) {
    volatile uint32_t *flag = (volatile uint32_t *)FLASHER_FLAG_ADDR;
    if (*flag != FLASHER_FLAG_MAGIC) {
        return;
    }
    /* One shot: clear before anything can fail. SoftDevice is still off. */
    NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Wen;
    while (!NRF_NVMC->READY) {}
    *flag = 0;
    while (!NRF_NVMC->READY) {}
    NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Ren;

    if (memcmp((const void *)FLASHER_BASE, flasher_blob, blob_len())) {
        return;
    }
    if (sd_softdevice_vector_table_base_set(FLASHER_BASE) != NRF_SUCCESS) {
        return;
    }
    const uint32_t *v = (const uint32_t *)FLASHER_BASE;
    jump(v[0], v[1]);
}
