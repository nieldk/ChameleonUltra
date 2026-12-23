#include "bl_gdb_hal.h"
#include "fw_ident.h"

#include <string.h>

#include "nrf.h"
#include "nrf_delay.h"
#include "nrf_dfu_settings.h"
#include "nrf_dfu_types.h"
#include "nrf_nvmc.h"
#include "bl_flash.h"
#include "bl_recovery.h"

static bool is_nvm(uint32_t addr)
{
    return addr < HAL_FLASH_SIZE || (addr >= 0x10001000u && addr < 0x10002000u);
}

/* Word access when aligned: most peripheral registers require it. */
void hal_read(uint32_t addr, void *dst, uint32_t len)
{
    uint8_t *d = dst;
    bl_recovery_wdt_feed();
    while (len) {
        if (!(addr & 3u) && len >= 4) {
            uint32_t w = *(const volatile uint32_t *)addr;
            memcpy(d, &w, 4);
            addr += 4; d += 4; len -= 4;
        } else {
            *d++ = *(const volatile uint8_t *)addr;
            addr++; len--;
        }
    }
}

void hal_write(uint32_t addr, const void *src, uint32_t len)
{
    const uint8_t *s = src;
    bl_recovery_wdt_feed();
    if (is_nvm(addr)) {
        if (bl_flash_claim()) nrf_nvmc_write_bytes(addr, s, len);
        return;
    }
    while (len) {
        if (!(addr & 3u) && len >= 4) {
            uint32_t w;
            memcpy(&w, s, 4);
            *(volatile uint32_t *)addr = w;
            addr += 4; s += 4; len -= 4;
        } else {
            *(volatile uint8_t *)addr = *s++;
            addr++; len--;
        }
    }
}

void hal_erase(uint32_t page)
{
    bl_recovery_wdt_feed();
    if (bl_flash_claim()) nrf_nvmc_page_erase(page);
}

static void nvmc_mode(uint32_t mode)
{
    NRF_NVMC->CONFIG = mode;
    while (!NRF_NVMC->READY) {}
}

static void uicr_word(const uint32_t *img, uint32_t off)
{
    volatile uint32_t *reg = (volatile uint32_t *)(HAL_UICR_BASE + off);
    if (*reg != img[off / 4]) {
        *reg = img[off / 4];
        while (!NRF_NVMC->READY) {}
    }
}

void hal_uicr_write(const uint32_t *img, bool erase)
{
    /* Boot and debug words first: NRFFW[0..1], REGOUT0, APPROTECT. */
    static const uint16_t first[] = { 0x014, 0x018, 0x304, 0x208 };
    if (!bl_flash_claim()) return;
    bl_recovery_wdt_feed();
    __disable_irq();
    if (erase) {
        nvmc_mode(NVMC_CONFIG_WEN_Een);
        NRF_NVMC->ERASEUICR = 1;
        while (!NRF_NVMC->READY) {}
    }
    nvmc_mode(NVMC_CONFIG_WEN_Wen);
    for (uint32_t i = 0; i < sizeof(first) / sizeof(first[0]); i++) uicr_word(img, first[i]);
    for (uint32_t off = 0; off < HAL_UICR_SIZE; off += 4) uicr_word(img, off);
    nvmc_mode(NVMC_CONFIG_WEN_Ren);
    __enable_irq();
}

/* Runs from RAM with IRQs off: MBR and bootloader flash are gone meanwhile, so
 * no calls out of this function. */
__attribute__((section(".data.ramfunc"), noinline, long_call, noreturn,
               optimize("no-tree-loop-distribute-patterns")))
static void commit_ram(const uint32_t *addrs, const uint8_t *const *data, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        for (uint32_t r = 0; r < 8; r++) NRF_WDT->RR[r] = WDT_RR_RR_Reload;
        NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Een;
        while (!NRF_NVMC->READY) {}
        NRF_NVMC->ERASEPAGE = addrs[i];
        while (!NRF_NVMC->READY) {}
        NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Wen;
        while (!NRF_NVMC->READY) {}
        volatile uint32_t *dst = (volatile uint32_t *)addrs[i];
        const volatile uint32_t *src = (const volatile uint32_t *)data[i];
        for (uint32_t w = 0; w < HAL_PAGE_SIZE / 4; w++) {
            dst[w] = src[w];
            while (!NRF_NVMC->READY) {}
        }
    }
    NRF_NVMC->CONFIG = NVMC_CONFIG_WEN_Ren;
    __DSB();
    SCB->AIRCR = (0x5FAUL << SCB_AIRCR_VECTKEY_Pos) | SCB_AIRCR_SYSRESETREQ_Msk;
    __DSB();
    for (;;) {}
}

void hal_commit_reset(const uint32_t *addrs, const uint8_t *const *data, uint32_t n)
{
    if (!bl_flash_claim()) return;
    bl_recovery_wdt_feed();
    __disable_irq();
    commit_ram(addrs, data, n);
}

void hal_app_invalidate(void)
{
    s_dfu_settings.bank_0.bank_code = NRF_DFU_BANK_INVALID;
    s_dfu_settings.bank_1.bank_code = NRF_DFU_BANK_INVALID;
    bl_settings_store();
}

/* No identity check: whatever gdb loaded is bootable. */
void hal_app_valid(uint32_t size)
{
    s_dfu_settings.bank_0.bank_code = NRF_DFU_BANK_VALID_APP;
    s_dfu_settings.bank_0.image_size = size;
    s_dfu_settings.bank_0.image_crc = 0;
    s_dfu_settings.boot_validation_app.type = NO_VALIDATION;
    bl_settings_store();
}

void hal_app_patched(void)
{
    if (s_dfu_settings.boot_validation_app.type == NO_VALIDATION) return;
    s_dfu_settings.boot_validation_app.type = NO_VALIDATION;
    bl_settings_store();
}

void hal_debug_request(void)
{
    NRF_POWER->GPREGRET2 |= FW_GPREGRET2_DEBUG;
}

void hal_reset(void) { NVIC_SystemReset(); }
void hal_delay_ms(uint32_t ms) { nrf_delay_ms(ms); }
