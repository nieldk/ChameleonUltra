#include "raw_app_write.h"

#include <stdbool.h>

#include "uf2_ghostfat.h"      /* UF2_FLASH_APP_START, uf2_flash_write(), uf2_settings_store() */
#include "nrf_dfu_settings.h"
#include "nrf_delay.h"
#include "crc32.h"
#include "bl_recovery.h"       /* bl_recovery_wdt_feed() */
#include "app_verify.h"

/* App area ends at 0xB0000; UF2_FLASH_APP_END also covers staging, log, FDS. */
#define RAW_APP_END  0x000B0000UL
#define PAGE_SIZE    4096UL

static uint32_t m_len, m_crc, m_next;
static bool     m_began;
static uint8_t  m_verify_err;
static nrf_dfu_observer_t m_observer;

void raw_app_set_observer(nrf_dfu_observer_t observer)
{
    m_observer = observer;
}

uint8_t raw_app_verify_err(void)
{
    return m_verify_err;
}

static raw_app_err_t raw_app_begin(uint32_t len, uint32_t crc32)
{
    m_began = false;
    if (len < 8 || len > (RAW_APP_END - UF2_FLASH_APP_START) || (len & 3u))
    {
        return RAW_APP_ERR_LEN;
    }
    /* Invalidate before the first erase: an interrupted push stays in DFU. */
    s_dfu_settings.bank_0.bank_code = NRF_DFU_BANK_INVALID;
    /* This path never touches bank_1 otherwise. If it's left over VALID_SD/
     * VALID_SD_BL from an earlier SoftDevice DFU, nrf_bootloader_fw_activate()
     * picks NRF_BL_DFU_CONTINUATION_TIMEOUT_MS (10s, "expect an app right
     * behind the SD update") instead of the normal 30s inactivity timeout on
     * every single boot after that, regardless of how DFU was entered -- a
     * raw flash has nothing to do with SD activation, so make sure a stale
     * bank_1 can't keep forcing the short timeout on us indefinitely. */
    s_dfu_settings.bank_1.bank_code = NRF_DFU_BANK_INVALID;
    uf2_settings_store();
    m_len = len; m_crc = crc32; m_next = 0; m_began = true;
    return RAW_APP_OK;
}

static raw_app_err_t raw_app_write(uint32_t offset, uint8_t const * p_data, uint32_t len)
{
    /* Sequential, aligned, in range, and within one 4 KiB page: the flash
     * helper erases a page only when a write starts on its boundary. */
    if (!m_began || offset != m_next || len == 0 || (len & 3u) || len > m_len - offset ||
        ((offset & (PAGE_SIZE - 1)) + len) > PAGE_SIZE)
    {
        return RAW_APP_ERR_LEN;
    }
    if (!uf2_flash_write(UF2_FLASH_APP_START + offset, p_data, len))
    {
        m_began = false;
        return RAW_APP_ERR_LEN;
    }
    m_next += len;
    if (m_observer) m_observer(NRF_DFU_EVT_OBJECT_RECEIVED);
    return RAW_APP_OK;
}

static raw_app_err_t raw_app_commit(uint32_t magic)
{
    if (magic != RAW_APP_COMMIT_MAGIC && magic != RAW_APP_COMMIT_FORCE)
    {
        return RAW_APP_ERR_MAGIC;
    }
    if (!m_began || m_next != m_len)
    {
        return RAW_APP_ERR_STATE;
    }
    if (crc32_compute((uint8_t const *)UF2_FLASH_APP_START, m_len, NULL) != m_crc)
    {
        return RAW_APP_ERR_CRC;
    }
    fw_err_t verr = magic == RAW_APP_COMMIT_FORCE ? FW_OK : app_verify(m_len);
    if (verr != FW_OK)
    {
        /* begin() left bank_0 invalid, so the device stays in DFU. */
        m_verify_err = (uint8_t)verr;
        return RAW_APP_ERR_VERIFY;
    }
    /* The stamped size must be what was uploaded (the host pads to 4 bytes),
     * else the CRC would cover flash this upload never wrote. */
    if (magic == RAW_APP_COMMIT_MAGIC && fw_rd32((uint8_t const *)APP_INFO_ADDR) == APP_INFO_MAGIC &&
        ((fw_rd32((uint8_t const *)APP_INFO_ADDR + offsetof(app_info_t, image_size)) + 3u) & ~3u) != m_len)
    {
        m_verify_err = (uint8_t)FW_ERR_SIZE;
        return RAW_APP_ERR_VERIFY;
    }
    m_began = false;
    s_dfu_settings.bank_0.bank_code  = NRF_DFU_BANK_VALID_APP;
    s_dfu_settings.bank_0.image_size = m_len;
    s_dfu_settings.bank_0.image_crc  = 0;
    /* app_is_valid() gates boot on boot_validation_app, not image_crc. A stale
     * VALIDATE_CRC passes only on a System-OFF wake (do_crc=false); on a normal
     * USB-attached soft reset (do_crc=true) it fails and the bootloader loops
     * back into DFU until the user unplugs. The image is already verified above
     * (CRC + app_verify), so mark it NO_VALIDATION to boot on any reset. */
    s_dfu_settings.boot_validation_app.type = NO_VALIDATION;
    uf2_settings_store();
    nrf_delay_ms(100);
    NVIC_SystemReset();
    return RAW_APP_OK;
}

static uint32_t le32(uint8_t const * p)
{
    return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

raw_app_err_t raw_app_handle(uint8_t op, uint8_t const * p, uint16_t n)
{
    /* A WDT started by the app we're overwriting keeps running through the
     * soft reset into DFU and is never fed here otherwise; a transfer
     * longer than its timeout would reset mid-upload (see bl_recovery.h). */
    bl_recovery_wdt_feed();
    if (op == RAW_APP_OP_BEGIN && n == 8)  return raw_app_begin(le32(p), le32(p + 4));
    if (op == RAW_APP_OP_WRITE && n >= 5)  return raw_app_write(le32(p), p + 4, n - 4);
    if (op == RAW_APP_OP_COMMIT && n == 4) return raw_app_commit(le32(p));
    return RAW_APP_ERR_LEN;
}
