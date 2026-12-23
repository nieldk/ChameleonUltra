#include "bl_flash.h"

#include <stddef.h>

#include "nrf_dfu_transport.h"
#include "nrf_dfu_settings.h"
#include "nrf_dfu_types.h"
#include "nrf_bootloader_info.h"
#include "nrf_nvmc.h"
#include "nrf_sdh.h"
#include "crc32.h"

/* Direct NVMC access is not allowed while the SoftDevice runs. Close the BLE
 * transport (which disables the SoftDevice) before the first write. */
bool bl_flash_claim(void) {
    extern uint32_t ble_dfu_transport_close(nrf_dfu_transport_t const *) __attribute__((weak));
    if (nrf_sdh_is_enabled() && ble_dfu_transport_close) {
        (void) ble_dfu_transport_close(NULL);
    }
    return !nrf_sdh_is_enabled();
}

bool bl_flash_write(uint32_t addr, const void *data, uint32_t len) {
    if (!bl_flash_claim()) {
        return false;
    }
    if (addr < BL_APP_START || addr + len > BL_APP_END) {
        return false;
    }

    const uint32_t page = NRF_FICR->CODEPAGESIZE;
    if ((addr & (page - 1)) == 0) {
        nrf_nvmc_page_erase(addr);
        const uint32_t *p = (const uint32_t *)addr;
        for (uint32_t i = 0; i < page / 4; i++) {
            if (p[i] != 0xFFFFFFFF) return false;
        }
    }
    nrf_nvmc_write_bytes(addr, (const uint8_t *)data, len);
    return true;
}

/* Write bank_0 + settings and backup pages (bank_0 fields set by caller). */
void bl_settings_store(void) {
    if (!bl_flash_claim()) {
        return;
    }
    /* Unsigned images and carry no app CRC, so mark the app as needing
     * no boot-time validation. Otherwise a stale VALIDATE_CRC left in the
     * settings by an earlier serial-DFU flash makes app_is_valid() recompute
     * the app CRC and mismatch on any CRC-required boot (e.g. an NFC/LPCOMP
     * field wake, or the LF-field-at-sleep soft reset), dropping the device
     * into DFU instead of the app. Refresh boot_validation_crc too, so the
     * backup settings page stays consistent (as nrf_dfu_settings_write does). */
    s_dfu_settings.boot_validation_app.type = NO_VALIDATION;
    s_dfu_settings.boot_validation_crc = crc32_compute(
            (const uint8_t *)&s_dfu_settings.boot_validation_softdevice,
            3u * sizeof(boot_validation_t),
            NULL);

    s_dfu_settings.crc = crc32_compute(
                             (uint8_t const *)&s_dfu_settings + 4,
                             offsetof(nrf_dfu_settings_t, init_command) - 4,
                             NULL);

    nrf_nvmc_page_erase(BOOTLOADER_SETTINGS_ADDRESS);
    nrf_nvmc_write_bytes(BOOTLOADER_SETTINGS_ADDRESS,
                         (const uint8_t *)&s_dfu_settings,
                         sizeof(nrf_dfu_settings_t));

    nrf_nvmc_page_erase(BOOTLOADER_SETTINGS_BACKUP_ADDRESS);
    nrf_nvmc_write_bytes(BOOTLOADER_SETTINGS_BACKUP_ADDRESS,
                         (const uint8_t *)&s_dfu_settings,
                         sizeof(nrf_dfu_settings_t));
}
