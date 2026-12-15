#include "app_verify.h"

#include "bl_info.h"
#include "bl_recovery.h"
#include "crc32.h"
#include "hw_connect.h"

/* The SDK CRC is bitwise (~0.5 s for a full app). A WDT started by the app
 * we just overwrote is still running, so feed it between slices. */
static uint32_t crc_cont(const uint8_t *p, uint32_t len, uint32_t prev)
{
    while (len)
    {
        uint32_t n = len > 0x8000u ? 0x8000u : len;
        prev = crc32_compute(p, n, &prev);
        p += n;
        len -= n;
        bl_recovery_wdt_feed();
    }
    return prev;
}

fw_err_t app_verify(uint32_t len)
{
    if (len > FW_APP_END - FW_APP_BASE) {
        len = FW_APP_END - FW_APP_BASE;
    }
    return fw_check_app((const uint8_t *)FW_APP_BASE, len,
                        (uint32_t)hw_get_device_type(), BL_INFO_LAYOUT,
                        g_bl_info.features, crc_cont);
}
