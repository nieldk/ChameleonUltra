#include "fw_ident.h"

#ifndef APP_VERSION
#define APP_VERSION 0
#endif
#ifndef APP_GIT_REV
#define APP_GIT_REV ""
#endif

#if defined(PROJECT_CHAMELEON_LITE)
#define APP_DEVICE FW_DEV_LITE
#else
#define APP_DEVICE FW_DEV_ULTRA
#endif

/* Linked into .isr_vector right after the startup file's 0x200-byte vector
 * table (see APP_INFO_ADDR). image_size/image_crc are filled in after the
 * link by tools/fwident.py stamp; the bootloader refuses an unstamped image. */
const app_info_t g_app_info __attribute__((used, section(".isr_vector"))) = {
    .magic         = APP_INFO_MAGIC,
    .layout        = APP_INFO_LAYOUT,
    .size          = sizeof(app_info_t),
    .version       = APP_VERSION,
    .device        = APP_DEVICE,
    .bl_layout_min = 2,
    .bl_features   = FW_BL_FEAT_CDC_DFU,
    .image_size    = APP_INFO_UNSTAMPED,
    .image_crc     = APP_INFO_UNSTAMPED,
    .rev           = APP_GIT_REV,
};
