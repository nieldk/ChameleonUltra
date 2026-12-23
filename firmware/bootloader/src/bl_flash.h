/* Direct NVMC access to the app area and the DFU settings pages. */
#ifndef BL_FLASH_H__
#define BL_FLASH_H__

#include <stdbool.h>
#include <stdint.h>

#define BL_APP_START    0x00027000UL
#define BL_APP_END      0x000F3000UL

/* False if the SoftDevice cannot be stopped. */
bool bl_flash_claim(void);

/* App area only. Erases a page when the write starts on its boundary. */
bool bl_flash_write(uint32_t addr, const void *data, uint32_t len);

/* Write s_dfu_settings to the settings and backup pages. */
void bl_settings_store(void);

#endif
