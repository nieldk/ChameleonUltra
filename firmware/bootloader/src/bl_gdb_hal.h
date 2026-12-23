/* Hardware access used by bl_gdb.c. */
#ifndef BL_GDB_HAL_H__
#define BL_GDB_HAL_H__

#include <stdbool.h>
#include <stdint.h>

#define HAL_PAGE_SIZE     4096u
#define HAL_FLASH_SIZE    0x00100000u
#define HAL_UICR_BASE     0x10001000u
#define HAL_UICR_SIZE     0x1000u

void hal_read(uint32_t addr, void *dst, uint32_t len);
/* RAM/peripheral store; flash and UICR are programmed (bits 1->0 only). */
void hal_write(uint32_t addr, const void *src, uint32_t len);
void hal_erase(uint32_t page);
/* Rewrite the marked pages from a RAM routine, then reset. */
void hal_commit_reset(const uint32_t *addrs, const uint8_t *const *data, uint32_t n);
/* Program UICR to match img, erasing it all first if asked. */
void hal_uicr_write(const uint32_t *img, bool erase);
void hal_app_invalidate(void);
void hal_app_valid(uint32_t size);
/* App about to be patched in place: drop the boot CRC check. */
void hal_app_patched(void);
void hal_debug_request(void);
void hal_reset(void);
void hal_delay_ms(uint32_t ms);

#endif
