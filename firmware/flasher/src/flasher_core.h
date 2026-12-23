/* UF2 receiver and virtual FAT12 drive. No SDK dependencies (host-testable). */
#ifndef FLASHER_CORE_H__
#define FLASHER_CORE_H__

#include <stdbool.h>
#include <stdint.h>

#define FL_SECTOR          512u
#define FL_TOTAL_SECTORS   16000u

typedef enum {
    FL_IDLE,        /* nothing received */
    FL_RECEIVING,
    FL_APP_READY,   /* all app blocks written, not yet committed */
    FL_BOOT_READY,  /* all bootloader blocks staged, not yet checked */
    FL_ERROR,
} fl_state_t;

/* Provided by the platform. */
void           fl_hal_erase(uint32_t page);
void           fl_hal_write(uint32_t addr, const void *data, uint32_t len);  /* whole words */
const uint8_t *fl_hal_ptr(uint32_t addr);
void           fl_hal_app_invalidate(void);

void       fl_core_read(uint32_t lba, uint8_t *buf);
void       fl_core_write(uint32_t lba, const uint8_t *buf);
fl_state_t fl_core_state(void);
uint32_t   fl_core_size(void);               /* bytes from the image base */
void       fl_core_fail(const char *why);    /* also allows a new copy */
const char *fl_core_error(void);

/* NULL if the finished image may be installed, else the reason. */
const char *fl_core_check_app(uint32_t device);
const char *fl_core_check_boot(uint32_t device);

#endif
