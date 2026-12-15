/* Unsigned in-place app write over the CDC serial DFU port (no Secure DFU).
 * Same flash path as UF2 drag-and-drop; CRC32 readback, then the app
 * identity check (device, bootloader compatibility, stamped CRC). */
#ifndef RAW_APP_WRITE_H__
#define RAW_APP_WRITE_H__

#include <stdint.h>

#include "nrf_dfu_types.h"  /* nrf_dfu_observer_t */

#define RAW_APP_OP_BEGIN      0xD0  /* len(u32) + crc32(u32) */
#define RAW_APP_OP_WRITE      0xD1  /* offset(u32) + data */
#define RAW_APP_OP_COMMIT     0xD2  /* magic(u32) */
#define RAW_APP_COMMIT_MAGIC  0x52415721UL  /* "RAW!" */
#define RAW_APP_COMMIT_FORCE  0x52415746UL  /* "RAWF": skip the identity check */

typedef enum
{
    RAW_APP_OK = 0,
    RAW_APP_ERR_STATE,
    RAW_APP_ERR_LEN,
    RAW_APP_ERR_CRC,
    RAW_APP_ERR_MAGIC,
    RAW_APP_ERR_VERIFY,   /* identity/CRC check failed, see raw_app_verify_err() */
} raw_app_err_t;

/* fw_err_t of the last RAW_APP_ERR_VERIFY, for the transport's reply. */
uint8_t raw_app_verify_err(void);


/* Opcode entry: checks payload length, decodes, runs BEGIN/WRITE/COMMIT.
 * COMMIT resets the device on success. */
raw_app_err_t raw_app_handle(uint8_t op, uint8_t const * p, uint16_t n);

/* Shares the transport's DFU observer so each page write can ping the
 * bootloader's inactivity timer (see uf2_set_observer in uf2_ghostfat.c --
 * same mechanism, this path just never hooked it up). Without this the
 * raw opcodes above never reset NRF_BL_DFU_INACTIVITY_TIMEOUT_MS, so a
 * transfer longer than that timeout reboots mid-upload regardless of
 * progress. */
void raw_app_set_observer(nrf_dfu_observer_t observer);

#endif
