/* GDB RSP server on the bootloader's CDC port. Every address is writable,
 * MBR, SoftDevice and bootloader included. No execution control. */
#ifndef BL_GDB_H__
#define BL_GDB_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void (*bl_gdb_tx_t)(const void *data, size_t len);

/* Select GDB mode. Call before the DFU transport starts. */
void bl_gdb_enable(void);
bool bl_gdb_active(void);

/* Feed CDC RX bytes; replies go to tx. */
void bl_gdb_rx(const uint8_t *data, size_t len, bl_gdb_tx_t tx);

/* Call from the main loop: commits staged MBR/bootloader pages, resets. */
void bl_gdb_poll(void);

#endif
