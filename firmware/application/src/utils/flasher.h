/* Loader for the standalone UF2 flasher (firmware/flasher). */
#pragma once

#include <stdbool.h>

/* First thing in main(): jump into the flasher if it was requested. */
void flasher_boot_check(void);

/* Write the flasher to flash and request it for the next boot. Overwrites the
 * debug log ring. The caller resets. */
bool flasher_prepare(void);
