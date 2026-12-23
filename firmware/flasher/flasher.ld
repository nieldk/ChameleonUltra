/* Flasher: 28 KB at 0xBF000 (see src/flasher_layout.h). */

SEARCH_DIR(.)
GROUP(-lgcc -lc -lnosys)

MEMORY
{
  FLASH (rx) : ORIGIN = 0xBF000, LENGTH = 0x7000
  RAM (rwx) :  ORIGIN = 0x20004000, LENGTH = 0x34000
}

SECTIONS
{
  . = ALIGN(4);
  .mem_section_dummy_ram :
  {
  }
} INSERT AFTER .data;

SECTIONS
{
  .mem_section_dummy_rom :
  {
  }
} INSERT AFTER .text

INCLUDE "nrf_common.ld"
