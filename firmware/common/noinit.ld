/* Linker script to configure memory regions. */

SEARCH_DIR(.)
GROUP(-lgcc -lc -lnosys)

MEMORY
{
  /* Put a noinit region at RAM. 0x5800 (22KB) holds the current retained users (MIFARE auth logs, logflash,
   * the interactive LF trace). The freed 0x2800 (10KB) goes to the application's own RAM region below, which
   * is what standalone builds overflow -- a separate budget from this one.
   *
   * logflash's own ring (LF_RAM_SIZE, logflash.c) was briefly raised to 8192 without a real build to check it
   * against (2026-12-25) and overflowed THIS region by a confirmed 4416 bytes on a real link, even with no
   * standalone modes -- i.e. with MIFARE auth logs + the LF trace alone taking ~18752 bytes of this region,
   * not the ~20.3KB/~1.7KB-headroom figures this comment used to give (those were never confirmed against an
   * actual map file either). LF_RAM_SIZE is now 3072, leaving ~700 bytes of headroom by that same real number;
   * re-derive from a real link's overflow (or a map file) rather than trusting either set of figures blindly
   * if logflash or the other two retained users change size again. */
  NOINIT (rwx) : ORIGIN = 0x2003a800, LENGTH = 0x5800
}

SECTIONS
{
  .noinit (NOLOAD):
  {
    /* place all symbols in input sections that start with .noinit */
    KEEP(*(*.noinit*))
  } > NOINIT

  /* Region bounds for the first-power wipe (app_main.c). */
  PROVIDE(__noinit_region_start = ORIGIN(NOINIT));
  PROVIDE(__noinit_region_end   = ORIGIN(NOINIT) + LENGTH(NOINIT));
}