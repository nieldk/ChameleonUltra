#pragma once
#include <stdint.h>

/* REQB/WUPB + ATQB, single blocking exchange. Returns STATUS_HF_TAG_OK with
 * *out_len (always 14, NFCB_ATQB_BYTES) bytes of ATQB in out_atqb, or
 * STATUS_HF_TAG_NO / STATUS_HF_ERR_STAT. Caller must hold DEVICE_MODE_READER
 * the same way hf14a scan does; this takes the SPI bus away from the normal
 * pcd_14a_reader driver for the duration and hands it back before returning. */
uint16_t nfcb_reader_scan(uint8_t *out_atqb, uint8_t *out_len);
