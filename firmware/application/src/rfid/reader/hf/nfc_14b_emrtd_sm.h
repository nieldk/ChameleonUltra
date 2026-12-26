#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ICAO 9303-11 9.8 secure messaging (AES-128), over the T=CL session PACE
 * leaves open. The field stays on between USB commands until stopped. */

/* Plaintext per READ BINARY: the protected reply fits NFCB_SM_RESP_BYTES. */
#define NFCB_SM_READ_BYTES 223u
#define NFCB_SM_RESP_BYTES 256u

/* Take over the open session with the PACE session keys, SSC = 0. */
void nfcb_sm_start(const uint8_t *ks_enc, const uint8_t *ks_mac, size_t key_len);
/* Wipe keys and close the field. No-op if not active. */
void nfcb_sm_stop(void);
bool nfcb_sm_active(void);
/* Main loop: stop after 5 s without a command. */
void nfcb_sm_poll(void);

/* Protected SELECT (data_len 1..15). False: no reply, bad MAC or plain SW. */
bool nfcb_sm_select(uint8_t p1, const uint8_t *data, size_t data_len, uint16_t *sw);
/* Protected READ BINARY, le <= NFCB_SM_READ_BYTES. out holds le bytes. */
bool nfcb_sm_read(uint16_t offset, uint8_t le, uint8_t *out, size_t *out_len, uint16_t *sw);
