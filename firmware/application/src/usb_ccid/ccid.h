/*
 * ccid.h - USB CCID PC/SC reader emulation (ACR122U-style), standalone mode.
 *
 * Needs STANDALONE_ACR122U=1 (TinyUSB build, see usb_main_tusb.c). The CU
 * presents itself as a generic CCID/PC/SC contactless reader with one slot
 * that is always "card present" whenever the HF reader can see a MIFARE
 * Classic/Ultralight tag; CU itself is the reader, not the tag.
 *
 * Two command layers are accepted on PC_to_RDR_XfrBlock, matching what a
 * real ACR122U does:
 *   - standard PC/SC pseudo-APDUs (FF CA/B0/D6/86/82, FF 00 40 LED/buzzer)
 *     translated directly to the native MIFARE reader calls in rc522.h.
 *   - raw PN532 "Direct Transmit" passthrough (FF 00 00 00 Lc <PN532 frame>),
 *     emulating the PN532 host-link frame protocol and a small command
 *     subset (GetFirmwareVersion/SAMConfiguration/RFConfiguration stubs,
 *     InListPassiveTarget/InDataExchange/InDeselect/InRelease wired to the
 *     same native calls).
 *
 * See ccid_apdu.c for the command translation; this file is the USB-facing
 * bulk transport (TinyUSB custom class driver) and ATR synthesis.
 */
#ifndef CCID_H
#define CCID_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* Registered with TinyUSB via usbd_app_driver_get_cb(); called once from
 * usb_main_tusb.c before tud_init(). */
void ccid_class_driver_init(void);

/* Arm/disarm the emulated reader (mirrors usbnet_enable()'s shape). While
 * armed the HF antenna is under CCID's control -- no other reader mode
 * should run at the same time. */
void ccid_enable(bool on);
bool ccid_active(void);

/* Status line for `standalone status`; same (char*, size_t)->size_t shape
 * as the other modes' get_status (see app_standalone.h). */
size_t ccid_get_status(char *out, size_t out_max);

/* ---- Implemented in ccid_apdu.c, called from ccid.c's XfrBlock handler ---
 * in:  apdu/Lc as received (standard pseudo-APDU or raw Direct Transmit
 *      wrapper, both start with the FF 00.. class byte from the host).
 * out: response bytes (APDU response incl. SW1SW2, or PN532 frame bytes for
 *      the passthrough path) written to out, *out_len set.
 * Returns false only on a malformed request this layer can't parse at all;
 * true always writes some valid frame/APDU response (success or an error
 * SW/PN532 status), which is what a real reader does too. */
bool ccid_apdu_handle(const uint8_t *apdu, uint32_t apdu_len,
                      uint8_t *out, uint32_t *out_len, uint32_t out_cap);

/* Shared tag-session state, set by ccid_apdu.c's IccPowerOn/InListPassiveTarget
 * handling, read by ccid.c for ATR synthesis and by `standalone status`. */
typedef struct {
    bool    present;      /* a tag answered select since the last power-on */
    uint8_t uid[10];
    uint8_t uid_len;
    uint8_t sak;
    uint8_t atqa[2];
} ccid_tag_session_t;

ccid_tag_session_t *ccid_session(void);

/* Reset+antenna-on+scan for one tag; fills *out on success. Used both by
 * IccPowerOn and by GetSlotStatus's own presence poll (see ccid.c) -- a
 * real CCID reader's GetSlotStatus must detect a tag on its own, since a
 * PC/SC host's IFDHICCPresence polling loop calls GetSlotStatus to decide
 * whether to send IccPowerOn in the first place. */
bool ccid_apdu_select_for_poweron(ccid_tag_session_t *out);

/* Build a PC/SC Part 3 ATR for the current session's tag into atr[]
 * (caller-sized, 32 bytes is enough for every case here). Returns the
 * length written. */
uint32_t ccid_build_atr(uint8_t *atr, uint32_t atr_cap);

/* ---------------------------------------------------------------------
 * USB descriptor bytes
 *
 * CCID class descriptor values below are copied from a real ACR122U's
 * descriptor dump (opensource.apple.com's SmartcardCCID driver reader
 * table), not invented: bcdCCID 1.00, 1 slot, 5.0/3.0/1.8V, T=1 only,
 * 4.000 MHz clock, 10752 bps default / 250000 bps max data rate, max
 * IFSD 256, dwFeatures 0x00020040 (automatic parameter negotiation +
 * short APDU level exchange -- so this CCID never needs to answer
 * GetParameters/SetParameters/T0APDU for real; see ccid.c), max
 * message length 271 bytes.
 *
 * Deliberately 2 endpoints (bulk OUT/IN only), no interrupt-IN. The CCID
 * spec (1.1 S 5.2.3) only requires the interrupt pipe for a reader that
 * actually sends RDR_to_PC_NotifySlotChange on it; this one doesn't, and
 * declaring the endpoint anyway is actively harmful under libccid/pcscd:
 * bNumEndpoints==3 makes ifdhandler.c advertise TAG_IFD_POLLING_THREAD,
 * switching pcscd from its own periodic GetSlotStatus polling (what
 * ccid_apdu_select_for_poweron()'s live probe in ccid.c is built for)
 * to blocking on InterruptRead() and auto-power-off between client
 * reads. With nothing ever written to that endpoint, pcscd parks there
 * forever and reports the slot permanently removed a few seconds after
 * the first IccPowerOn/ATR -- confirmed against ifdhandler.c upstream
 * (LudovicRousseau/CCID): IFDHGetCapabilities() only exposes IFDHPolling
 * when bNumEndpoints==3. Dropping to 2 endpoints keeps pcscd on its
 * built-in polling path instead. */
#define CCID_BULK_BUF_SIZE   271u   /* dwMaxCCIDMessageLength above */

#define CCID_CLASS_DESC_LEN  54u

#define TUD_CCID_DESC_LEN  (9 + CCID_CLASS_DESC_LEN + 7 + 7)

/* itfnum, stridx, ep_out, ep_in (bulk, epsize bytes). No interrupt-IN --
 * see the comment above. */
#define TUD_CCID_DESCRIPTOR(itfnum, stridx, ep_out, ep_in, epsize) \
  /* Interface */ \
  9, TUSB_DESC_INTERFACE, itfnum, 0, 2, 0x0B, 0x00, 0x00, stridx, \
  /* CCID class descriptor (bcdCCID=1.00) */ \
  CCID_CLASS_DESC_LEN, 0x21, U16_TO_U8S_LE(0x0100), \
  0x00,             /* bMaxSlotIndex */ \
  0x07,             /* bVoltageSupport: 5.0/3.0/1.8V */ \
  U32_TO_U8S_LE(0x00000002), /* dwProtocols: T=1 */ \
  U32_TO_U8S_LE(4000),       /* dwDefaultClock (kHz) */ \
  U32_TO_U8S_LE(4000),       /* dwMaximumClock (kHz) */ \
  0x00,             /* bNumClockSupported */ \
  U32_TO_U8S_LE(10752),      /* dwDataRate (bps) */ \
  U32_TO_U8S_LE(250000),     /* dwMaxDataRate (bps) */ \
  0x00,             /* bNumDataRatesSupported */ \
  U32_TO_U8S_LE(256),        /* dwMaxIFSD */ \
  U32_TO_U8S_LE(0x00000000), /* dwSynchProtocols */ \
  U32_TO_U8S_LE(0x00000000), /* dwMechanical */ \
  U32_TO_U8S_LE(0x00020040), /* dwFeatures: auto param negotiation, short APDU */ \
  U32_TO_U8S_LE(CCID_BULK_BUF_SIZE), /* dwMaxCCIDMessageLength */ \
  0x00,             /* bClassGetResponse */ \
  0x00,             /* bClassEnvelope */ \
  U16_TO_U8S_LE(0x0000),     /* wLcdLayout: none */ \
  0x00,             /* bPINSupport: none */ \
  0x01,             /* bMaxCCIDBusySlots */ \
  /* Bulk OUT/IN */ \
  7, TUSB_DESC_ENDPOINT, ep_out, TUSB_XFER_BULK, U16_TO_U8S_LE(epsize), 0, \
  7, TUSB_DESC_ENDPOINT, ep_in,  TUSB_XFER_BULK, U16_TO_U8S_LE(epsize), 0

#endif
