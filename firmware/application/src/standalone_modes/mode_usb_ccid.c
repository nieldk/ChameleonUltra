/*
 * mode_usb_ccid.c
 *
 * Standalone mode: USB CCID PC/SC reader emulation (ACR122U-style). While
 * armed the device re-enumerates with an extra CCID interface alongside the
 * CDC serial port; a PC/SC stack (Windows' inbox CCID driver, pcsc-lite on
 * Linux/macOS) sees a MIFARE Classic reader with one always-present slot.
 * See usb_ccid/ccid.c and ccid_apdu.c for the USB/command-translation
 * detail. No config: the emulation always exposes a single slot at the
 * firmware's HF antenna, there is nothing per-session to set.
 *
 * Needs STANDALONE_USB_CCID=1 (TinyUSB build, see usb_main_tusb.c; cannot
 * be combined with STANDALONE_USB_NET=1 yet).
 */

#include "app_standalone.h"
#include "usb_main.h"
#include "usb_ccid/ccid.h"

#include "nrf_log.h"

static standalone_rc_t on_enter(const uint8_t *cfg, size_t cfg_len) {
    (void)cfg;
    (void)cfg_len;
    usbccid_enable(true);
    NRF_LOG_INFO("usb_ccid: armed, PC/SC reader after re-enumeration");
    return STANDALONE_RC_OK;
}

static standalone_rc_t on_exit(void) {
    usbccid_enable(false);
    NRF_LOG_INFO("usb_ccid: disarmed");
    return STANDALONE_RC_OK;
}

static standalone_rc_t on_button(standalone_button_evt_t evt) {
    (void)evt;   /* no on-device action */
    return STANDALONE_RC_OK;
}

const standalone_mode_iface_t mode_usb_ccid_iface = {
    .id              = STANDALONE_MODE_USB_CCID,
    .name            = "usb_ccid",
    .writes_tag      = false,
    .writes_slot     = false,
    .wants_tick      = false,
    .on_enter        = on_enter,
    .on_exit         = on_exit,
    .on_button       = on_button,
    .on_tick         = NULL,
    .get_result_size = NULL,
    .read_result     = NULL,
    .clear_result    = NULL,
    .ensure_loaded   = NULL,
    .get_status      = ccid_get_status,
    .on_config       = NULL,
};
