/*
 * mode_acr122u.c
 *
 * Standalone mode: emulate an ACS ACR122U PC/SC reader over USB CCID. While
 * armed the device re-enumerates with an extra CCID interface alongside the
 * CDC serial port; a PC/SC stack (Windows' inbox CCID driver, pcsc-lite on
 * Linux/macOS) sees a MIFARE Classic reader with one always-present slot.
 * See usb_ccid/ccid.c and ccid_apdu.c for the USB/command-translation
 * detail. No config: the emulation always exposes a single slot at the
 * firmware's HF antenna, there is nothing per-session to set.
 *
 * Needs STANDALONE_ACR122U=1 (TinyUSB build, see usb_main_tusb.c; cannot
 * be combined with STANDALONE_USB_NET=1 yet).
 */

#include "app_standalone.h"
#include "usb_main.h"
#include "usb_ccid/ccid.h"
#include "rc522.h"          /* pcd_14a_reader_antenna_off */
#include "rfid_main.h"      /* reader_mode_enter, tag_mode_enter, get_device_mode */

#include "nrf_log.h"

static standalone_rc_t on_enter(const uint8_t *cfg, size_t cfg_len) {
    (void)cfg;
    (void)cfg_len;
    /* Every other mode that touches the PCD reader (mode_authtrace.c's
     * acquire_reader_mode(), mode_dict_check.c's on_button()) switches into
     * DEVICE_MODE_READER first -- this is what actually powers READER_POWER,
     * routes HF_ANT_SEL to the RC522, and runs pcd_14a_reader_init(). This
     * mode never did, so every pcd_14a_reader_reset()/scan_auto() call in
     * usb_ccid/ccid_apdu.c was running against a reader that was never
     * properly brought up. */
    if (get_device_mode() != DEVICE_MODE_READER) {
        reader_mode_enter();
    }
    usbccid_enable(true);
    NRF_LOG_INFO("acr122u: armed, PC/SC reader after re-enumeration");
    return STANDALONE_RC_OK;
}

static standalone_rc_t on_exit(void) {
    usbccid_enable(false);
    /* Mirror mode_authtrace.c's release_reader_mode(): antenna off, then
     * back to normal tag-emulation idle posture. */
    pcd_14a_reader_antenna_off();
    tag_mode_enter();
    NRF_LOG_INFO("acr122u: disarmed");
    return STANDALONE_RC_OK;
}

static standalone_rc_t on_button(standalone_button_evt_t evt) {
    (void)evt;   /* no on-device action */
    return STANDALONE_RC_OK;
}

const standalone_mode_iface_t mode_acr122u_iface = {
    .id              = STANDALONE_MODE_ACR122U,
    .name            = "acr122u",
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
