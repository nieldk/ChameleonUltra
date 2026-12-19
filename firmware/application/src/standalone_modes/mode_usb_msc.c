/*
 * mode_usb_msc.c
 *
 * Standalone mode: read-only USB data drive (INFO.TXT, MODExx.BIN) with the
 * stored standalone results, see usb_msc_data.c.
 *
 * Armed, the drive is attached to the USB device. Config (2 bytes):
 * u8 version=1, u8 flags; flags bit0 = auto (attach on every USB attach,
 * beside any other mode). With USB already attached, the change applies at
 * the next USB attach.
 *
 * Needs USB_MSC_DATA=1 (nRF SDK USB stack).
 */

#include "app_standalone.h"
#include "usb_msc_data.h"

#define CFG_AUTO (1u << 0)

static bool cfg_auto(const uint8_t *cfg, size_t cfg_len) {
    return cfg != NULL && cfg_len >= 2 && cfg[0] == 1 && (cfg[1] & CFG_AUTO);
}

void usb_msc_data_boot(void) {
    uint8_t cfg[16];
    size_t  n = 0;
    if (app_standalone_get_config(STANDALONE_MODE_USB_MSC, cfg, sizeof(cfg), &n) != STANDALONE_RC_OK) n = 0;
    usb_msc_data_set_auto(cfg_auto(cfg, n));
}

static void on_config(const uint8_t *cfg, size_t cfg_len) {
    usb_msc_data_set_auto(cfg_auto(cfg, cfg_len));
}

static standalone_rc_t on_enter(const uint8_t *cfg, size_t cfg_len) {
    usb_msc_data_set_auto(cfg_auto(cfg, cfg_len));
    usb_msc_data_set_armed(true);
    return STANDALONE_RC_OK;
}

static standalone_rc_t on_exit(void) {
    usb_msc_data_set_armed(false);      /* stays attached if auto is on */
    return STANDALONE_RC_OK;
}

static standalone_rc_t on_button(standalone_button_evt_t evt) {
    (void)evt;
    return STANDALONE_RC_OK;
}

const standalone_mode_iface_t mode_usb_msc_iface = {
    .id         = STANDALONE_MODE_USB_MSC,
    .name       = "usb_msc",
    .on_enter   = on_enter,
    .on_exit    = on_exit,
    .on_button  = on_button,
    .get_status = usb_msc_data_get_status,
    .on_config  = on_config,
};
