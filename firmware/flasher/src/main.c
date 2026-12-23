/*
 * Standalone mass-storage flasher. Lives at FLASHER_BASE, outside the app and
 * the bootloader, so it can rewrite either. The app loads and starts it
 * (hw flasher). Runs without the SoftDevice.
 */
#include <string.h>

#include "app_usbd.h"
#include "app_usbd_core.h"
#include "app_usbd_msc.h"
#include "app_usbd_serial_num.h"
#include "crc32.h"
#include "nrf.h"
#include "nrf_delay.h"
#include "nrf_dfu_types.h"
#include "nrf_drv_clock.h"
#include "nrf_drv_power.h"
#include "nrf_gpio.h"
#include "nrf_mbr.h"
#include "nrf_nvmc.h"

#include "flasher_core.h"
#include "flasher_layout.h"
#include "fw_ident.h"
#include "hw_connect.h"

#define SETTINGS_ADDR      0x000FF000UL
#define SETTINGS_BACKUP    0x000FE000UL
#define CONFIRM_MS         30000u
#define NO_USB_TICKS       500u      /* 5 s */

#if defined(PROJECT_CHAMELEON_ULTRA)
#define DEVICE_ID          FW_DEV_ULTRA
#else
#define DEVICE_ID          FW_DEV_LITE
#endif

static volatile bool m_removed;

/* The app's watchdog keeps running across the reset into here. */
static void wdt_feed(void) {
    for (uint32_t i = 0; i < 8; i++) {
        NRF_WDT->RR[i] = WDT_RR_RR_Reload;
    }
}

/* SDK asserts: restart, the app is the next thing to boot. */
void app_error_handler_bare(uint32_t error_code) {
    (void)error_code;
    NVIC_SystemReset();
}

/* ---- flash --------------------------------------------------------------- */

void fl_hal_erase(uint32_t page) {
    wdt_feed();
    nrf_nvmc_page_erase(page);
}

void fl_hal_write(uint32_t addr, const void *data, uint32_t len) {
    wdt_feed();
    nrf_nvmc_write_bytes(addr, data, len);
}

const uint8_t *fl_hal_ptr(uint32_t addr) {
    return (const uint8_t *)addr;
}

/* ---- bootloader settings ------------------------------------------------- */

static nrf_dfu_settings_t m_settings __attribute__((aligned(4)));

static void settings_store(void) {
    m_settings.boot_validation_app.type = NO_VALIDATION;
    m_settings.boot_validation_crc = crc32_compute(
            (const uint8_t *)&m_settings.boot_validation_softdevice,
            3u * sizeof(boot_validation_t), NULL);
    m_settings.crc = crc32_compute((const uint8_t *)&m_settings + 4,
                                   offsetof(nrf_dfu_settings_t, init_command) - 4, NULL);
    const uint32_t pages[] = { SETTINGS_ADDR, SETTINGS_BACKUP };
    for (uint32_t i = 0; i < 2; i++) {
        fl_hal_erase(pages[i]);
        fl_hal_write(pages[i], &m_settings, (sizeof(m_settings) + 3u) & ~3u);
    }
}

void fl_hal_app_invalidate(void) {
    memcpy(&m_settings, (const void *)SETTINGS_ADDR, sizeof(m_settings));
    m_settings.bank_0.bank_code = NRF_DFU_BANK_INVALID;
    m_settings.bank_1.bank_code = NRF_DFU_BANK_INVALID;
    settings_store();
}

static void app_commit(uint32_t size) {
    m_settings.bank_0.bank_code  = NRF_DFU_BANK_VALID_APP;
    m_settings.bank_0.image_size = size;
    m_settings.bank_0.image_crc  = 0;
    settings_store();
}

/* ---- USB ----------------------------------------------------------------- */

static nrf_block_dev_ev_handler m_blk_handler;
static void const              *m_blk_context;

static const nrf_block_dev_geometry_t m_geometry = {
    .blk_count = FL_TOTAL_SECTORS,
    .blk_size  = FL_SECTOR,
};

static const nrf_block_dev_info_strings_t m_strings = {
    .p_vendor   = "Sec1",
    .p_product  = "CU-Flasher",
    .p_revision = "1.0 ",
};

static void blk_event(nrf_block_dev_t const *dev, nrf_block_dev_event_type_t type,
                      nrf_block_req_t const *req) {
    if (m_blk_handler) {
        nrf_block_dev_event_t ev = {
            .ev_type = type, .result = NRF_BLOCK_DEV_RESULT_SUCCESS,
            .p_blk_req = req, .p_context = m_blk_context,
        };
        m_blk_handler(dev, &ev);
    }
}

static ret_code_t blk_init(nrf_block_dev_t const *dev, nrf_block_dev_ev_handler handler, void const *ctx) {
    m_blk_handler = handler;
    m_blk_context = ctx;
    blk_event(dev, NRF_BLOCK_DEV_EVT_INIT, NULL);
    return NRF_SUCCESS;
}

static ret_code_t blk_uninit(nrf_block_dev_t const *dev) {
    blk_event(dev, NRF_BLOCK_DEV_EVT_UNINIT, NULL);
    m_blk_handler = NULL;
    return NRF_SUCCESS;
}

static ret_code_t blk_read(nrf_block_dev_t const *dev, nrf_block_req_t const *req) {
    for (uint32_t i = 0; i < req->blk_count; i++) {
        fl_core_read(req->blk_id + i, (uint8_t *)req->p_buff + i * FL_SECTOR);
    }
    blk_event(dev, NRF_BLOCK_DEV_EVT_BLK_READ_DONE, req);
    return NRF_SUCCESS;
}

static ret_code_t blk_write(nrf_block_dev_t const *dev, nrf_block_req_t const *req) {
    for (uint32_t i = 0; i < req->blk_count; i++) {
        fl_core_write(req->blk_id + i, (const uint8_t *)req->p_buff + i * FL_SECTOR);
    }
    blk_event(dev, NRF_BLOCK_DEV_EVT_BLK_WRITE_DONE, req);
    return NRF_SUCCESS;
}

static ret_code_t blk_ioctl(nrf_block_dev_t const *dev, nrf_block_dev_ioctl_req_t req, void *data) {
    (void)dev;
    if (req == NRF_BLOCK_DEV_IOCTL_REQ_CACHE_FLUSH) {
        if (data) *(bool *)data = true;
        return NRF_SUCCESS;
    }
    if (req == NRF_BLOCK_DEV_IOCTL_REQ_INFO_STRINGS) {
        if (data) *(const nrf_block_dev_info_strings_t **)data = &m_strings;
        return NRF_SUCCESS;
    }
    return NRF_ERROR_NOT_SUPPORTED;
}

static nrf_block_dev_geometry_t const *blk_geometry(nrf_block_dev_t const *dev) {
    (void)dev;
    return &m_geometry;
}

static const struct nrf_block_dev_ops_s m_ops = {
    .init = blk_init, .uninit = blk_uninit, .read_req = blk_read,
    .write_req = blk_write, .ioctl = blk_ioctl, .geometry = blk_geometry,
};

static const nrf_block_dev_t m_blockdev = { .p_ops = &m_ops };

static void msc_event(app_usbd_class_inst_t const *inst, app_usbd_msc_user_event_t event) {
    (void)inst;
    (void)event;
}

APP_USBD_MSC_GLOBAL_DEF(m_msc, 0, msc_event, (NRF_DRV_USBD_EPIN1, NRF_DRV_USBD_EPOUT1),
                        (&m_blockdev), FL_SECTOR);

static void usb_event(app_usbd_event_type_t event) {
    switch (event) {
        case APP_USBD_EVT_STOPPED:        app_usbd_disable(); break;
        case APP_USBD_EVT_POWER_DETECTED:
            if (!nrf_drv_usbd_is_enabled()) app_usbd_enable();
            break;
        case APP_USBD_EVT_POWER_REMOVED:  app_usbd_stop(); m_removed = true; break;
        case APP_USBD_EVT_POWER_READY:    app_usbd_start(); break;
        default: break;
    }
}

static void usb_init(void) {
    static const app_usbd_config_t config = { .ev_state_proc = usb_event };
    APP_ERROR_CHECK(nrf_drv_clock_init());
    APP_ERROR_CHECK(nrf_drv_power_init(NULL));
    app_usbd_serial_num_generate();
    APP_ERROR_CHECK(app_usbd_init(&config));
    APP_ERROR_CHECK(app_usbd_class_append(app_usbd_msc_class_inst_get(&m_msc)));
    APP_ERROR_CHECK(app_usbd_power_events_enable());
}

/* ---- UI ------------------------------------------------------------------ */

static void leds(bool on) {
    uint32_t *pins = hw_get_led_array();
    for (uint32_t i = 0; i < MAX_LED_NUM; i++) {
        nrf_gpio_pin_write(pins[i], on);
    }
}

static bool button_down(void) {
    return nrf_gpio_pin_read(BUTTON_1) || nrf_gpio_pin_read(BUTTON_2);
}

static void buttons_init(void) {
    nrf_gpio_cfg_input(BUTTON_1, BUTTON_PULL);
    nrf_gpio_cfg_input(BUTTON_2, BUTTON_PULL);
}

/* Keep USB served for `ms`. */
static void serve(uint32_t ms) {
    while (ms--) {
        while (app_usbd_event_queue_process()) {}
        wdt_feed();
        nrf_delay_ms(1);
    }
}

static void reboot(void) {
    app_usbd_disable();
    nrf_delay_ms(20);
    NVIC_SystemReset();
}

/* ---- bootloader install -------------------------------------------------- */

static bool mbr_ready(void) {
    uint32_t bl = *(volatile uint32_t *)MBR_BOOTLOADER_ADDR;
    if (bl == 0xFFFFFFFFu) bl = *(volatile uint32_t *)MBR_UICR_BOOTLOADER_ADDR;
    return bl == FL_BL_BASE &&
           (*(volatile uint32_t *)MBR_PARAM_PAGE_ADDR != 0xFFFFFFFFu ||
            *(volatile uint32_t *)MBR_UICR_PARAM_PAGE_ADDR != 0xFFFFFFFFu);
}

/* A button that is released, then pressed, within CONFIRM_MS. */
static bool confirmed(void) {
    bool released = false;
    for (uint32_t t = 0; t < CONFIRM_MS; t += 20) {
        if (!button_down()) {
            released = true;
        } else if (released) {
            return true;
        }
        leds((t / 100) & 1);
        serve(18);
    }
    return false;
}

static void install_boot(void) {
    const char *why = fl_core_check_boot(DEVICE_ID);
    if (!why && !mbr_ready()) why = "MBR not set up for bootloader update";
    if (!why && !confirmed()) why = "not confirmed";
    if (why) {
        fl_core_fail(why);
        return;
    }
    uint32_t words = (fl_core_size() + 3u) / 4u;
    app_usbd_disable();
    nrf_delay_ms(20);
    /* The MBR takes over the interrupts: none of ours may be left enabled.
     * PRIMASK stays clear, the MBR call is an SVC. */
    for (uint32_t i = 0; i < 8; i++) {
        NVIC->ICER[i] = 0xFFFFFFFFu;
        NVIC->ICPR[i] = 0xFFFFFFFFu;
    }
    wdt_feed();
    sd_mbr_command_t cmd = {
        .command = SD_MBR_COMMAND_COPY_BL,
        .params.copy_bl.bl_src = (uint32_t *)FL_STAGE_BASE,
        .params.copy_bl.bl_len = words,
    };
    (void)sd_mbr_command(&cmd);   /* returns only on error */
    NVIC_SystemReset();
}

static void install_app(void) {
    serve(500);                    /* let the host finish its writes */
    if (fl_core_state() != FL_APP_READY) return;
    const char *why = fl_core_check_app(DEVICE_ID);
    if (why) {
        fl_core_fail(why);
        return;
    }
    app_commit((fl_core_size() + 3u) & ~3u);
    reboot();
}

int main(void) {
    wdt_feed();
    hw_connect_init();
    init_leds();
    buttons_init();
    usb_init();

    bool armed = false;            /* leave on a press, not on a held button */
    uint32_t tick = 0;
    uint32_t no_usb = 0;
    for (;;) {
        serve(10);
        tick++;
        fl_state_t s = fl_core_state();
        if (s == FL_APP_READY) {
            install_app();
        } else if (s == FL_BOOT_READY) {
            install_boot();
        } else if (s == FL_RECEIVING) {
            leds((tick / 5) & 1);
        } else {
            /* one blink a second when idle, three on error */
            uint32_t p = tick % 100;
            leds(s == FL_ERROR ? (p < 60 && (p / 10) % 2 == 0) : p < 50);
            if (!button_down()) {
                armed = true;
            } else if (armed) {
                reboot();
            }
        }
        /* don't sit on battery without a cable */
        no_usb = (NRF_POWER->USBREGSTATUS & POWER_USBREGSTATUS_VBUSDETECT_Msk) ? 0 : no_usb + 1;
        if (m_removed || no_usb > NO_USB_TICKS) {
            reboot();
        }
    }
}
