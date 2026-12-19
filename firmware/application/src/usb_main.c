#include "usb_main.h"
#include "syssleep.h"
#include "dataframe.h"
#include "usb_msc_data.h"
#if CONFIG_STANDALONE_GDB_GATEWAY
#include "gdb_rsp.h"
#endif

#include "nrf_soc.h"
#include "nrf_delay.h"
#include "app_usbd.h"
#include "app_usbd_cdc_acm.h"
#include "app_usbd_core.h"
#include "app_usbd_serial_num.h"
#include "app_usbd_string_desc.h"

#define NRF_LOG_MODULE_NAME usb_cdc
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

// USB DEFINES START
static void cdc_acm_user_ev_handler(app_usbd_class_inst_t const *p_inst, app_usbd_cdc_acm_user_event_t event);

#define CDC_ACM_COMM_INTERFACE 0
#define CDC_ACM_COMM_EPIN NRF_DRV_USBD_EPIN2

#define CDC_ACM_DATA_INTERFACE 1
#define CDC_ACM_DATA_EPIN NRF_DRV_USBD_EPIN1
#define CDC_ACM_DATA_EPOUT NRF_DRV_USBD_EPOUT1

/** @brief CDC_ACM class instance */
APP_USBD_CDC_ACM_GLOBAL_DEF(m_app_cdc_acm,
                            cdc_acm_user_ev_handler,
                            CDC_ACM_COMM_INTERFACE,
                            CDC_ACM_DATA_INTERFACE,
                            CDC_ACM_COMM_EPIN,
                            CDC_ACM_DATA_EPIN,
                            CDC_ACM_DATA_EPOUT,
                            APP_USBD_CDC_COMM_PROTOCOL_AT_V250);

// USB DEFINES END

// USB CODE START
volatile bool g_usb_connected = false;
volatile bool g_usb_port_opened = false;
volatile bool g_usb_led_marquee_enable = true;
static uint8_t cdc_data_buffer[NRF_DRV_USBD_EPSIZE];

/** @brief User event handler @ref app_usbd_cdc_acm_user_ev_handler_t */
static void cdc_acm_user_ev_handler(app_usbd_class_inst_t const *p_inst, app_usbd_cdc_acm_user_event_t event) {

    // app_usbd_cdc_acm_t const *p_cdc_acm = app_usbd_cdc_acm_class_get(p_inst);

    switch (event) {
        case APP_USBD_CDC_ACM_USER_EVT_PORT_OPEN: {
            // Setup first transfer
            ret_code_t ret = app_usbd_cdc_acm_read_any(&m_app_cdc_acm, cdc_data_buffer, sizeof(cdc_data_buffer));
            UNUSED_VARIABLE(ret);

            NRF_LOG_INFO("CDC ACM port opened");
            g_usb_port_opened = true;
            break;
        }

        case APP_USBD_CDC_ACM_USER_EVT_PORT_CLOSE:
            NRF_LOG_INFO("CDC ACM port closed");
            g_usb_port_opened = false;
            g_usb_led_marquee_enable = true;
            break;

        case APP_USBD_CDC_ACM_USER_EVT_TX_DONE:
            break;

        case APP_USBD_CDC_ACM_USER_EVT_RX_DONE: {
            // Get amount of data transfered to process data
            size_t size = app_usbd_cdc_acm_rx_size(&m_app_cdc_acm);
#if CONFIG_STANDALONE_GDB_GATEWAY
            // When the gdb_gateway standalone mode is armed the CDC link speaks
            // GDB RSP, not the framed CLI protocol; route bytes accordingly.
            if (gdb_rsp_active()) {
                gdb_rsp_rx(cdc_data_buffer, size);
            } else
#endif
            {
                data_frame_receive(cdc_data_buffer, size);
            }

            // Setup next transfer
            ret_code_t ret = app_usbd_cdc_acm_read_any(&m_app_cdc_acm, cdc_data_buffer, sizeof(cdc_data_buffer));
            UNUSED_VARIABLE(ret);
            break;
        }
        default:
            break;
    }
}

static volatile bool usb_suspended;

static void usbd_user_ev_handler(app_usbd_event_type_t event) {
    switch (event) {
        case APP_USBD_EVT_DRV_SUSPEND:
            NRF_LOG_INFO("USB SUSPEND");
            usb_suspended = true;
            break;

        case APP_USBD_EVT_DRV_RESUME:
            NRF_LOG_INFO("USB RESUME");
            usb_suspended = false;
            break;

        case APP_USBD_EVT_STARTED:
            NRF_LOG_INFO("USB STARTED");
            break;

        case APP_USBD_EVT_STOPPED:
            NRF_LOG_INFO("USB STOPPED");
            app_usbd_disable();
            usb_msc_data_apply();
            break;

        case APP_USBD_EVT_POWER_DETECTED:
            sleep_timer_stop();
            NRF_LOG_INFO("USB power detected");
            if (!nrf_drv_usbd_is_enabled()) {
                app_usbd_enable();
            }
            g_usb_led_marquee_enable = true;
            break;

        case APP_USBD_EVT_POWER_REMOVED:
            sleep_timer_start(SLEEP_DELAY_MS_USB_POWER_DISCONNECTED);
            NRF_LOG_INFO("USB power removed");
            g_usb_connected = false;
            g_usb_led_marquee_enable = false;
            app_usbd_stop();
            break;

        case APP_USBD_EVT_POWER_READY:
            NRF_LOG_INFO("USB ready");
            g_usb_connected = true;
            app_usbd_start();
            break;

        default:
            // NRF_LOG_INFO("Other usb event: %d", event);
            break;
    }
}

// USB CODE END

void usb_cdc_init(void) {
    ret_code_t ret;
    static const app_usbd_config_t usbd_config = {
        .ev_state_proc = usbd_user_ev_handler
    };

    app_usbd_serial_num_generate();

    ret = app_usbd_init(&usbd_config);
    APP_ERROR_CHECK(ret);

    app_usbd_class_inst_t const *class_cdc_acm = app_usbd_cdc_acm_class_inst_get(&m_app_cdc_acm);
    ret = app_usbd_class_append(class_cdc_acm);
    APP_ERROR_CHECK(ret);

}

void usb_cdc_write(const void *p_buf, uint16_t length) {
    ret_code_t err_code = app_usbd_cdc_acm_write(&m_app_cdc_acm, p_buf, length);
    APP_ERROR_CHECK(err_code);
}

// override fputc to printf to cdc serial
/* dont't enable
int fputc(int ch, FILE *f){
    static int ch_static;
    ch_static = ch;

    // must cdc is available
    if (g_usb_port_opened && g_usb_connected) {
        // send and wait done.
        ret_code_t ret;
        do {
            ret = app_usbd_cdc_acm_write(&m_app_cdc_acm, &ch_static, 1);
        } while(ret == NRF_ERROR_BUSY);

        // error log
        if (ret != NRF_SUCCESS) {
            NRF_LOG_ERROR("CDC ACM Unavailable, fputc: %c, return code: %d", ch_static, ret);
        }
    }

    return ch;
}
*/

bool is_usb_working(void) {
    return g_usb_port_opened;
}

bool usb_hfclk_active(void) {
    return g_usb_connected && !usb_suspended;
}

/* USB detach window on a warm reset so the host re-enumerates the app without a
 * manual unplug. ~300 ms covers typical host disconnect debounce; tune if a host
 * still keeps the stale device. */
#define USB_WARM_RESET_DETACH_MS 300

void usb_power_events_enable(void) {
    APP_ERROR_CHECK(app_usbd_power_events_enable());
    /* A warm reset with power still present (e.g. raw_app_commit's
     * NVIC_SystemReset; the battery keeps VBUS/USBREG up) leaves the regulator
     * already ready, so the edge-triggered USB power events never fire and no
     * CDC enumerates until a full power-off. Seed the current state, as the
     * TinyUSB path (usb_main_tusb.c) already does. Skips cleanly if the
     * SoftDevice is down or VBUS is absent. */
    uint32_t status = 0;
    if (sd_power_usbregstatus_get(&status) == NRF_SUCCESS &&
        (status & POWER_USBREGSTATUS_VBUSDETECT_Msk)) {
        app_usbd_enable();              /* USBD on, D+ pullup still low */
        /* After a warm reset (raw_app_commit NVIC_SystemReset) the host still
         * holds the bootloader's enumeration. enable() leaves the pullup low and
         * start() asserts it, so wait between them: the host sees a real
         * disconnect of the old device and re-enumerates the app on reconnect.
         * Without this the app re-attaches too fast and the stale device sticks,
         * which is why a manual unplug/wait/reconnect was needed. */
        if (status & POWER_USBREGSTATUS_OUTPUTRDY_Msk) {
            nrf_delay_ms(USB_WARM_RESET_DETACH_MS);
            app_usbd_start();
        }
    }
}

void usb_poll(void) {
    while (app_usbd_event_queue_process());
}
