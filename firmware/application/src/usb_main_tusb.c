/*
 * usb_main_tusb.c - USB device on TinyUSB, used instead of usb_main.c when
 * STANDALONE_USB_NET=1 or STANDALONE_ACR122U=1 (not both yet -- see the
 * #error below).
 *
 * Normal profile: one CDC-ACM serial port, same VID/PID and API as usb_main.c.
 * usb_net profile: CDC-ACM + CDC-ECM or RNDIS Ethernet. acr122u profile:
 * CDC-ACM + a custom CCID interface (PC/SC MIFARE reader emulation, see
 * usb_ccid/ccid.c). Turning either on or off, or changing the usb_net host
 * class, re-enumerates the device with the other configuration descriptor.
 */

#include "usb_main.h"
#if CONFIG_STANDALONE_USB_NET
#include "usbnet/usbnet.h"
#endif
#if CONFIG_STANDALONE_ACR122U
#include "usb_ccid/ccid.h"
#endif
#if CONFIG_STANDALONE_USB_NET && CONFIG_STANDALONE_ACR122U
#error "STANDALONE_USB_NET and STANDALONE_ACR122U cannot both be built in yet -- \
they'd need to share one composite profile-switch descriptor set, which usb_main_tusb.c \
doesn't do; build one at a time."
#endif
#include "syssleep.h"
#include "dataframe.h"
#if CONFIG_STANDALONE_GDB_GATEWAY
#include "gdb_rsp.h"
#endif

#include "tusb.h"
#include "nrf.h"
#include "nrf_soc.h"
#include "nrf_drv_clock.h"
#include "nrf_drv_power.h"
#include "app_timer.h"
#include "app_util_platform.h"

#define NRF_LOG_MODULE_NAME usb_tusb
#include "nrf_log.h"
#include "nrf_log_ctrl.h"
#include "nrf_log_default_backends.h"
NRF_LOG_MODULE_REGISTER();

extern char g_extern_product_str[];
extern void tusb_hal_nrf_power_event(uint32_t event);   /* tinyusb dcd_nrf5x.c */

volatile bool g_usb_connected = false;
volatile bool g_usb_port_opened = false;
volatile bool g_usb_led_marquee_enable = true;

/* Host-side MAC of the ECM/RNDIS interface; lwIP uses the same with the last bit flipped */
uint8_t tud_network_mac_address[6] = {0x02, 0x43, 0x55, 0x00, 0x00, 0x00};

void USBD_IRQHandler(void) {
    tud_int_handler(0);
}

/* ------------------------------------------------------------------------ */
/* Descriptors                                                               */
/* ------------------------------------------------------------------------ */

enum { STR_LANG = 0, STR_MANUFACTURER, STR_PRODUCT, STR_SERIAL, STR_NET, STR_MAC, STR_CCID_NAME };

static const tusb_desc_device_t k_device = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = 0x0200,
    .bDeviceClass       = TUSB_CLASS_MISC,
    .bDeviceSubClass    = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol    = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor           = 0x6868,
    .idProduct          = 0x8686,
    .bcdDevice          = 0x0100,
    /* iManufacturer stays a valid string index (not 0/no-descriptor) --
     * see the empty-string case for STR_MANUFACTURER below for why. */
    .iManufacturer      = STR_MANUFACTURER,
    .iProduct           = STR_PRODUCT,
    .iSerialNumber      = STR_SERIAL,
    .bNumConfigurations = 1,
};

enum { EP_CDC_NOTIF = 0x82, EP_CDC_OUT = 0x01, EP_CDC_IN = 0x81,
       EP_NET_NOTIF = 0x83, EP_NET_OUT = 0x04, EP_NET_IN = 0x84,
       EP_CCID_OUT = 0x04, EP_CCID_IN = 0x84 };

static const uint8_t k_cfg_cdc[] = {
    TUD_CONFIG_DESCRIPTOR(1, 2, 0, TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN,
                          TUSB_DESC_CONFIG_ATT_SELF_POWERED, 100),
    TUD_CDC_DESCRIPTOR(0, 0, EP_CDC_NOTIF, 8, EP_CDC_OUT, EP_CDC_IN, 64),
};

#if CONFIG_STANDALONE_USB_NET
static const uint8_t k_cfg_rndis[] = {
    TUD_CONFIG_DESCRIPTOR(1, 4, 0, TUD_CONFIG_DESC_LEN + TUD_RNDIS_DESC_LEN + TUD_CDC_DESC_LEN,
                          TUSB_DESC_CONFIG_ATT_SELF_POWERED, 100),
    TUD_RNDIS_DESCRIPTOR(0, STR_NET, EP_NET_NOTIF, 8, EP_NET_OUT, EP_NET_IN,
                         CFG_TUD_NET_ENDPOINT_SIZE),
    TUD_CDC_DESCRIPTOR(2, 0, EP_CDC_NOTIF, 8, EP_CDC_OUT, EP_CDC_IN, 64),
};

static const uint8_t k_cfg_ecm[] = {
    TUD_CONFIG_DESCRIPTOR(1, 4, 0, TUD_CONFIG_DESC_LEN + TUD_CDC_ECM_DESC_LEN + TUD_CDC_DESC_LEN,
                          TUSB_DESC_CONFIG_ATT_SELF_POWERED, 100),
    TUD_CDC_ECM_DESCRIPTOR(0, STR_NET, STR_MAC, EP_NET_NOTIF, 64, EP_NET_OUT, EP_NET_IN,
                           CFG_TUD_NET_ENDPOINT_SIZE, CFG_TUD_NET_MTU),
    TUD_CDC_DESCRIPTOR(2, 0, EP_CDC_NOTIF, 8, EP_CDC_OUT, EP_CDC_IN, 64),
};

#ifndef USBNET_DEFAULT_RNDIS
#define USBNET_DEFAULT_RNDIS 0
#endif

static bool m_net_profile;                   /* descriptor set the host currently sees */
static bool m_net_rndis;                     /* host class of that descriptor */
static bool m_cls_rndis = USBNET_DEFAULT_RNDIS;   /* class for the next network profile */
static bool m_auto;                          /* stored config: always on */
static volatile bool m_session;              /* usb_net mode armed */
#endif /* CONFIG_STANDALONE_USB_NET */

#if CONFIG_STANDALONE_ACR122U
/* Interface 0/1: CDC (CLI), same endpoints as the plain CDC-only profile.
 * Interface 2: custom CCID class (2 endpoints, no interrupt-IN, see
 * usb_ccid/ccid.h). */
static const uint8_t k_cfg_ccid[] = {
    TUD_CONFIG_DESCRIPTOR(1, 3, 0, TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN + TUD_CCID_DESC_LEN,
                          TUSB_DESC_CONFIG_ATT_SELF_POWERED, 100),
    TUD_CDC_DESCRIPTOR(0, 0, EP_CDC_NOTIF, 8, EP_CDC_OUT, EP_CDC_IN, 64),
    /* iInterface = STR_CCID_NAME, not 0: on Windows there's no host-side
     * whitelist/friendly-name file like libccid's Info.plist, so the name
     * SCardListReaders/certutil -scinfo show is whatever this interface's
     * own string descriptor says, falling back to the device's iProduct
     * (STR_PRODUCT, "Proxgrind ChameleonUltra...") when iInterface is 0 --
     * which is what we were doing, hence the CU's normal product string
     * showing up as the reader name instead of anything ACR122U-flavoured.
     * Real CCID readers (e.g. ActivCard, SCM SDI010) set their own
     * non-zero iInterface for exactly this reason. */
    TUD_CCID_DESCRIPTOR(2, STR_CCID_NAME, EP_CCID_OUT, EP_CCID_IN, 64),
};

static volatile bool m_ccid_session;         /* acr122u mode armed */
static bool m_ccid_profile;                  /* descriptor set the host currently sees */
#endif /* CONFIG_STANDALONE_ACR122U */

static bool m_started;                       /* tud_init() done: the host may be enumerating */

const uint8_t *tud_descriptor_device_cb(void) {
    return (const uint8_t *)&k_device;
}

const uint8_t *tud_descriptor_configuration_cb(uint8_t index) {
    if (index) return NULL;
#if CONFIG_STANDALONE_ACR122U
    return m_ccid_profile ? k_cfg_ccid : k_cfg_cdc;
#elif CONFIG_STANDALONE_USB_NET
    if (!m_net_profile) return k_cfg_cdc;
    return m_net_rndis ? k_cfg_rndis : k_cfg_ecm;
#else
    return k_cfg_cdc;
#endif
}

static void hex(char *out, uint32_t v, int digits) {
    static const char h[] = "0123456789ABCDEF";
    for (int i = 0; i < digits; i++) out[i] = h[(v >> (4 * (digits - 1 - i))) & 0xF];
}

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid) {
    (void)langid;
    static uint16_t text[40];
    char tmp[32];
    const char *s;

    if (index == STR_LANG) {
        text[0] = (TUSB_DESC_STRING << 8) | 4;
        text[1] = 0x0409;
        return text;
    }
    switch (index) {
#if CONFIG_STANDALONE_ACR122U
        /* Empty, not absent (see k_device's iManufacturer comment, now
         * removed -- an earlier attempt pointed iManufacturer at no
         * string descriptor at all (index 0) instead of this, and the
         * CCID interface stopped enumerating as a smart card reader
         * entirely (CDC still came up as a COM port, so the device
         * itself was fine -- only the CCID function failed), which is
         * not what a merely-blank-but-present manufacturer string should
         * do. The real ACR122U's own USB descriptor dump shows
         * iManufacturer blank, not absent, which is the distinction this
         * is trying to match. Windows' PC/SC reader friendly name is
         * "<device iManufacturer> <interface string>" concatenated with
         * a space (confirmed from real-world reader dumps: an SCM device
         * with iManufacturer "SCM Microsystems Inc." shows up in
         * SCardListReaders as "SCM Microsystems Inc. SCR3320 USB Smart
         * Card Reader 0"), so a non-empty "Proxgrind" here was turning
         * the carefully-prefixed STR_CCID_NAME ("ACS ACR122U...") into
         * "Proxgrind ACS ACR122U...", which fails libnfc's strncmp
         * prefix match -- the actual reason NFC Tools for Desktop still
         * wouldn't use the reader even after the name itself looked
         * right in certutil. The CDC/CLI interface still has its own
         * "Proxgrind ChameleonUltra..." iProduct string for
         * identification in Device Manager, so nothing else changes. */
        case STR_MANUFACTURER: s = ""; break;
#else
        case STR_MANUFACTURER: s = "Proxgrind"; break;
#endif
        case STR_PRODUCT:      s = g_extern_product_str; break;
        case STR_SERIAL:       /* same text as the nRF SDK USB serial number */
            hex(tmp, (uint16_t)NRF_FICR->DEVICEADDR[1] | 0xC000, 4);
            hex(tmp + 4, NRF_FICR->DEVICEADDR[0], 8);
            tmp[12] = 0;
            s = tmp;
            break;
        case STR_NET:          s = "Chameleon USB Ethernet"; break;
#if CONFIG_STANDALONE_ACR122U
        /* Same prefix trick as the Linux libccid whitelist entry in
         * resource/tools/add_ccid_reader.py: starts with "ACS ACR122" so
         * prefix-matching host software (libnfc's acr122_pcsc driver) can
         * still auto-detect it, while the rest of the string discloses
         * this is the CU's emulation. */
        case STR_CCID_NAME:    s = "ACS ACR122U (ChameleonUltra emulation)"; break;
#endif
        case STR_MAC:
            for (int i = 0; i < 6; i++) hex(tmp + 2 * i, tud_network_mac_address[i], 2);
            tmp[12] = 0;
            s = tmp;
            break;
        default:               return NULL;
    }
    uint8_t n = 0;
    while (s[n] && n < 39) {
        text[1 + n] = (uint8_t)s[n];
        n++;
    }
    text[0] = (TUSB_DESC_STRING << 8) | (2 * n + 2);
    return text;
}

/* ------------------------------------------------------------------------ */
/* Power events (SoftDevice owns POWER_CLOCK; nrf_drv_power forwards them)   */
/* ------------------------------------------------------------------------ */

static volatile uint32_t m_power_evts;       /* bit per nrf_drv_power_usb_evt_t, set from IRQ */

static void power_evt(nrf_drv_power_usb_evt_t evt) {
    tusb_hal_nrf_power_event((uint32_t)evt);
    m_power_evts |= 1u << evt;
}

static void power_evts_apply(void) {
    uint32_t evts;
    CRITICAL_REGION_ENTER();
    evts = m_power_evts;
    m_power_evts = 0;
    CRITICAL_REGION_EXIT();
    if (!evts) return;

    if (evts & (1u << NRF_DRV_POWER_USB_EVT_DETECTED)) {
        sleep_timer_stop();
        g_usb_led_marquee_enable = true;
    }
    if (evts & (1u << NRF_DRV_POWER_USB_EVT_READY)) {
        g_usb_connected = true;
    }
    if (evts & (1u << NRF_DRV_POWER_USB_EVT_REMOVED)) {
        sleep_timer_start(SLEEP_DELAY_MS_USB_POWER_DISCONNECTED);
        g_usb_connected = false;
        g_usb_port_opened = false;
        g_usb_led_marquee_enable = false;
#if CONFIG_STANDALONE_USB_NET
        usbnet_link_down();
#endif
    }
}

/* ------------------------------------------------------------------------ */
/* CDC                                                                       */
/* ------------------------------------------------------------------------ */

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts) {
    (void)itf;
    (void)rts;
    g_usb_port_opened = dtr;
    if (!dtr) g_usb_led_marquee_enable = true;
}

void tud_umount_cb(void) {
    g_usb_port_opened = false;
#if CONFIG_STANDALONE_USB_NET
    usbnet_link_down();
#endif
}

/* Bytes go to the frame parser one at a time so nothing is dropped while a
 * frame waits for processing; unread bytes stay in the CDC FIFO. */
static void cdc_pump(void) {
    uint8_t b;
    if (usbnet_client_active()) {            /* TCP owns the command link */
        tud_cdc_read_flush();
        return;
    }
    while (tud_cdc_available()) {
#if CONFIG_STANDALONE_GDB_GATEWAY
        if (gdb_rsp_active()) {
            uint8_t buf[64];
            uint32_t n = tud_cdc_read(buf, sizeof(buf));
            gdb_rsp_rx(buf, n);
            continue;
        }
#endif
        if (data_frame_rx_busy()) break;
        if (tud_cdc_read(&b, 1) != 1) break;
        data_frame_receive(&b, 1);
    }
}

void usb_cdc_write(const void *p_buf, uint16_t length) {
    const uint8_t *p = (const uint8_t *)p_buf;
    uint32_t last = app_timer_cnt_get();
    while (length) {
        uint32_t n = tud_cdc_write(p, length);
        if (n) {
            p += n;
            length -= n;
            last = app_timer_cnt_get();
        }
        tud_cdc_write_flush();
        if (!n) {
            if (!tud_cdc_connected() ||
                app_timer_cnt_diff_compute(app_timer_cnt_get(), last) > APP_TIMER_TICKS(1000)) {
                NRF_LOG_WARNING("usb: CDC write stalled, dropping %u bytes", length);
                return;
            }
            tud_task();                      /* let the host drain the FIFO */
        }
    }
}

bool is_usb_working(void) {
    return g_usb_port_opened;
}

bool usb_hfclk_active(void) {
    return tud_mounted() && !tud_suspended();
}

/* ------------------------------------------------------------------------ */
/* Profile switch (usb_net and acr122u share this state machine: detach,    */
/* swap the active config descriptor, reattach; see apply_profile() below)  */
/* ------------------------------------------------------------------------ */

enum { SW_IDLE, SW_WAIT_DISCONNECT, SW_WAIT_CONNECT };
static volatile bool m_switch_req;
static uint8_t       m_switch_state = SW_IDLE;
static uint32_t      m_switch_t;

#define SWITCH_FLUSH_MS    300u              /* let the command ack leave first */
#define SWITCH_DETACH_MS   500u              /* host must see the detach */

#if CONFIG_STANDALONE_USB_NET
static bool want_net(void) {
    return m_session || m_auto;
}
#endif

/* True when the descriptor set the host currently sees already matches what
 * usb_net/acr122u's config wants -- i.e. no re-enumeration is needed. */
static bool profile_current(void) {
#if CONFIG_STANDALONE_ACR122U
    return m_ccid_session == m_ccid_profile;
#elif CONFIG_STANDALONE_USB_NET
    return want_net() == m_net_profile && (!m_net_profile || m_cls_rndis == m_net_rndis);
#else
    return true;
#endif
}

static void apply_profile(void);

#if CONFIG_STANDALONE_USB_NET
void usbnet_enable(bool on) {
    m_session = on;
    m_switch_req = true;
}

void usbnet_configure(bool auto_on, bool rndis) {
    m_auto = auto_on;
    m_cls_rndis = rndis;
    if (!m_started) {                        /* boot: nothing has enumerated yet */
        if (!profile_current()) apply_profile();
        return;
    }
    m_switch_req = true;
}

uint8_t usbnet_sources(void) {
    return (m_session ? 1 : 0) | (m_auto ? 2 : 0);
}

bool usbnet_class_rndis(void) {
    return m_net_rndis;
}
#endif /* CONFIG_STANDALONE_USB_NET */

#if CONFIG_STANDALONE_ACR122U
void usbccid_enable(bool on) {
    m_ccid_session = on;
    m_switch_req = true;
}
#endif

static bool elapsed(uint32_t since, uint32_t ms) {
    return app_timer_cnt_diff_compute(app_timer_cnt_get(), since) >= APP_TIMER_TICKS(ms);
}

/* Stop whichever profile is currently active, ahead of a detach -- the
 * counterpart "start" half lives in apply_profile() below. */
static void stop_active_profile(void) {
#if CONFIG_STANDALONE_ACR122U
    ccid_enable(false);
#elif CONFIG_STANDALONE_USB_NET
    usbnet_stop();
#endif
}

static void apply_profile(void) {
#if CONFIG_STANDALONE_ACR122U
    m_ccid_profile = m_ccid_session;
    ccid_enable(m_ccid_profile);
#elif CONFIG_STANDALONE_USB_NET
    m_net_profile = want_net();
    m_net_rndis = m_cls_rndis;
    if (m_net_profile) usbnet_start(); else usbnet_stop();
#endif
}

static void switch_step(void) {
    switch (m_switch_state) {
        case SW_IDLE:
            if (!m_switch_req) return;
            m_switch_req = false;
            if (profile_current()) return;
            if (!g_usb_connected) {          /* no host on the cable: nothing to re-enumerate */
                apply_profile();
                return;
            }
            m_switch_t = app_timer_cnt_get();
            m_switch_state = SW_WAIT_DISCONNECT;
            break;
        case SW_WAIT_DISCONNECT:
            if (!elapsed(m_switch_t, SWITCH_FLUSH_MS)) return;
            stop_active_profile();
            tud_disconnect();
            m_switch_t = app_timer_cnt_get();
            m_switch_state = SW_WAIT_CONNECT;
            break;
        case SW_WAIT_CONNECT:
            if (!elapsed(m_switch_t, SWITCH_DETACH_MS)) return;
            apply_profile();
            tud_connect();
            m_switch_state = SW_IDLE;
            break;
    }
}

/* ------------------------------------------------------------------------ */
/* Init and main-loop service                                                */
/* ------------------------------------------------------------------------ */

void usb_cdc_init(void) {
    if (!nrf_drv_clock_init_check()) APP_ERROR_CHECK(nrf_drv_clock_init());
    if (!nrf_drv_power_init_check()) APP_ERROR_CHECK(nrf_drv_power_init(NULL));
    /* ECM host MAC: locally administered, unique per device */
    tud_network_mac_address[2] = (uint8_t)(NRF_FICR->DEVICEADDR[1]);
    tud_network_mac_address[3] = (uint8_t)(NRF_FICR->DEVICEADDR[0] >> 16);
    tud_network_mac_address[4] = (uint8_t)(NRF_FICR->DEVICEADDR[0] >> 8);
    tud_network_mac_address[5] = (uint8_t)(NRF_FICR->DEVICEADDR[0] & 0xFE);
}

void usb_power_events_enable(void) {
    NVIC_SetPriority(USBD_IRQn, 6);
#if CONFIG_STANDALONE_ACR122U
    ccid_class_driver_init();
#endif
    APP_ERROR_CHECK_BOOL(tud_init(0));
    m_started = true;
    static const nrf_drv_power_usbevt_config_t cfg = { .handler = power_evt };
    APP_ERROR_CHECK(nrf_drv_power_usbevt_init(&cfg));

    uint32_t status;
    APP_ERROR_CHECK(sd_power_usbregstatus_get(&status));
    if (status & POWER_USBREGSTATUS_VBUSDETECT_Msk) power_evt(NRF_DRV_POWER_USB_EVT_DETECTED);
    if (status & POWER_USBREGSTATUS_OUTPUTRDY_Msk)  power_evt(NRF_DRV_POWER_USB_EVT_READY);
}

void usb_poll(void) {
    power_evts_apply();
    tud_task();
    cdc_pump();
    switch_step();
#if CONFIG_STANDALONE_USB_NET
    usbnet_poll();
#endif
}
