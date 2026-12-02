/*
 * ccid.c - USB CCID bulk transport (TinyUSB custom class driver) and ATR
 * synthesis. Message-type codes and header layout are the USB CCID 1.1
 * class spec values, cross-checked against three independent
 * implementations (GnuPG scdaemon's ccid-driver.c, osmo-ccid-firmware's
 * ccid_proto.h, pcsc-lite's CCID driver) rather than taken from memory.
 *
 * Command translation (pseudo-APDU and PN532 passthrough) is in
 * ccid_apdu.c; this file only speaks the USB bulk protocol and hands
 * complete APDU/PN532-frame payloads to ccid_apdu_handle().
 */
#include "ccid.h"
#include <string.h>
#include <stdio.h>

#include "tusb.h"
#include "device/usbd_pvt.h"
#include "app_timer.h"
#include "bsp_wdt.h"

#define NRF_LOG_MODULE_NAME usb_ccid
#include "nrf_log.h"
NRF_LOG_MODULE_REGISTER();

/* ---- CCID message type codes (USB CCID 1.1, section 6) ---- */
enum {
    PC_to_RDR_IccPowerOn     = 0x62,
    PC_to_RDR_IccPowerOff    = 0x63,
    PC_to_RDR_GetSlotStatus  = 0x65,
    PC_to_RDR_XfrBlock       = 0x6F,
    PC_to_RDR_GetParameters  = 0x6C,
    PC_to_RDR_ResetParameters = 0x6D,
    PC_to_RDR_SetParameters  = 0x61,
    PC_to_RDR_Abort          = 0x72,

    RDR_to_PC_DataBlock      = 0x80,
    RDR_to_PC_SlotStatus     = 0x81,
    RDR_to_PC_Parameters     = 0x82,
};

/* bStatus (RDR_to_PC_* byte 7): bits 0-1 ICC status, bits 6-7 command status */
#define ICC_STATUS_PRESENT_ACTIVE   0x00
#define ICC_STATUS_PRESENT_INACTIVE 0x01
#define ICC_STATUS_ABSENT           0x02
#define CMD_STATUS_FAILED           0x40

#define CCID_HDR_LEN  10u   /* bMessageType(1) dwLength(4) bSlot(1) bSeq(1) + 3 */

typedef struct {
    uint8_t  itf_num;
    uint8_t  ep_out;
    uint8_t  ep_in;
    uint8_t  rx[CCID_BULK_BUF_SIZE];
    uint8_t  tx[CCID_BULK_BUF_SIZE];
} ccid_itf_t;

static ccid_itf_t m_itf;
static volatile bool m_armed;
static ccid_tag_session_t m_session;

/* ICC power state: PC/SC keeps the virtual card "powered" (and therefore the
 * HF antenna on) from IccPowerOn until IccPowerOff, independent of how many
 * XfrBlocks happen in between -- unlike the rest of the firmware's reader
 * commands, which each take the antenna for a single shot (before_hf_reader_run
 * / after_hf_reader_run in app_cmd.c). */
static bool m_powered;

ccid_tag_session_t *ccid_session(void) {
    return &m_session;
}

void ccid_enable(bool on) {
    m_armed = on;
    if (!on) m_powered = false;
}

bool ccid_active(void) {
    return m_armed;
}

size_t ccid_get_status(char *out, size_t out_max) {
    int n = snprintf(out, out_max,
                      "ccid=%s powered=%u tag=%s uid_len=%u sak=%02x\n",
                      m_armed ? "armed" : "idle", m_powered,
                      m_session.present ? "yes" : "no", m_session.uid_len, m_session.sak);
    if (n < 0) return 0;
    return ((size_t)n < out_max) ? (size_t)n : out_max;
}

/* ---- PC/SC Part 3 ATR for a MIFARE PICC.
 *
 * Byte layout per the PC/SC Part 3 supplemental doc (Microsoft's NFC PC/SC
 * interface page, and independently the ACS ACR1283L manual's worked
 * example): 3B 8F 80 01 80 4F 0C A0 00 00 03 06 <SS> <card name, 2 bytes>
 * 00 00 00 00 <TCK>, where SS=0x03 is "ISO 14443A Part 3" and the two
 * card-name bytes are 00 01 for MIFARE Classic 1K and 00 02 for 4K
 * (confirmed against the same manual's worked example, which gives the
 * exact 1K ATR {3B 8F 80 01 80 4F 0C A0 00 00 03 06 03 00 01 00 00 00 00
 * 6A}). For anything else this firmware can select (MIFARE Ultralight,
 * or a Classic variant whose capacity this code doesn't try to guess
 * from SAK alone), there's no verified card-name code here -- rather
 * than invent one, this falls back to the shorter, generic "no
 * application ID" form documented in the same sources (T1=0x80 status
 * indicator only, no RID/SS/card-name TLV), which just tells the host
 * "an ISO14443-3 PICC is present" without naming its type; PC/SC still
 * works with that, a PC/SC driver just won't show a friendly card name.
 * ------------------------------------------------------------------- */
uint32_t ccid_build_atr(uint8_t *atr, uint32_t atr_cap) {
    uint8_t generic[] = { 0x3B, 0x80, 0x80, 0x01, 0x80, 0x00 };
    uint8_t mifare[]  = { 0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C,
                          0xA0, 0x00, 0x00, 0x03, 0x06, 0x03,
                          0x00, 0x00,                       /* card name, filled in below */
                          0x00, 0x00, 0x00, 0x00, 0x00 };   /* RFU + TCK placeholder */
    const uint8_t *src;
    uint32_t len;

    if (m_session.sak == 0x08) {        /* MIFARE Classic 1K */
        mifare[13] = 0x00; mifare[14] = 0x01;
        src = mifare; len = sizeof(mifare);
    } else if (m_session.sak == 0x18) { /* MIFARE Classic 4K */
        mifare[13] = 0x00; mifare[14] = 0x02;
        src = mifare; len = sizeof(mifare);
    } else {
        src = generic; len = sizeof(generic);
    }

    if (len > atr_cap) len = atr_cap;
    memcpy(atr, src, len);

    if (src == mifare) {
        /* TCK = XOR of T0..Tk (every byte after the initial 0x3B, before TCK) */
        uint8_t tck = 0;
        for (uint32_t i = 1; i < len - 1; i++) tck ^= atr[i];
        atr[len - 1] = tck;
    }
    return len;
}

/* ---- Bulk OUT dispatch ---- */

/* dwLength in an incoming header is never read: apdu_len in xfr_block() is
 * derived from the actual transferred byte count instead, which is what
 * TinyUSB actually gives us and can't be spoofed independently of it. */
static void wr_u32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* Fills a RDR_to_PC_DataBlock/SlotStatus/Parameters header; returns header length (10). */
static uint32_t put_hdr(uint8_t *out, uint8_t msg_type, uint32_t data_len,
                         uint8_t slot, uint8_t seq, uint8_t status, uint8_t error) {
    out[0] = msg_type;
    wr_u32le(out + 1, data_len);
    out[5] = slot;
    out[6] = seq;
    out[7] = status;
    out[8] = error;
    out[9] = 0; /* bChainParameter / bRFU */
    return CCID_HDR_LEN;
}

static void icc_power_on(const uint8_t *msg, uint8_t slot, uint8_t seq) {
    (void)msg;
    m_powered = true;
    memset(&m_session, 0, sizeof(m_session));

    uint8_t atr[32];
    uint32_t atr_len;
    uint8_t status, error = 0;

    if (ccid_apdu_select_for_poweron(&m_session)) {
        atr_len = ccid_build_atr(atr, sizeof(atr));
        status = ICC_STATUS_PRESENT_ACTIVE;
    } else {
        /* No tag in the field. PC/SC still expects *some* ATR-shaped
         * response on IccPowerOn, or the driver treats the slot as broken
         * rather than "no card yet" -- so a timeout here, not a card-moved
         * failure, is reported with a generic absent status instead,
         * matching how low-end CCID readers that can't see a card yet
         * behave rather than fabricating a plausible ATR. */
        atr_len = 0;
        status = ICC_STATUS_ABSENT | CMD_STATUS_FAILED;
        error = 0xFE; /* ICC_MUTE, the standard CCID error code for "no answer" */
    }

    uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_DataBlock, atr_len, slot, seq, status, error);
    memcpy(m_itf.tx + hl, atr, atr_len);
    usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)(hl + atr_len));
}

static void icc_power_off(uint8_t slot, uint8_t seq) {
    m_powered = false;
    memset(&m_session, 0, sizeof(m_session));
    uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_SlotStatus, 0, slot, seq, ICC_STATUS_ABSENT, 0);
    usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)hl);
}

/* Reload value is 2000 ms (sdk_config.h WDT_CONFIG_RELOAD_VALUE); a reset
 * isn't fed again until usb_poll() returns (app_main.c's main loop calls
 * bsp_wdt_feed() right after it). A host's IFDHICCPresence polling loop
 * calls GetSlotStatus repeatedly and, the moment it sees a card, follows up
 * with its own IccPowerOn -- each of which runs a full reset+antenna_on+scan.
 * Back-to-back scans like that, both triggered within the same tag
 * presentment, are the one new way this file can now burn real time without
 * an intervening watchdog feed; throttling repeat probes bounds it. */
#define PROBE_MIN_INTERVAL_TICKS APP_TIMER_TICKS(200)

static void get_slot_status(uint8_t slot, uint8_t seq) {
    uint8_t status;
    if (!m_powered) {
        /* Not powered yet: a PC/SC host's IFDHICCPresence polling loop
         * calls GetSlotStatus, not IccPowerOn, to notice a tag in the
         * first place -- IccPowerOn only ever follows a GetSlotStatus
         * that already reported a card. So this has to do its own live
         * presence check rather than echo stale session state (which is
         * only ever written by IccPowerOn/InListPassiveTarget, and would
         * otherwise stay "absent" forever before the first power-on). A
         * throwaway session is used here on purpose: presence detection
         * should not itself populate ccid_session()'s uid/sak, which is
         * reserved for an actual power-on/select. Throttled per the
         * comment above -- see PROBE_MIN_INTERVAL_TICKS.
         *
         * Reply from the cached result first, scan after: some hosts'
         * very first GetSlotStatus happens right at reader-open time
         * (libccid does this before IccPowerOn even exists), and must
         * come back well inside their USB bulk read timeout. Gating that
         * reply on a live antenna scan risked losing the race on some
         * hosts/setups; a one-poll-stale answer is the normal cost of a
         * polling-based reader anyway, a blocked one isn't. */
        static uint32_t s_last_probe_ticks;
        static bool     s_have_probed;
        static bool     s_last_probe_present;

        status = s_last_probe_present ? ICC_STATUS_PRESENT_INACTIVE : ICC_STATUS_ABSENT;
        uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_SlotStatus, 0, slot, seq, status, 0);
        usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)hl);

        uint32_t now = app_timer_cnt_get();
        if (!s_have_probed ||
            app_timer_cnt_diff_compute(now, s_last_probe_ticks) >= PROBE_MIN_INTERVAL_TICKS) {
            ccid_tag_session_t probe;
            s_last_probe_present = ccid_apdu_select_for_poweron(&probe);
            s_last_probe_ticks = now;
            s_have_probed = true;
        }
        return;
    }
    status = m_session.present ? ICC_STATUS_PRESENT_ACTIVE : ICC_STATUS_PRESENT_INACTIVE;
    uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_SlotStatus, 0, slot, seq, status, 0);
    usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)hl);
}

/* dwFeatures advertises automatic parameter negotiation (see ccid.h), so a
 * real PC/SC stack shouldn't need these for a T=1-only contactless slot --
 * but answer harmlessly rather than stalling a host that asks anyway. */
static void get_or_reset_parameters(uint8_t msg_type, uint8_t slot, uint8_t seq) {
    (void)msg_type;
    uint8_t status = m_powered ? ICC_STATUS_PRESENT_ACTIVE : (ICC_STATUS_ABSENT | CMD_STATUS_FAILED);
    uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_Parameters, 1, slot, seq, status, 0);
    m_itf.tx[hl] = 0x01; /* bProtocolNum = 1 (T=1); no verified byte layout beyond
                          * this for the rest of the T=1 parameter block, so nothing
                          * further is appended here -- flagged in ccid.h/commit msg. */
    usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)(hl + 1));
}

static void xfr_block(const uint8_t *msg, uint32_t len, uint8_t slot, uint8_t seq) {
    uint32_t apdu_len = (len > CCID_HDR_LEN) ? (len - CCID_HDR_LEN) : 0;
    const uint8_t *apdu = msg + CCID_HDR_LEN;

    uint32_t out_len = 0;
    uint8_t out[CCID_BULK_BUF_SIZE - CCID_HDR_LEN];
    uint8_t status = ICC_STATUS_PRESENT_ACTIVE, error = 0;

    if (!m_powered) {
        status = ICC_STATUS_ABSENT | CMD_STATUS_FAILED;
        error = 0xFE;
    } else if (!ccid_apdu_handle(apdu, apdu_len, out, &out_len, sizeof(out))) {
        status = ICC_STATUS_PRESENT_ACTIVE | CMD_STATUS_FAILED;
        error = 0x01; /* CCID generic "command not supported"-ish; no SW on this path */
    }

    uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_DataBlock, out_len, slot, seq, status, error);
    memcpy(m_itf.tx + hl, out, out_len);
    usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)(hl + out_len));
}

static void handle_bulk_out(const uint8_t *msg, uint32_t len) {
    if (len < CCID_HDR_LEN) return;
    uint8_t  type = msg[0];
    uint8_t  slot = msg[5];
    uint8_t  seq  = msg[6];

    switch (type) {
        case PC_to_RDR_IccPowerOn:    icc_power_on(msg, slot, seq); break;
        case PC_to_RDR_IccPowerOff:   icc_power_off(slot, seq); break;
        case PC_to_RDR_GetSlotStatus: get_slot_status(slot, seq); break;
        case PC_to_RDR_XfrBlock:      xfr_block(msg, len, slot, seq); break;
        case PC_to_RDR_GetParameters:
        case PC_to_RDR_ResetParameters:
        case PC_to_RDR_SetParameters:
            get_or_reset_parameters(type, slot, seq);
            break;
        case PC_to_RDR_Abort: {
            uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_SlotStatus, 0, slot, seq, ICC_STATUS_PRESENT_ACTIVE, 0);
            usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)hl);
            break;
        }
        default: {
            NRF_LOG_WARNING("ccid: unhandled message type 0x%02x", type);
            /* CCID 1.1 requires a Bulk-IN reply to every Bulk-OUT command.
             * Silence here is indistinguishable, to the host, from a dead
             * reader -- a USB bulk-IN read timeout, not "command not
             * supported". pcsc-lite's own CCID driver checks bError==0x00
             * specifically to tell the two apart (commands.c: "if (0x00 ==
             * cmd[ERROR_OFFSET]) return IFD_NOT_SUPPORTED;"), so answer
             * with that instead of nothing. */
            uint8_t status = !m_powered ? ICC_STATUS_ABSENT
                              : m_session.present ? ICC_STATUS_PRESENT_ACTIVE
                                                   : ICC_STATUS_PRESENT_INACTIVE;
            uint32_t hl = put_hdr(m_itf.tx, RDR_to_PC_SlotStatus, 0, slot, seq,
                                   status | CMD_STATUS_FAILED, 0x00);
            usbd_edpt_xfer(0, m_itf.ep_in, m_itf.tx, (uint16_t)hl);
            break;
        }
    }
    /* Belt and suspenders for the watchdog-starvation risk noted above
     * get_slot_status(): feed right here too, not just once per main-loop
     * iteration after usb_poll() returns, so a burst of CCID traffic can't
     * eat into the 2000ms reload window before the main loop gets back to
     * its own feed. */
    bsp_wdt_feed();
}

/* ---- TinyUSB custom class driver (no CCID class in vanilla TinyUSB;
 * registered through the usbd_app_driver_get_cb() extension point --
 * confirmed against deps/tinyusb/src/device/usbd_pvt.h, this build's
 * pinned 0.17.0). ---- */

static void ccid_init_cb(void) {
    memset(&m_itf, 0, sizeof(m_itf));
}

static bool ccid_deinit_cb(void) {
    return true;
}

static void ccid_reset_cb(uint8_t rhport) {
    (void)rhport;
    memset(&m_itf, 0, sizeof(m_itf));
    m_powered = false;
}

static uint16_t ccid_open_cb(uint8_t rhport, tusb_desc_interface_t const *itf_desc, uint16_t max_len) {
    TU_VERIFY(itf_desc->bInterfaceClass == 0x0B, 0);
    uint16_t drv_len = sizeof(tusb_desc_interface_t);
    uint8_t const *p = tu_desc_next(itf_desc);

    /* CCID class descriptor */
    TU_VERIFY(drv_len + CCID_CLASS_DESC_LEN <= max_len, 0);
    drv_len += CCID_CLASS_DESC_LEN;
    p += CCID_CLASS_DESC_LEN;

    /* Bulk OUT/IN pair (no interrupt-IN -- see ccid.h) */
    TU_ASSERT(usbd_open_edpt_pair(rhport, p, 2, TUSB_XFER_BULK, &m_itf.ep_out, &m_itf.ep_in), 0);
    drv_len += 2 * sizeof(tusb_desc_endpoint_t);

    m_itf.itf_num = itf_desc->bInterfaceNumber;
    usbd_edpt_xfer(rhport, m_itf.ep_out, m_itf.rx, sizeof(m_itf.rx));
    return drv_len;
}

static bool ccid_control_xfer_cb(uint8_t rhport, uint8_t stage, tusb_control_request_t const *request) {
    (void)rhport;
    if (stage != CONTROL_STAGE_SETUP) return true;
    /* CLASS_SPEC_CCID_ABORT=0x01, GET_CLOCK_FREQ=0x02, GET_DATA_RATES=0x03
     * (osmo-ccid-firmware/ccid_proto.h, section 5.3). This slot has a fixed
     * clock/rate (see ccid.h's dwDefaultClock/dwDataRate), so both GET_*
     * requests just echo that single value back; nothing in this codebase
     * negotiates a different one. */
    /* tud_control_xfer() only stores this pointer for a transfer the host
     * controller reads out later (EasyDMA); it does not copy synchronously
     * (see deps/tinyusb/src/device/usbd_control.c). A stack local here would
     * be read after this function (and its stack frame) has returned -- use
     * static storage instead, same as every bulk response in this file. */
    static uint32_t s_ctrl_val;
    if (request->bmRequestType_bit.type != TUSB_REQ_TYPE_CLASS) return false;
    switch (request->bRequest) {
        case 0x01: return tud_control_status(rhport, request);
        case 0x02: s_ctrl_val = 4000000; return tud_control_xfer(rhport, request, &s_ctrl_val, sizeof(s_ctrl_val));
        case 0x03: s_ctrl_val = 10752;   return tud_control_xfer(rhport, request, &s_ctrl_val, sizeof(s_ctrl_val));
        default: return false;
    }
}

static bool ccid_xfer_cb(uint8_t rhport, uint8_t ep_addr, xfer_result_t result, uint32_t xferred_bytes) {
    (void)rhport;
    if (result != XFER_RESULT_SUCCESS) return false;
    if (ep_addr == m_itf.ep_out) {
        handle_bulk_out(m_itf.rx, xferred_bytes);
        usbd_edpt_xfer(rhport, m_itf.ep_out, m_itf.rx, sizeof(m_itf.rx)); /* re-arm for next command */
    }
    /* ep_in completions need no action: each response is one-shot. */
    return true;
}

static usbd_class_driver_t const m_ccid_driver = {
#if CFG_TUSB_DEBUG >= 2
    .name = "CCID",
#endif
    .init             = ccid_init_cb,
    .deinit           = ccid_deinit_cb,
    .reset            = ccid_reset_cb,
    .open             = ccid_open_cb,
    .control_xfer_cb  = ccid_control_xfer_cb,
    .xfer_cb          = ccid_xfer_cb,
    .sof              = NULL,
};

usbd_class_driver_t const *usbd_app_driver_get_cb(uint8_t *driver_count) {
    *driver_count = 1;
    return &m_ccid_driver;
}

void ccid_class_driver_init(void) {
    /* usbd_app_driver_get_cb() above is picked up by usbd_init() automatically;
     * nothing else to register. Kept as an explicit call site in
     * usb_main_tusb.c so the link dependency is visible there. */
}
