/*
 * app_standalone.h
 *
 * Host-less workflow framework for ChameleonUltra.
 *
 * Modes are pluggable via the standalone_mode_iface_t descriptor; each mode
 * lives in its own translation unit under standalone_modes/ and exports a
 * const iface that app_standalone.c registers at init.
 *
 * Design rules:
 *   - All interface functions execute in main context. Button events arriving
 *     from ISR or BLE/USB worker must be deferred (e.g. via app_sched).
 *   - Modes that mutate tag data or slot contents MUST set writes_tag /
 *     writes_slot in their descriptor and refuse activation unless the host
 *     has set STANDALONE_FLAG_HOST_OPTED_IN via app_standalone_set_mode().
 *   - Mode IDs are persisted to FDS. Never renumber existing IDs; append.
 *   - State machine: DISARMED <-> ARMED_IDLE driven by button events.
 *     STANDALONE_BTN_BOTH_LONG is the universal arm/disarm (button function
 *     STANDALONE_TOGGLE, or the host STANDALONE_TRIGGER/DISARM commands).
 */

#ifndef APP_STANDALONE_H
#define APP_STANDALONE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * State machine
 * ------------------------------------------------------------------------- */

typedef enum {
    STANDALONE_STATE_DISARMED = 0,   /* subsystem off; normal button cfg applies */
    STANDALONE_STATE_ARMED_IDLE,     /* armed; waiting for mode-select gesture   */
    STANDALONE_STATE_MODE_SELECT,    /* reserved for v2 on-device mode picker    */
    STANDALONE_STATE_MODE_ACTIVE,    /* a mode is running                        */
} standalone_state_t;

/* -------------------------------------------------------------------------
 * Mode identifiers (persisted - DO NOT RENUMBER)
 * ------------------------------------------------------------------------- */

typedef enum {
    STANDALONE_MODE_DISABLED    = 0x00,
    STANDALONE_MODE_AUTOCLONE   = 0x01,  /* writes_tag, writes_slot */
    STANDALONE_MODE_READ_REPLAY = 0x02,  /* writes_slot             */
    STANDALONE_MODE_AUTHTRACE   = 0x03,  /* active reader; logs auth exchanges */
    STANDALONE_MODE_SLOT_CYCLE  = 0x04,
    STANDALONE_MODE_DICT_CHECK  = 0x05,
    STANDALONE_MODE_EMUL_TRACE  = 0x06,  /* CU as card, trace reader auth exchanges */
    STANDALONE_MODE_RELAY       = 0x07,  /* two-CU BLE relay — Ultra only           */
    STANDALONE_MODE_HF14A_TAP_SNIFF = 0x08,  /* passive hf14a tap sniff — Ultra only */
    STANDALONE_MODE_NFC_CANARY  = 0x09,  /* CU as bait card; alerts when a reader probes it */
    STANDALONE_MODE_GDB_GATEWAY = 0x0A,  /* CDC becomes a GDB memory/flash gateway (no SWD) */
    STANDALONE_MODE_U2F         = 0x0B,  /* FIDO U2F (CTAP1) authenticator over NFC */
    STANDALONE_MODE_USB_NET     = 0x0C,  /* USB Ethernet (CDC-ECM); CLI frames over TCP */
    STANDALONE_MODE_ZIGBEE      = 0x0D,  /* passive 802.15.4 (Zigbee) receive */
    STANDALONE_MODE_SPECTRUM    = 0x0E,  /* one-shot 2.4 GHz ISM energy-detect sweep */
    STANDALONE_MODE_ESB         = 0x0F,  /* passive ESB-framed RX, known address (e.g. Logitech Unifying) */
    STANDALONE_MODE_ESB_PROMISC = 0x10,  /* brute-force partial-address ESB sniff, unknown address */
    STANDALONE_MODE_ESB_INJECT  = 0x11,  /* transmit (inject) host-built ESB frames, e.g. Logitech Unifying keystrokes */
    STANDALONE_MODE_ESB_ENUM    = 0x12,  /* active enumeration of a Unifying dongle: ping prefixes, ACK = paired device */
    STANDALONE_MODE_ESB_PRX     = 0x13,  /* emulate a Unifying receiver: RX + decrypt keystrokes (test peer) */
    STANDALONE_MODE_ZB_TX       = 0x14,  /* transmit a raw 802.15.4 frame (e.g. a NWK Leave to force re-pair) */
    STANDALONE_MODE_ACR122U     = 0x15,  /* emulate an ACS ACR122U PC/SC MIFARE reader over USB CCID */
    STANDALONE_MODE_USB_MSC     = 0x16,  /* read-only USB drive with the stored results (MODExx.BIN) */

    STANDALONE_MODE__COUNT              /* sentinel - keep last */
} standalone_mode_t;

/* -------------------------------------------------------------------------
 * Per-mode flags (persisted with mode selection)
 * ------------------------------------------------------------------------- */

#define STANDALONE_FLAG_HOST_OPTED_IN   (1u << 0) /* required for writes_* modes */
#define STANDALONE_FLAG_BUZZER_QUIET    (1u << 1)
#define STANDALONE_FLAG_LED_QUIET       (1u << 2)
/* bits 3..7 reserved */

/* -------------------------------------------------------------------------
 * Button event abstraction
 *
 * Events come from the settings button functions STANDALONE_ACTION,
 * STANDALONE_TOGGLE and STANDALONE_CLEAR (bound with `hw settings
 * btnpress`), and from the host trigger/disarm commands. The BOTH_* names
 * are historical; there is no two-button chord.
 * ------------------------------------------------------------------------- */

typedef enum {
    STANDALONE_BTN_NONE = 0,
    STANDALONE_BTN_BOTH_SHORT,    /* primary action               */
    STANDALONE_BTN_BOTH_LONG,     /* arm/disarm toggle            */
    STANDALONE_BTN_BOTH_VLONG,    /* destructive action (clear)   */
} standalone_button_evt_t;

/* -------------------------------------------------------------------------
 * Return codes (mode-level; translated to data_cmd status by the dispatcher)
 * ------------------------------------------------------------------------- */

typedef enum {
    STANDALONE_RC_OK = 0,
    STANDALONE_RC_BUSY,
    STANDALONE_RC_NO_TAG,
    STANDALONE_RC_NO_FREE_SLOT,
    STANDALONE_RC_WRITE_FAIL,
    STANDALONE_RC_NOT_PERMITTED,     /* mode needs HOST_OPTED_IN flag */
    STANDALONE_RC_MODE_UNAVAILABLE,
    STANDALONE_RC_INVALID_CFG,
    STANDALONE_RC_INVALID_STATE,
    STANDALONE_RC_BUFFER_FULL,
    STANDALONE_RC_NO_RESULT,
    STANDALONE_RC_INTERNAL,
} standalone_rc_t;

/* -------------------------------------------------------------------------
 * Mode descriptor
 *
 * One static const instance per mode, in its own translation unit.
 * All callbacks run in main context. Any callback may be NULL if the mode
 * doesn't need it.
 * ------------------------------------------------------------------------- */

typedef struct standalone_mode_iface {
    standalone_mode_t   id;
    const char         *name;          /* short, ASCII, no spaces */

    bool                writes_tag;    /* requires HOST_OPTED_IN */
    bool                writes_slot;   /* requires HOST_OPTED_IN */
    bool                wants_tick;    /* if true, on_tick is called periodically */

    /* on_tick period in milliseconds. 0 = framework default (~10 Hz).
     * Latency-sensitive modes (relay: NFCT window ~77ms) set a small value. */
    uint16_t            tick_interval_ms;

    standalone_rc_t   (*on_enter)(const uint8_t *cfg, size_t cfg_len);
    standalone_rc_t   (*on_exit)(void);
    standalone_rc_t   (*on_button)(standalone_button_evt_t evt);
    standalone_rc_t   (*on_tick)(uint32_t now_ms);

    size_t            (*get_result_size)(void);
    standalone_rc_t   (*read_result)(uint8_t *out, size_t out_max, size_t *out_len);
    void              (*clear_result)(void);
    /* Optional: load result data from FDS into RAM if not already loaded.
     * Called by standalone ls to show data for all modes without arming.
     * NULL for modes that produce no results (e.g. slot_cycle). */
    void              (*ensure_loaded)(void);
    /* Optional: append "key=value\n" lines describing live state to out.
     * Returns the bytes written (<= out_max - 1). Main context. */
    size_t            (*get_status)(char *out, size_t out_max);
    /* Optional: called after this mode's config was stored, armed or not. */
    void              (*on_config)(const uint8_t *cfg, size_t cfg_len);

    /* Set true if the mode's result/working buffers come from the shared
     * scratch arena (app_standalone_scratch_alloc) rather than its own .bss.
     * Such a mode's buffers exist only while it owns the arena, so the
     * framework serves its size/result for non-active queries from FDS. */
    bool                uses_scratch;
    /* Required when uses_scratch: drop all arena pointers and reset the
     * lazy-load state. Called when the arena is handed to another owner. */
    void              (*release_scratch)(void);
} standalone_mode_iface_t;

/* Append one "key=value\n" line to out at offset len (advances len). */
#define STATUS_KV(out, max, len, ...) do { \
        int n_ = snprintf((out) + (len), (max) - (len), __VA_ARGS__); \
        if (n_ > 0) (len) += ((size_t)n_ < (max) - (len)) ? (size_t)n_ : (max) - (len) - 1; \
    } while (0)

/* -------------------------------------------------------------------------
 * Mode registry - extern decls. Conditionally compiled via the
 * CONFIG_STANDALONE_<MODE> defines in app_standalone.c.
 * ------------------------------------------------------------------------- */

#if defined(PROJECT_CHAMELEON_ULTRA)
extern const standalone_mode_iface_t mode_autoclone_iface;    /* needs reader hw */
extern const standalone_mode_iface_t mode_read_replay_iface;  /* needs reader hw */
#endif
#if defined(PROJECT_CHAMELEON_ULTRA)
extern const standalone_mode_iface_t mode_authtrace_iface;     /* needs reader hw */
#endif
extern const standalone_mode_iface_t mode_slot_cycle_iface;
#if defined(PROJECT_CHAMELEON_ULTRA)
extern const standalone_mode_iface_t mode_dict_check_iface;   /* needs reader hw */
#endif
extern const standalone_mode_iface_t mode_emultrace_iface;     /* NFCT, works on Lite */
#if defined(PROJECT_CHAMELEON_ULTRA)
extern const standalone_mode_iface_t mode_relay_iface;         /* BLE peer relay, Ultra only */
#endif
#if defined(PROJECT_CHAMELEON_ULTRA)
extern const standalone_mode_iface_t mode_hf14a_tap_sniff_iface; /* passive tap sniff, needs reader hw */
#endif

extern const standalone_mode_iface_t mode_nfc_canary_iface;    /* NFCT only, works on Lite */

extern const standalone_mode_iface_t mode_gdb_gateway_iface;   /* USB GDB gateway, no RF/reader */
extern const standalone_mode_iface_t mode_u2f_iface;           /* FIDO U2F over NFC, NFCT only */
extern const standalone_mode_iface_t mode_usb_msc_iface;       /* USB data drive, no RF */
extern const standalone_mode_iface_t mode_usb_net_iface;       /* USB Ethernet + TCP CLI link, no RF */
extern const standalone_mode_iface_t mode_zigbee_iface;        /* passive 802.15.4 RX via SoftDevice timeslots */
extern const standalone_mode_iface_t mode_spectrum_iface;      /* one-shot 2.4 GHz ISM energy-detect sweep */
extern const standalone_mode_iface_t mode_esb_iface;            /* passive ESB-framed RX via SoftDevice timeslots */
extern const standalone_mode_iface_t mode_esb_promisc_iface;    /* brute-force partial-address ESB sniff, unknown address */
extern const standalone_mode_iface_t mode_esb_inject_iface;     /* transmit host-built ESB frames (Unifying keystrokes) */
extern const standalone_mode_iface_t mode_esb_enum_iface;       /* active enumeration of a Unifying dongle */
extern const standalone_mode_iface_t mode_esb_prx_iface;        /* emulate a Unifying receiver (RX + decrypt) */
extern const standalone_mode_iface_t mode_zb_tx_iface;          /* transmit a raw 802.15.4 frame (NWK Leave, etc.) */
extern const standalone_mode_iface_t mode_acr122u_iface;        /* ACR122U PC/SC MIFARE reader emulation over USB CCID, no lwIP */

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

void                app_standalone_init(void);

/* -------------------------------------------------------------------------
 * Shared scratch arena.
 *
 * Only one mode is active at a time, so modes that need large result/working
 * RAM take it from this single pool instead of each reserving its own .bss.
 * The arena is sized at build time to the largest enabled mode. The framework
 * resets it on every arm and hands sole ownership to the entering mode; a mode
 * carves its buffers in on_enter and must treat them as gone after on_exit.
 *
 * alloc: word-aligned bump from the arena, zeroed. NULL if it doesn't fit
 * (mode should fail on_enter). Valid only for the current arena owner.
 * ------------------------------------------------------------------------- */
void               *app_standalone_scratch_alloc(size_t bytes);
size_t              app_standalone_scratch_free(void);

standalone_state_t  app_standalone_get_state(void);
standalone_mode_t   app_standalone_get_mode(void);
uint8_t             app_standalone_get_flags(void);

standalone_rc_t     app_standalone_set_mode(standalone_mode_t mode, uint8_t flags);
bool                app_standalone_mode_available(standalone_mode_t mode);

/* "key=value\n" lines for the selected mode (generic ones, then the mode's own).
 * Returns the bytes written. */
size_t              app_standalone_get_status(char *out, size_t out_max);

standalone_rc_t     app_standalone_set_config(standalone_mode_t mode,
        const uint8_t *cfg, size_t cfg_len);
const char     *app_standalone_mode_name(standalone_mode_t id);
standalone_rc_t     app_standalone_get_config(standalone_mode_t mode,
        uint8_t *cfg, size_t cfg_max,
        size_t *cfg_len);

/* -------------------------------------------------------------------------
 * Result-buffer persistence.
 *
 * Modes that produce results (authtrace etc.) should call
 * app_standalone_save_result_buf() after each successful append so captures
 * survive a reboot.  The framework loads the persisted buffer back in
 * on_enter so previously captured sessions are immediately available.
 *
 * FDS key layout (file FDS_STANDALONE_FILE_ID = 0x1010):
 *   0x0001              state (mode + flags)
 *   0x0100 + mode_id    per-mode config blob
 *   0x0200 + mode_id    per-mode result buffer
 *
 * buf_words must be a word-aligned (uint32_t[]) backing array — the caller
 * owns the buffer, the framework only writes to/from flash.  byte_len is
 * the number of valid bytes; 0 clears the persisted record.
 * ------------------------------------------------------------------------- */
#define FDS_KEY_STANDALONE_RESULT_BASE  0x0200   /* + mode_id */

/* Maximum result bytes the framework will persist in a single FDS record. */
#define STANDALONE_RESULT_PERSIST_MAX   2084u    /* 4-byte header + 2080 data */

standalone_rc_t app_standalone_save_result_buf(standalone_mode_t mode,
        const uint32_t *buf_words,
        size_t byte_len);
standalone_rc_t app_standalone_load_result_buf(standalone_mode_t mode,
        uint32_t *buf_words,
        size_t word_buf_bytes,
        size_t *out_byte_len);

/* Returns available result bytes for a mode — checks RAM for the active
 * mode, FDS for all others. This is what standalone ls should use. */
size_t app_standalone_get_result_avail(standalone_mode_t mode);
size_t app_standalone_get_stored_size(standalone_mode_t mode);

/* Returns true if event was consumed; false to let normal button cfg handle it. */
bool                app_standalone_on_button(standalone_button_evt_t evt);

/* Main-loop tick. now_ms is monotonic ticks since boot (app_timer_cnt_get()). */
void                app_standalone_tick(uint32_t now_ms);

standalone_rc_t     app_standalone_read_result(uint8_t *out, size_t out_max,
        size_t *out_len);
standalone_rc_t     app_standalone_clear_result(void);
standalone_rc_t     app_standalone_read_result_mode(standalone_mode_t mode,
                            uint8_t *out, size_t out_max, size_t *out_len);
standalone_rc_t     app_standalone_clear_result_mode(standalone_mode_t mode);

/* Manual trigger - host-side equivalent of the ACTION button. */
standalone_rc_t     app_standalone_trigger(void);
standalone_rc_t     app_standalone_disarm(void);
/* Arm gdb_gateway for this boot only, not persisted. */
standalone_rc_t     app_standalone_debug_arm(void);
/* Non-blocking disarm for the host command path — defers the state change and
 * any blocking on_exit flash save to the next app_standalone_tick(). */
standalone_rc_t     app_standalone_request_disarm(void);

#ifdef __cplusplus
}
#endif

#endif /* APP_STANDALONE_H */
