/*
 * app_standalone.c
 *
 * Framework: state machine, mode registry, FDS persistence, button dispatch.
 * Button functions in app_main.c feed app_standalone_on_button().
 *
 * Persistence layout (FDS file 0x1010 = FDS_STANDALONE_FILE_ID):
 *   key 0x0001          : state record (mode + flags, 4 bytes)
 *   key 0x0100 + mode   : per-mode config blob (variable, <= 64 bytes)
 */

#include "app_standalone.h"
#include "standalone_led.h"

#include <string.h>

#include "nrf_log.h"
#include "app_timer.h"   /* APP_TIMER_TICKS / app_timer_cnt_diff_compute */
#include "fds_util.h"
#include "fds_ids.h"

/* -------------------------------------------------------------------------
 * Compile-time mode enablement
 * Disable a mode by undef'ing its symbol in the build.
 * ------------------------------------------------------------------------- */

#ifndef CONFIG_STANDALONE_AUTHTRACE
#define CONFIG_STANDALONE_AUTHTRACE   1
#endif
#ifndef CONFIG_STANDALONE_SLOT_CYCLE
#define CONFIG_STANDALONE_SLOT_CYCLE  1
#endif
#ifndef CONFIG_STANDALONE_AUTOCLONE
#define CONFIG_STANDALONE_AUTOCLONE   1
#endif
#ifndef CONFIG_STANDALONE_READ_REPLAY
#define CONFIG_STANDALONE_READ_REPLAY 1
#endif
#ifndef CONFIG_STANDALONE_DICT_CHECK
#define CONFIG_STANDALONE_DICT_CHECK  1
#endif
#ifndef CONFIG_STANDALONE_EMUL_TRACE
#define CONFIG_STANDALONE_EMUL_TRACE  1
#endif
#ifndef CONFIG_STANDALONE_NFC_CANARY
#define CONFIG_STANDALONE_NFC_CANARY  1
#endif
#ifndef CONFIG_STANDALONE_HF14A_TAP_SNIFF
#define CONFIG_STANDALONE_HF14A_TAP_SNIFF  1
#endif
#ifndef CONFIG_STANDALONE_RELAY
#define CONFIG_STANDALONE_RELAY  1
#endif
#ifndef CONFIG_STANDALONE_GDB_GATEWAY
#define CONFIG_STANDALONE_GDB_GATEWAY  1
#endif
#ifndef CONFIG_STANDALONE_ZIGBEE
#define CONFIG_STANDALONE_ZIGBEE  0
#endif
#ifndef CONFIG_STANDALONE_SPECTRUM
#define CONFIG_STANDALONE_SPECTRUM  0
#endif
#ifndef CONFIG_STANDALONE_ESB
#define CONFIG_STANDALONE_ESB  0
#endif
#ifndef CONFIG_STANDALONE_ESB_INJECT
#define CONFIG_STANDALONE_ESB_INJECT  0
#endif
#ifndef CONFIG_STANDALONE_ESB_ENUM
#define CONFIG_STANDALONE_ESB_ENUM  0
#endif
#ifndef CONFIG_STANDALONE_ESB_PRX
#define CONFIG_STANDALONE_ESB_PRX  0
#endif
#ifndef CONFIG_STANDALONE_ZB_TX
#define CONFIG_STANDALONE_ZB_TX  0
#endif
#ifndef CONFIG_STANDALONE_ESB_PROMISC
#define CONFIG_STANDALONE_ESB_PROMISC  0
#endif
#ifndef CONFIG_STANDALONE_USB_NET
#define CONFIG_STANDALONE_USB_NET  1
#endif
#ifndef CONFIG_USB_MSC_DATA
#define CONFIG_USB_MSC_DATA  0
#endif
#ifndef CONFIG_STANDALONE_ACR122U
#define CONFIG_STANDALONE_ACR122U  0
#endif
#ifndef CONFIG_STANDALONE_U2F
#define CONFIG_STANDALONE_U2F  1
#endif

/* -------------------------------------------------------------------------
 * FDS record keys (file ID FDS_STANDALONE_FILE_ID defined in fds_ids.h)
 * ------------------------------------------------------------------------- */

#define FDS_KEY_STANDALONE_STATE        0x0001
#define FDS_KEY_STANDALONE_CONFIG_BASE  0x0100   /* + mode_id */
/* Result buffer key base — matches app_standalone.h declaration */
/* FDS_KEY_STANDALONE_RESULT_BASE = 0x0200 defined in app_standalone.h */

#define STANDALONE_CONFIG_MAX_BYTES     64
#define STANDALONE_TICK_THROTTLE_MS     100      /* mode on_tick rate */

typedef struct __attribute__((packed)) {
    uint8_t  version;
    uint8_t  mode;
    uint8_t  flags;
    uint8_t  reserved;
}
standalone_persist_t;

_Static_assert(sizeof(standalone_persist_t) == 4,
               "standalone_persist_t must be 4 bytes (FDS word alignment)");

#define STANDALONE_PERSIST_VERSION  1

/* -------------------------------------------------------------------------
 * Module state
 * ------------------------------------------------------------------------- */

static struct {
    standalone_state_t  state;
    standalone_mode_t   mode;
    uint8_t             flags;
    uint32_t            last_tick_ticks;
    bool                initialised;
} m_ctx;

/* Set by app_standalone_request_disarm() (host command path). The actual
 * disarm — including a mode's on_exit, which on relay does a blocking FDS
 * result-save that can take seconds on flash GC — runs in app_standalone_tick()
 * so the command ack is sent before that flash write, not after it. */
static volatile bool m_disarm_pending = false;

/* -------------------------------------------------------------------------
 * Shared scratch arena
 *
 * Per-mode need in bytes (0 when the mode is not built). Each literal is the
 * sum of the buffers that mode's on_enter carves from the arena; the comment
 * names the source constants. The arena is the max over enabled modes, not the
 * sum, because only one mode runs at once. A mode whose on_enter alloc exceeds
 * its need here gets NULL and refuses to arm, so a stale literal fails loudly.
 * ------------------------------------------------------------------------- */
#if CONFIG_STANDALONE_RELAY
#define SA_NEED_RELAY       (4096u + 1024u)   /* RELAY_RESULT_BUF_BYTES + RELAY_TRACE_BUF_BYTES */
#else
#define SA_NEED_RELAY       0u
#endif
#if CONFIG_STANDALONE_ESB
#define SA_NEED_ESB         (2048u + 404u)    /* LOG_SZ + m_chan_rx[101] */
#else
#define SA_NEED_ESB         0u
#endif
#if CONFIG_STANDALONE_ESB_PROMISC
#define SA_NEED_ESB_PROMISC 2048u             /* LOG_SZ */
#else
#define SA_NEED_ESB_PROMISC 0u
#endif
#if CONFIG_STANDALONE_ZIGBEE
#define SA_NEED_ZIGBEE      2048u             /* LOG_SZ */
#else
#define SA_NEED_ZIGBEE      0u
#endif
#if CONFIG_STANDALONE_EMUL_TRACE
#define SA_NEED_EMUL_TRACE  (2080u + 320u)    /* RESULT_BUFFER_BYTES + SESSION_ACCUM_BYTES */
#else
#define SA_NEED_EMUL_TRACE  0u
#endif
#if CONFIG_STANDALONE_NFC_CANARY
#define SA_NEED_NFC_CANARY  2080u             /* CANARY_LOG_BYTES */
#else
#define SA_NEED_NFC_CANARY  0u
#endif
#if CONFIG_STANDALONE_AUTHTRACE
#define SA_NEED_AUTHTRACE   2080u             /* RESULT_BUFFER_BYTES */
#else
#define SA_NEED_AUTHTRACE   0u
#endif
#if CONFIG_STANDALONE_HF14A_TAP_SNIFF
#define SA_NEED_TAP_SNIFF   2080u             /* RESULT_BUFFER_BYTES */
#else
#define SA_NEED_TAP_SNIFF   0u
#endif
#if CONFIG_STANDALONE_U2F
#define SA_NEED_U2F         640u              /* m_big */
#else
#define SA_NEED_U2F         0u
#endif
#if CONFIG_STANDALONE_AUTOCLONE
#define SA_NEED_AUTOCLONE   (1024u + 64u)     /* src[MFC1K_BLOCKS][BLK_SIZE] + valid[MFC1K_BLOCKS] */
#else
#define SA_NEED_AUTOCLONE   0u
#endif

#define SA_MAX2(a, b)  ((a) > (b) ? (a) : (b))
#define STANDALONE_SCRATCH_BYTES \
    SA_MAX2(SA_NEED_RELAY, \
    SA_MAX2(SA_NEED_ESB, \
    SA_MAX2(SA_NEED_ESB_PROMISC, \
    SA_MAX2(SA_NEED_ZIGBEE, \
    SA_MAX2(SA_NEED_EMUL_TRACE, \
    SA_MAX2(SA_NEED_NFC_CANARY, \
    SA_MAX2(SA_NEED_AUTHTRACE, \
    SA_MAX2(SA_NEED_TAP_SNIFF, \
    SA_MAX2(SA_NEED_U2F, SA_NEED_AUTOCLONE)))))))))

/* The arena and everything that touches it compile only when a pooled mode is
 * built. With none enabled this code and its symbols are absent, so a build
 * like usb_net + gdb_gateway is byte-for-byte as if these changes weren't here
 * -- important because its RAM sits at the cliff, where even a small .text or
 * .bss shift tips alignment padding by ~2 KB. */
#if STANDALONE_SCRATCH_BYTES > 0

#define SA_SCRATCH_WORDS  ((STANDALONE_SCRATCH_BYTES + 3u) / 4u)

static uint32_t m_scratch[SA_SCRATCH_WORDS];
static size_t   m_scratch_off;                               /* bytes handed out */
static standalone_mode_t m_scratch_owner = STANDALONE_MODE_DISABLED;

void *app_standalone_scratch_alloc(size_t bytes) {
    size_t take = (bytes + 3u) & ~(size_t)3u;
    if (take > sizeof(m_scratch) - m_scratch_off) return NULL;
    uint8_t *p = (uint8_t *)m_scratch + m_scratch_off;
    m_scratch_off += take;
    memset(p, 0, take);
    return p;
}

size_t app_standalone_scratch_free(void) {
    return sizeof(m_scratch) - m_scratch_off;
}

#endif /* STANDALONE_SCRATCH_BYTES > 0 */

/* -------------------------------------------------------------------------
 * Mode registry
 * ------------------------------------------------------------------------- */

static const standalone_mode_iface_t *const m_modes[] = {
#if CONFIG_STANDALONE_AUTOCLONE && defined(PROJECT_CHAMELEON_ULTRA)
    &mode_autoclone_iface,
#endif
#if CONFIG_STANDALONE_READ_REPLAY && defined(PROJECT_CHAMELEON_ULTRA)
    &mode_read_replay_iface,
#endif
#if CONFIG_STANDALONE_AUTHTRACE && defined(PROJECT_CHAMELEON_ULTRA)
    &mode_authtrace_iface,
#endif
#if CONFIG_STANDALONE_SLOT_CYCLE
    &mode_slot_cycle_iface,
#endif
#if CONFIG_STANDALONE_DICT_CHECK && defined(PROJECT_CHAMELEON_ULTRA)
    &mode_dict_check_iface,
#endif
#if CONFIG_STANDALONE_EMUL_TRACE
    &mode_emultrace_iface,
#endif
#if CONFIG_STANDALONE_RELAY && defined(PROJECT_CHAMELEON_ULTRA)
    &mode_relay_iface,
#endif
#if CONFIG_STANDALONE_HF14A_TAP_SNIFF && defined(PROJECT_CHAMELEON_ULTRA)
    &mode_hf14a_tap_sniff_iface,
#endif
#if CONFIG_STANDALONE_NFC_CANARY
    &mode_nfc_canary_iface,
#endif
#if CONFIG_STANDALONE_GDB_GATEWAY
    &mode_gdb_gateway_iface,
#endif
#if CONFIG_STANDALONE_U2F
    &mode_u2f_iface,
#endif
#if CONFIG_STANDALONE_USB_NET
    &mode_usb_net_iface,
#endif
#if CONFIG_USB_MSC_DATA
    &mode_usb_msc_iface,
#endif
#if CONFIG_STANDALONE_ZIGBEE
    &mode_zigbee_iface,
#endif
#if CONFIG_STANDALONE_SPECTRUM
    &mode_spectrum_iface,
#endif
#if CONFIG_STANDALONE_ESB
    &mode_esb_iface,
#endif
#if CONFIG_STANDALONE_ESB_PROMISC
    &mode_esb_promisc_iface,
#endif
#if CONFIG_STANDALONE_ESB_INJECT
    &mode_esb_inject_iface,
#endif
#if CONFIG_STANDALONE_ESB_ENUM
    &mode_esb_enum_iface,
#endif
#if CONFIG_STANDALONE_ESB_PRX
    &mode_esb_prx_iface,
#endif
#if CONFIG_STANDALONE_ZB_TX
    &mode_zb_tx_iface,
#endif
#if CONFIG_STANDALONE_ACR122U
    &mode_acr122u_iface,
#endif
};

#define MODE_COUNT  (sizeof(m_modes) / sizeof(m_modes[0]))

static const standalone_mode_iface_t *find_mode(standalone_mode_t id) {
    for (size_t i = 0; i < MODE_COUNT; i++) {
        if (m_modes[i] != NULL && m_modes[i]->id == id) return m_modes[i];
    }
    return NULL;
}

/* Registered name of mode `id` (short ASCII), or NULL if not in this build. */
const char *app_standalone_mode_name(standalone_mode_t id) {
    const standalone_mode_iface_t *m = find_mode(id);
    return m ? m->name : NULL;
}

/* True if `id` is registered in this build (DISABLED is always "available",
 * since it's the no-op exit state, not a compiled mode). Lets the host
 * query build-time availability (CONFIG_STANDALONE_*) without guessing. */
bool app_standalone_mode_available(standalone_mode_t id) {
    return id == STANDALONE_MODE_DISABLED || find_mode(id) != NULL;
}

static const standalone_mode_iface_t *active_mode(void) {
    if (m_ctx.mode == STANDALONE_MODE_DISABLED) return NULL;
    return find_mode(m_ctx.mode);
}

/* Reset the arena and hand it to new_owner, first telling the previous owner to
 * drop its pointers. Only call when no mode is live on the arena (arm, or a
 * disarmed non-active result read). */
#if STANDALONE_SCRATCH_BYTES > 0
static void scratch_handoff(standalone_mode_t new_owner) {
    if (m_scratch_owner != STANDALONE_MODE_DISABLED) {
        const standalone_mode_iface_t *prev = find_mode(m_scratch_owner);
        if (prev != NULL && prev->release_scratch != NULL) prev->release_scratch();
    }
    m_scratch_off = 0;
    m_scratch_owner = new_owner;
}
#endif

/* -------------------------------------------------------------------------
 * Persistence (synchronous FDS - same pattern as settings.c)
 * ------------------------------------------------------------------------- */

static standalone_rc_t persist_state_save(void) {
    /* Skip redundant writes: re-persisting the same mode+flags only churns a
     * fresh dirty record for no benefit (each fds_update marks the old one
     * dirty). Only write when the persisted state actually changed. */
    static bool    last_valid = false;
    static uint8_t last_mode  = 0;
    static uint8_t last_flags = 0;
    if (last_valid && last_mode == (uint8_t)m_ctx.mode && last_flags == m_ctx.flags) {
        return STANDALONE_RC_OK;
    }

    standalone_persist_t rec __attribute__((aligned(4))) = {
        .version  = STANDALONE_PERSIST_VERSION,
        .mode     = (uint8_t)m_ctx.mode,
        .flags    = m_ctx.flags,
        .reserved = 0,
    };
    bool ok = fds_write_sync(FDS_STANDALONE_FILE_ID,
                             FDS_KEY_STANDALONE_STATE,
                             sizeof(rec), &rec);
    if (!ok) {
        NRF_LOG_WARNING("standalone: fds_write_sync(state) failed");
        return STANDALONE_RC_INTERNAL;
    }
    last_valid = true;
    last_mode  = (uint8_t)m_ctx.mode;
    last_flags = m_ctx.flags;
    return STANDALONE_RC_OK;
}

static void persist_state_load(void) {
    standalone_persist_t rec = { 0 };
    uint16_t len = sizeof(rec);
    bool ok = fds_read_sync(FDS_STANDALONE_FILE_ID,
                            FDS_KEY_STANDALONE_STATE,
                            &len, (uint8_t *)&rec);
    if (!ok || len != sizeof(rec) ||
            rec.version != STANDALONE_PERSIST_VERSION ||
            rec.mode    >= STANDALONE_MODE__COUNT) {
        m_ctx.mode  = STANDALONE_MODE_DISABLED;
        m_ctx.flags = 0;
        return;
    }
    m_ctx.mode  = (standalone_mode_t)rec.mode;
    m_ctx.flags = rec.flags;
}

/* FDS write staging buffer for config records. Living in .bss guarantees
 * 4-byte alignment by the linker (uint32_t backing storage). Stack-local
 * arrays with __attribute__((aligned(4))) *should* work too but we hit a
 * runtime crash with that approach on first-time SET_CONFIG; the static
 * buffer matches the settings.c pattern that is known to work. */
static uint32_t m_cfg_save_buf[(STANDALONE_CONFIG_MAX_BYTES + 3) / 4];

static standalone_rc_t persist_config_save(standalone_mode_t mode,
        const uint8_t *cfg, size_t len) {
    if (len > STANDALONE_CONFIG_MAX_BYTES) return STANDALONE_RC_INVALID_CFG;
    if (len == 0) return STANDALONE_RC_OK;   /* nothing to write */

    memset(m_cfg_save_buf, 0, sizeof(m_cfg_save_buf));
    memcpy(m_cfg_save_buf, cfg, len);

    bool ok = fds_write_sync(FDS_STANDALONE_FILE_ID,
                             FDS_KEY_STANDALONE_CONFIG_BASE + (uint16_t)mode,
                             (uint16_t)len, m_cfg_save_buf);
    if (!ok) {
        NRF_LOG_WARNING("standalone: fds_write_sync(cfg %u) failed", mode);
        return STANDALONE_RC_INTERNAL;
    }
    return STANDALONE_RC_OK;
}

static standalone_rc_t persist_config_load(standalone_mode_t mode,
        uint8_t *out, size_t out_max,
        size_t *out_len) {
    if (out == NULL || out_len == NULL) return STANDALONE_RC_INVALID_CFG;
    uint16_t len = (uint16_t)out_max;
    bool ok = fds_read_sync(FDS_STANDALONE_FILE_ID,
                            FDS_KEY_STANDALONE_CONFIG_BASE + (uint16_t)mode,
                            &len, out);
    if (!ok) {
        *out_len = 0;
        return STANDALONE_RC_NO_RESULT;
    }
    *out_len = len;
    return STANDALONE_RC_OK;
}

/* -------------------------------------------------------------------------
 * Result-buffer persistence
 *
 * Wire format in flash: [u32 byte_len_le][byte_len bytes of buffer data]
 * byte_len == 0 means the record exists but the buffer is cleared.
 * A missing record is treated identically to byte_len == 0.
 *
 * Uses a file-static staging buffer so fds_write_sync always gets a
 * word-aligned pointer (same pattern as m_cfg_save_buf above).
 * ------------------------------------------------------------------------- */
static uint32_t m_result_save_buf[(STANDALONE_RESULT_PERSIST_MAX + 3) / 4];

standalone_rc_t app_standalone_save_result_buf(standalone_mode_t mode,
        const uint32_t *buf_words,
        size_t byte_len) {
    if (mode >= STANDALONE_MODE__COUNT) return STANDALONE_RC_INVALID_CFG;

    /* Pack header + data into the staging buffer */
    size_t total = 4 + byte_len;
    if (total > STANDALONE_RESULT_PERSIST_MAX) {
        NRF_LOG_WARNING("standalone: result too large to persist (%u bytes)", byte_len);
        byte_len = STANDALONE_RESULT_PERSIST_MAX - 4;
        total    = STANDALONE_RESULT_PERSIST_MAX;
    }

    uint8_t *p = (uint8_t *)m_result_save_buf;
    p[0] = (uint8_t)(byte_len);
    p[1] = (uint8_t)(byte_len >>  8);
    p[2] = (uint8_t)(byte_len >> 16);
    p[3] = (uint8_t)(byte_len >> 24);
    if (byte_len > 0 && buf_words != NULL) {
        memcpy(p + 4, buf_words, byte_len);
    }

    bool ok = fds_write_sync(FDS_STANDALONE_FILE_ID,
                             FDS_KEY_STANDALONE_RESULT_BASE + (uint16_t)mode,
                             (uint16_t)total, m_result_save_buf);
    if (!ok) {
        NRF_LOG_WARNING("standalone: fds_write_sync(result %u) failed", mode);
        return STANDALONE_RC_INTERNAL;
    }
    NRF_LOG_DEBUG("standalone: persisted %u result bytes for mode %u", byte_len, mode);
    return STANDALONE_RC_OK;
}

standalone_rc_t app_standalone_load_result_buf(standalone_mode_t mode,
        uint32_t *buf_words,
        size_t word_buf_bytes,
        size_t *out_byte_len) {
    if (mode >= STANDALONE_MODE__COUNT) return STANDALONE_RC_INVALID_CFG;
    if (buf_words == NULL || out_byte_len == NULL) return STANDALONE_RC_INVALID_CFG;

    uint16_t len = (uint16_t)sizeof(m_result_save_buf);
    bool ok = fds_read_sync(FDS_STANDALONE_FILE_ID,
                            FDS_KEY_STANDALONE_RESULT_BASE + (uint16_t)mode,
                            &len, (uint8_t *)m_result_save_buf);
    if (!ok || len < 4) {
        *out_byte_len = 0;
        return STANDALONE_RC_NO_RESULT;
    }

    uint8_t *p = (uint8_t *)m_result_save_buf;
    size_t data_len = (size_t)p[0]
                      | ((size_t)p[1] <<  8)
                      | ((size_t)p[2] << 16)
                      | ((size_t)p[3] << 24);

    if (data_len == 0) {
        *out_byte_len = 0;
        return STANDALONE_RC_NO_RESULT;
    }

    if (data_len > word_buf_bytes) {
        NRF_LOG_WARNING("standalone: persisted result %u > buf %u, truncating",
                        data_len, word_buf_bytes);
        data_len = word_buf_bytes;
    }

    memcpy(buf_words, p + 4, data_len);
    *out_byte_len = data_len;
    NRF_LOG_DEBUG("standalone: loaded %u result bytes for mode %u", data_len, mode);
    return STANDALONE_RC_OK;
}

/* -------------------------------------------------------------------------
 * Capability gate
 * ------------------------------------------------------------------------- */

static bool mode_permitted(const standalone_mode_iface_t *m, uint8_t flags) {
    if ((m->writes_tag || m->writes_slot) &&
            !(flags & STANDALONE_FLAG_HOST_OPTED_IN)) {
        return false;
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Mode lifecycle
 * ------------------------------------------------------------------------- */

static standalone_rc_t enter_mode(const standalone_mode_iface_t *m) {
    if (m == NULL) return STANDALONE_RC_OK;

    /* Give this mode sole ownership of the scratch arena before on_enter. */
#if STANDALONE_SCRATCH_BYTES > 0
    scratch_handoff(m->id);
#endif

    if (m->on_enter == NULL) return STANDALONE_RC_OK;

    uint8_t cfg[STANDALONE_CONFIG_MAX_BYTES];
    size_t  cfg_len = 0;
    (void)persist_config_load(m->id, cfg, sizeof(cfg), &cfg_len);

    return m->on_enter(cfg_len ? cfg : NULL, cfg_len);
}

static standalone_rc_t exit_mode(const standalone_mode_iface_t *m) {
    if (m == NULL || m->on_exit == NULL) return STANDALONE_RC_OK;
    return m->on_exit();
}

/* -------------------------------------------------------------------------
 * State transitions
 * ------------------------------------------------------------------------- */

static void transition_arm(void) {
    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL) return;
    if (!mode_permitted(m, m_ctx.flags)) {
        NRF_LOG_WARNING("standalone: mode %u not permitted (missing opt-in)",
                        m_ctx.mode);
        standalone_feedback(SL_FB_DENIED);
        return;
    }

    standalone_rc_t rc = enter_mode(m);
    if (rc != STANDALONE_RC_OK) {
        NRF_LOG_WARNING("standalone: on_enter returned %d", rc);
        standalone_feedback(SL_FB_ERROR);
        return;
    }

    m_ctx.state = STANDALONE_STATE_ARMED_IDLE;
    NRF_LOG_INFO("standalone: armed in mode %u", m_ctx.mode);
    standalone_feedback(SL_FB_ARMED);
}

static void transition_disarm(void) {
    const standalone_mode_iface_t *m = active_mode();
    (void)exit_mode(m);
    /* Release the arena so a later non-active result read reloads from FDS. */
#if STANDALONE_SCRATCH_BYTES > 0
    scratch_handoff(STANDALONE_MODE_DISABLED);
#endif
    m_ctx.state = STANDALONE_STATE_DISARMED;
    NRF_LOG_INFO("standalone: disarmed");
    standalone_feedback(SL_FB_DISARMED);
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

void app_standalone_init(void) {
    memset(&m_ctx, 0, sizeof(m_ctx));
    m_ctx.state = STANDALONE_STATE_DISARMED;
    m_ctx.mode  = STANDALONE_MODE_DISABLED;
    standalone_led_init();
    persist_state_load();
    m_ctx.initialised = true;
    NRF_LOG_INFO("standalone: init, persisted mode=%u flags=0x%02x",
                 m_ctx.mode, m_ctx.flags);
}

standalone_state_t app_standalone_get_state(void) { return m_ctx.state; }
standalone_mode_t  app_standalone_get_mode(void) { return m_ctx.mode;  }
uint8_t            app_standalone_get_flags(void) { return m_ctx.flags; }

standalone_rc_t app_standalone_set_mode(standalone_mode_t mode, uint8_t flags) {
    if (mode >= STANDALONE_MODE__COUNT) return STANDALONE_RC_INVALID_CFG;

    if (mode == STANDALONE_MODE_DISABLED) {
        if (m_ctx.state != STANDALONE_STATE_DISARMED) transition_disarm();
        m_ctx.mode  = STANDALONE_MODE_DISABLED;
        m_ctx.flags = 0;
        return persist_state_save();
    }

    const standalone_mode_iface_t *m = find_mode(mode);
    if (m == NULL)                       return STANDALONE_RC_MODE_UNAVAILABLE;
    if (!mode_permitted(m, flags))       return STANDALONE_RC_NOT_PERMITTED;

    if (m_ctx.state != STANDALONE_STATE_DISARMED && m_ctx.mode != mode) {
        (void)exit_mode(active_mode());
        m_ctx.state = STANDALONE_STATE_DISARMED;
    }

    m_ctx.mode  = mode;
    m_ctx.flags = flags;
    return persist_state_save();
}

standalone_rc_t app_standalone_set_config(standalone_mode_t mode,
        const uint8_t *cfg, size_t cfg_len) {
    if (mode >= STANDALONE_MODE__COUNT) return STANDALONE_RC_INVALID_CFG;
    if (cfg == NULL && cfg_len > 0)     return STANDALONE_RC_INVALID_CFG;
    standalone_rc_t rc = persist_config_save(mode, cfg, cfg_len);
    if (rc == STANDALONE_RC_OK) {
        const standalone_mode_iface_t *m = find_mode(mode);
        if (m != NULL && m->on_config != NULL) m->on_config(cfg, cfg_len);
    }
    return rc;
}

standalone_rc_t app_standalone_get_config(standalone_mode_t mode,
        uint8_t *cfg, size_t cfg_max,
        size_t *cfg_len) {
    if (mode >= STANDALONE_MODE__COUNT) return STANDALONE_RC_INVALID_CFG;
    if (cfg == NULL || cfg_len == NULL) return STANDALONE_RC_INVALID_CFG;
    return persist_config_load(mode, cfg, cfg_max, cfg_len);
}

bool app_standalone_on_button(standalone_button_evt_t evt) {
    if (!m_ctx.initialised) return false;
    if (m_ctx.mode == STANDALONE_MODE_DISABLED) return false;

    if (evt == STANDALONE_BTN_BOTH_LONG) {
        if (m_ctx.state == STANDALONE_STATE_DISARMED) transition_arm();
        else                                          transition_disarm();
        return true;
    }

    if (m_ctx.state == STANDALONE_STATE_DISARMED) return false;

    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL || m->on_button == NULL) return false;

    standalone_rc_t rc = m->on_button(evt);
    if (rc != STANDALONE_RC_OK) {
        NRF_LOG_WARNING("standalone: mode rc=%d", rc);
    }
    return true;
}

void app_standalone_tick(uint32_t now_ticks) {
    if (!m_ctx.initialised) return;

    /* Deferred host-requested disarm: run it here (main-loop context) so a
     * mode's on_exit — e.g. relay's multi-second blocking FDS save — happens
     * AFTER the command ack has already been transmitted, not before it. */
    if (m_disarm_pending) {
        m_disarm_pending = false;
        if (m_ctx.state != STANDALONE_STATE_DISARMED) transition_disarm();
        return;
    }

    if (m_ctx.state == STANDALONE_STATE_DISARMED) return;

    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL || !m->wants_tick || m->on_tick == NULL) return;

    /* Throttle to the mode's requested period, defaulting to ~10 Hz. now_ticks
     * is the raw 24-bit RTC counter, so convert the period with APP_TIMER_TICKS
     * and compare via app_timer_cnt_diff_compute (handles the 24-bit wrap).
     * Comparing raw ticks against a bare millisecond count fired every ~3ms
     * (100 ticks @32768Hz) instead of every 100ms. Modes needing a faster tick
     * set standalone_mode_iface_t.tick_interval_ms (e.g. relay = 5ms). */
    uint32_t period_ms = m->tick_interval_ms ? m->tick_interval_ms
                         : STANDALONE_TICK_THROTTLE_MS;
    if (app_timer_cnt_diff_compute(now_ticks, m_ctx.last_tick_ticks)
            < APP_TIMER_TICKS(period_ms)) return;
    m_ctx.last_tick_ticks = now_ticks;

    (void)m->on_tick(now_ticks);
}

standalone_rc_t app_standalone_read_result(uint8_t *out, size_t out_max,
        size_t *out_len) {
    if (out == NULL || out_len == NULL) return STANDALONE_RC_INVALID_CFG;

    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL || m->read_result == NULL) {
        *out_len = 0;
        return STANDALONE_RC_NO_RESULT;
    }
    return m->read_result(out, out_max, out_len);
}

standalone_rc_t app_standalone_clear_result(void) {
    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL || m->clear_result == NULL) return STANDALONE_RC_NO_RESULT;
    m->clear_result();
    return STANDALONE_RC_OK;
}

#if STANDALONE_SCRATCH_BYTES > 0
/* True if `mode` currently owns the scratch arena (armed on it), so its RAM
 * buffers are live and its own callbacks can be used directly. */
static bool mode_is_live(standalone_mode_t mode) {
    return mode == m_ctx.mode && m_ctx.state != STANDALONE_STATE_DISARMED;
}
#endif

/* Explicit-mode variants: a specific mode's result can be read/cleared
 * regardless of which mode (if any) is armed.
 *
 * A non-pooled mode keeps its own .bss buffer, so its read_result()/
 * clear_result() work any time (own read cursor + FDS lazy-load as file-local
 * state; see mode_authtrace.c m_st for the pattern). A pooled (uses_scratch)
 * mode's buffer exists only while it owns the arena, so for a non-live pooled
 * mode we lend it the arena first — allowed only when disarmed, else the live
 * mode's capture would be clobbered (RC_BUSY). */
standalone_rc_t app_standalone_read_result_mode(standalone_mode_t mode,
        uint8_t *out, size_t out_max, size_t *out_len) {
    if (out == NULL || out_len == NULL) return STANDALONE_RC_INVALID_CFG;

    const standalone_mode_iface_t *m = find_mode(mode);
    if (m == NULL || m->read_result == NULL) {
        *out_len = 0;
        return STANDALONE_RC_NO_RESULT;
    }
#if STANDALONE_SCRATCH_BYTES > 0
    if (m->uses_scratch && !mode_is_live(mode)) {
        if (m_ctx.state != STANDALONE_STATE_DISARMED) return STANDALONE_RC_BUSY;
        if (m_scratch_owner != mode) scratch_handoff(mode);
    }
#endif
    return m->read_result(out, out_max, out_len);
}

standalone_rc_t app_standalone_clear_result_mode(standalone_mode_t mode) {
    const standalone_mode_iface_t *m = find_mode(mode);
    if (m == NULL || m->clear_result == NULL) return STANDALONE_RC_NO_RESULT;
#if STANDALONE_SCRATCH_BYTES > 0
    if (m->uses_scratch && !mode_is_live(mode)) {
        /* Non-live pooled mode: wipe the FDS record directly and drop any
         * arena copy it still owns, without touching the live mode's capture. */
        if (m_ctx.state != STANDALONE_STATE_DISARMED) return STANDALONE_RC_BUSY;
        (void)app_standalone_save_result_buf(mode, NULL, 0);
        if (m_scratch_owner == mode) scratch_handoff(STANDALONE_MODE_DISABLED);
        return STANDALONE_RC_OK;
    }
#endif
    m->clear_result();
    return STANDALONE_RC_OK;
}

size_t app_standalone_get_stored_size(standalone_mode_t mode) {
    if (mode >= STANDALONE_MODE__COUNT) return 0;
    uint32_t hdr = 0;
    uint16_t len = 4;
    bool ok = fds_read_sync(FDS_STANDALONE_FILE_ID,
                            FDS_KEY_STANDALONE_RESULT_BASE + (uint16_t)mode,
                            &len, (uint8_t *)&hdr);
    if (!ok || len < 4) return 0;
    size_t byte_len = (size_t)((hdr >>  0) & 0xFF)
                      | (size_t)((hdr >>  8) & 0xFF) << 8
                      | (size_t)((hdr >> 16) & 0xFF) << 16
                      | (size_t)((hdr >> 24) & 0xFF) << 24;
    return byte_len;
}

size_t app_standalone_get_result_avail(standalone_mode_t mode) {
    if (mode >= STANDALONE_MODE__COUNT) return 0;
    const standalone_mode_iface_t *m = find_mode(mode);
    if (m == NULL || m->get_result_size == NULL) return 0;
    /* Pooled mode that isn't live has no RAM buffer to load into; its size is
     * the FDS record length. A live or non-pooled mode uses its own buffer:
     * lazy-load from FDS if needed, then report the RAM size. */
#if STANDALONE_SCRATCH_BYTES > 0
    if (m->uses_scratch && !mode_is_live(mode)) {
        return app_standalone_get_stored_size(mode);
    }
#endif
    if (m->ensure_loaded != NULL) m->ensure_loaded();
    return m->get_result_size();
}

size_t app_standalone_get_status(char *out, size_t out_max) {
    size_t len = 0;
    if (out == NULL || out_max < 2) return 0;
    out[0] = '\0';
    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL) return 0;

    if (m->writes_tag || m->writes_slot) {
        STATUS_KV(out, out_max, len, "writes=%s%s opt_in=%s\n",
                  m->writes_tag ? "tag" : "", m->writes_slot ? (m->writes_tag ? "+slot" : "slot") : "",
                  (m_ctx.flags & STANDALONE_FLAG_HOST_OPTED_IN) ? "yes" : "NO");
    }
    if (m->get_result_size != NULL) {
        STATUS_KV(out, out_max, len, "result=%u bytes\n", (unsigned)app_standalone_get_result_avail(m->id));
    }
    uint8_t cfg[STANDALONE_CONFIG_MAX_BYTES];
    size_t  cfg_len = 0;
    if (persist_config_load(m->id, cfg, sizeof(cfg), &cfg_len) == STANDALONE_RC_OK && cfg_len) {
        STATUS_KV(out, out_max, len, "config=");
        for (size_t i = 0; i < cfg_len; i++) STATUS_KV(out, out_max, len, "%02x", cfg[i]);
        STATUS_KV(out, out_max, len, "\n");
    } else {
        STATUS_KV(out, out_max, len, "config=default\n");
    }
    if (m->get_status != NULL) len += m->get_status(out + len, out_max - len);
    return len;
}

standalone_rc_t app_standalone_trigger(void) {
    if (m_ctx.mode == STANDALONE_MODE_DISABLED) return STANDALONE_RC_INVALID_STATE;
    if (m_ctx.state == STANDALONE_STATE_DISARMED) {
        transition_arm();
        if (m_ctx.state == STANDALONE_STATE_DISARMED) {
            return STANDALONE_RC_NOT_PERMITTED;
        }
    }

    const standalone_mode_iface_t *m = active_mode();
    if (m == NULL || m->on_button == NULL) return STANDALONE_RC_INVALID_STATE;
    return m->on_button(STANDALONE_BTN_BOTH_SHORT);
}

standalone_rc_t app_standalone_debug_arm(void) {
    if (find_mode(STANDALONE_MODE_GDB_GATEWAY) == NULL) return STANDALONE_RC_MODE_UNAVAILABLE;
    if (m_ctx.state != STANDALONE_STATE_DISARMED) transition_disarm();
    m_ctx.mode   = STANDALONE_MODE_GDB_GATEWAY;
    m_ctx.flags |= STANDALONE_FLAG_HOST_OPTED_IN;   /* A held at plug-in */
    transition_arm();
    return m_ctx.state == STANDALONE_STATE_DISARMED ? STANDALONE_RC_NOT_PERMITTED : STANDALONE_RC_OK;
}

standalone_rc_t app_standalone_disarm(void) {
    if (m_ctx.state == STANDALONE_STATE_DISARMED) return STANDALONE_RC_OK;
    transition_disarm();
    return STANDALONE_RC_OK;
}

/* Non-blocking disarm for the host command path. Flags the disarm and returns
 * immediately; the state change and any blocking on_exit flash save run on the
 * next app_standalone_tick(), so the caller can ack without waiting on FDS GC. */
standalone_rc_t app_standalone_request_disarm(void) {
    if (m_ctx.state == STANDALONE_STATE_DISARMED) return STANDALONE_RC_OK;
    m_disarm_pending = true;
    return STANDALONE_RC_OK;
}
